use std::{ffi::{c_char, c_void}, fmt, panic, ptr, slice, str, sync::OnceLock};

use icu_list::options::{ListFormatterOptions, ListLength};
use icu_list::{ListFormatter, ListFormatterPreferences, parts};
use icu_locale_core::Locale;
use icu_locale_fallback::LocaleFallbacker;
use icu_provider::prelude::*;
use writeable::{Part, PartsWrite, Writeable};

use crate::SegmenterData;

static FALLBACK: OnceLock<Result<LocaleFallbacker, DataError>> = OnceLock::new();

struct ListData;

impl<M: DataMarker> DataProvider<M> for ListData
where
    SegmenterData: DataProvider<M>,
{
    fn load(&self, mut req: DataRequest) -> Result<DataResponse<M>, DataError> {
        let fallback = FALLBACK
            .get_or_init(|| LocaleFallbacker::try_new_unstable(&SegmenterData))
            .as_ref()
            .map_err(|error| *error)?;
        req.metadata.silent = true;
        let mut locales = fallback.as_borrowed().for_config(M::INFO.fallback_config)
            .fallback_for(*req.id.locale);
        loop {
            let result = SegmenterData.load(DataRequest {
                id: DataIdentifierBorrowed::for_marker_attributes_and_locale(
                    req.id.marker_attributes, locales.get(),
                ),
                metadata: req.metadata,
            });
            if locales.get().is_unknown()
                || result.as_ref().err().is_none_or(|e| e.kind != DataErrorKind::IdentifierNotFound)
            {
                return result;
            }
            locales.step();
        }
    }
}

#[repr(C)]
pub struct ListElement {
    data: *const u16,
    length: usize,
}

type ListPart = unsafe extern "C" fn(*mut c_void, *const c_char, usize);

struct Element<'a>(&'a [u16]);

impl Writeable for Element<'_> {
    fn write_to<W: fmt::Write + ?Sized>(&self, sink: &mut W) -> fmt::Result {
        for unit in char::decode_utf16(self.0.iter().copied()) {
            sink.write_char(unit.unwrap_or(char::REPLACEMENT_CHARACTER))?;
        }
        Ok(())
    }
}

struct Parts {
    part: ListPart,
    context: *mut c_void,
    index: usize,
}

impl fmt::Write for Parts {
    fn write_str(&mut self, literal: &str) -> fmt::Result {
        if !literal.is_empty() {
            // SAFETY: the caller supplies a callback that only borrows the literal.
            unsafe { (self.part)(self.context, literal.as_ptr().cast(), literal.len()) };
        }
        Ok(())
    }
}

impl PartsWrite for Parts {
    type SubPartsWrite = Self;

    fn with_part(&mut self, part: Part, write: impl FnMut(&mut Self) -> fmt::Result) -> fmt::Result {
        if part == parts::ELEMENT {
            // SAFETY: a null literal is the callback's element-index discriminant.
            unsafe { (self.part)(self.context, ptr::null(), self.index) };
            self.index += 1;
            Ok(())
        } else {
            let mut write = write;
            write(self)
        }
    }
}

/// Returns the newline-separated locale inventory with static lifetime.
///
/// # Safety
/// `length` must point to a writable, aligned size slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn node_icu4x_list_locales(length: *mut usize) -> *const c_char {
    let locales = include_str!("list-locales.txt");
    // SAFETY: the caller supplies a writable length slot.
    unsafe { length.write(locales.len()) };
    locales.as_ptr().cast()
}

/// Returns a formatter or null if an option or the locale is invalid.
///
/// # Safety
/// If nonempty, the locale must reference `length` initialized bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn node_icu4x_list_new(
    locale: *const c_char, length: usize, kind: u32, style: u32,
) -> *mut ListFormatter {
    if length == 0 || locale.is_null() || length > isize::MAX as usize {
        return ptr::null_mut();
    }
    panic::catch_unwind(|| {
        // SAFETY: the caller provides length readable bytes in one allocation.
        let bytes = unsafe { slice::from_raw_parts(locale.cast::<u8>(), length) };
        let locale: Locale = str::from_utf8(bytes).ok()?.parse().ok()?;
        let prefs = ListFormatterPreferences::from(locale);
        let length = match style {
            0 => ListLength::Wide,
            1 => ListLength::Short,
            2 => ListLength::Narrow,
            _ => return None,
        };
        let options = ListFormatterOptions::default().with_length(length);
        let formatter = match kind {
            0 => ListFormatter::try_new_and_unstable(&ListData, prefs, options),
            1 => ListFormatter::try_new_or_unstable(&ListData, prefs, options),
            2 => ListFormatter::try_new_unit_unstable(&ListData, prefs, options),
            _ => return None,
        }.ok()?;
        Some(Box::into_raw(Box::new(formatter)))
    }).ok().flatten().unwrap_or(ptr::null_mut())
}

/// # Safety
/// A non-null pointer must come from `node_icu4x_list_new` and be dropped once,
/// after all calls using it have finished.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn node_icu4x_list_drop(formatter: *mut ListFormatter) {
    if !formatter.is_null() {
        // SAFETY: ownership of this Box is returned exactly once.
        drop(unsafe { Box::from_raw(formatter) });
    }
}

/// # Safety
/// The formatter, element descriptors and each nonempty UTF-16 slice must
/// stay live and shared-readable in single allocations through the call.
/// The callback must not unwind or invalidate any of those inputs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn node_icu4x_list_format(
    formatter: *const ListFormatter, elements: *const ListElement, count: usize,
    part: Option<ListPart>, context: *mut c_void,
) -> bool {
    let Some(part) = part else { return false };
    if formatter.is_null() || !formatter.is_aligned()
        || count > isize::MAX as usize / size_of::<ListElement>()
        || (count != 0 && (elements.is_null() || !elements.is_aligned()))
    {
        return false;
    }
    panic::catch_unwind(|| {
        let elements = if count == 0 { &[] } else {
            // SAFETY: the validated descriptor range is readable for the call.
            unsafe { slice::from_raw_parts(elements, count) }
        };
        if elements.iter().any(|item| item.length != 0
            && (item.data.is_null() || !item.data.is_aligned()
                || item.length > isize::MAX as usize / size_of::<u16>())) {
            return false;
        }
        let values = elements.iter().map(|item| Element(if item.length == 0 { &[] } else {
            // SAFETY: each validated UTF-16 range is readable for the call.
            unsafe { slice::from_raw_parts(item.data, item.length) }
        }));
        let mut sink = Parts { part, context, index: 0 };
        // SAFETY: the caller keeps the formatter live and shared-readable.
        unsafe { &*formatter }.format(values).write_to_parts(&mut sink).is_ok()
    }).unwrap_or(false)
}
