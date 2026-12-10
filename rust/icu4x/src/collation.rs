use std::{cmp::Ordering, panic, slice};

use icu_collator::options::{AlternateHandling, CaseLevel, CollatorOptions, Strength};
use icu_collator::preferences::{CollationCaseFirst, CollationNumericOrdering};
use icu_collator::provider::{
    CollationDiacriticsV1, CollationMetadataV1, CollationReorderingV1, CollationTailoringV1,
};
use icu_collator::{Collator, CollatorPreferences};
use icu_locale_core::Locale;
use icu_locale_core::extensions::unicode::{key, value};
use icu_locale_core::subtags::{Variants, language, region, script, variant};
use icu_locale_fallback::LocaleFallbacker;
use icu_provider::prelude::*;

use crate::SegmenterData;

struct CollationData;

fn load_collation<M: DataMarker>(mut req: DataRequest) -> Result<DataResponse<M>, DataError>
where
    SegmenterData: DataProvider<M>,
{
    if let Ok(data) = SegmenterData.load(req) {
        return Ok(data);
    }
    let mut locale = *req.id.locale;
    if [language!("nb"), language!("nn")].contains(&locale.language) {
        locale.language = language!("no");
    } else if locale.language == language!("bs") && req.id.marker_attributes.as_str() == "search" {
        locale.script = None;
    } else if locale.language == language!("zh") {
        locale = if req.id.marker_attributes.is_empty() {
            if locale.script == Some(script!("Hant"))
                || (locale.script.is_none()
                    && matches!(locale.region, Some(r) if [region!("HK"), region!("MO"), region!("TW")].contains(&r)))
            {
                icu_locale_core::data_locale!("und-Hant")
            } else {
                icu_locale_core::data_locale!("und-Hans")
            }
        } else {
            icu_locale_core::data_locale!("und-Hani")
        };
    }
    req.metadata.silent = true;
    let fallback = LocaleFallbacker::new_without_data();
    let mut it = fallback
        .for_config(M::INFO.fallback_config)
        .fallback_for(locale);
    loop {
        let id = DataIdentifierBorrowed::for_marker_attributes_and_locale(
            req.id.marker_attributes,
            it.get(),
        );
        let result = SegmenterData.load(DataRequest {
            id,
            metadata: req.metadata,
        });
        if result.is_ok() || it.get().is_unknown() {
            return result;
        }
        it.step();
    }
}

macro_rules! provider {
    ($($marker:ty),+ $(,)?) => {
        $(impl DataProvider<$marker> for CollationData {
            fn load(&self, req: DataRequest) -> Result<DataResponse<$marker>, DataError> {
                load_collation(req)
            }
        })+
    }
}

provider!(
    CollationDiacriticsV1,
    CollationMetadataV1,
    CollationReorderingV1,
    CollationTailoringV1,
);

macro_rules! singleton {
    ($($marker:ty),+ $(,)?) => {
        $(impl DataProvider<$marker> for CollationData {
            fn load(&self, req: DataRequest) -> Result<DataResponse<$marker>, DataError> {
                SegmenterData.load(req)
            }
        })+
    }
}

singleton!(
    icu_collator::provider::CollationRootV1,
    icu_collator::provider::CollationJamoV1,
    icu_collator::provider::CollationSpecialPrimariesV1,
    icu_normalizer::provider::NormalizerNfdDataV1,
    icu_normalizer::provider::NormalizerNfdTablesV1,
);

#[repr(C)]
pub struct Resolved {
    sensitivity: u8,
    punctuation: u8,
    numeric: u8,
    case_first: u8,
}

/// # Safety
/// A nonempty locale span must contain `len` initialized bytes in one
/// allocation, be no larger than `isize::MAX`, and remain immutable for the
/// call. `resolved` must be non-null, aligned, and writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn node_icu4x_collator_new(
    locale: *const u8,
    len: usize,
    sensitivity: u8,
    punctuation: u8,
    resolved: *mut Resolved,
) -> *mut Collator {
    panic::catch_unwind(|| {
        // SAFETY: the caller supplies the readable, immutable locale span.
        let mut locale = std::str::from_utf8(unsafe { input(locale, len) })
            .ok()?
            .parse::<Locale>()
            .ok()?;
        if locale.extensions.unicode.keywords.get(&key!("va")) == Some(&value!("posix")) {
            locale.id.variants = Variants::from_variant(variant!("posix"));
        }
        let preferences = CollatorPreferences::from(locale);
        let mut options = CollatorOptions::default();
        options.strength = match sensitivity {
            1 | 3 => Some(Strength::Primary),
            2 => Some(Strength::Secondary),
            4 => Some(Strength::Tertiary),
            _ => None,
        };
        options.case_level = (sensitivity == 3).then_some(CaseLevel::On);
        options.alternate_handling = match punctuation {
            1 => Some(AlternateHandling::NonIgnorable),
            2 => Some(AlternateHandling::Shifted),
            _ => None,
        };
        let collator = Collator::try_new_unstable(&CollationData, preferences, options).ok()?;
        let opts = collator.as_borrowed().resolved_options();
        let result = Resolved {
            sensitivity: match opts.strength {
                Strength::Primary if opts.case_level == CaseLevel::On => 3,
                Strength::Primary => 1,
                Strength::Secondary => 2,
                _ => 4,
            },
            punctuation: u8::from(opts.alternate_handling == AlternateHandling::Shifted),
            numeric: u8::from(opts.numeric == CollationNumericOrdering::True),
            case_first: match opts.case_first {
                CollationCaseFirst::Upper => 1,
                CollationCaseFirst::Lower => 2,
                _ => 0,
            },
        };
        // SAFETY: the caller supplies the aligned, writable result slot.
        unsafe { resolved.write(result) };
        Some(Box::into_raw(Box::new(collator)))
    })
    .ok()
    .flatten()
    .unwrap_or(std::ptr::null_mut())
}

/// # Safety
/// Both nonempty spans must be initialized and immutable for the call, each
/// contained in one allocation and no larger than `isize::MAX`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn node_icu4x_collation_valid(
    locale: *const u8,
    len: usize,
    collation: *const u8,
    collation_len: usize,
) -> bool {
    panic::catch_unwind(|| {
        // SAFETY: the caller supplies the readable, immutable locale span.
        let locale = std::str::from_utf8(unsafe { input(locale, len) })
            .ok()?
            .parse::<Locale>()
            .ok()?;
        // SAFETY: the caller supplies the readable, immutable collation span.
        let collation = std::str::from_utf8(unsafe { input(collation, collation_len) }).ok()?;
        if matches!(collation, "" | "standard" | "search") {
            return None;
        }
        let id =
            CollationTailoringV1::make_locale(CollatorPreferences::from(locale).locale_preferences);
        let attrs = DataMarkerAttributes::try_from_str(collation).ok()?;
        load_collation::<CollationMetadataV1>(DataRequest {
            id: DataIdentifierBorrowed::for_marker_attributes_and_locale(attrs, &id),
            ..Default::default()
        })
        .ok()
    })
    .ok()
    .flatten()
    .is_some()
}

/// # Safety
/// `collator` must be a live handle returned by `node_icu4x_collator_new`.
/// The caller transfers ownership back to Rust exactly once and must not use
/// the handle again or call this while a comparison is borrowing it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn node_icu4x_collator_drop(collator: *mut Collator) {
    // SAFETY: the caller returns exclusive ownership of the boxed handle.
    drop(unsafe { Box::from_raw(collator) });
}

/// # Safety
/// A nonempty span must be aligned and hold `len` initialized values in one
/// allocation, occupying at most `isize::MAX` bytes, immutable for `'a`.
unsafe fn input<'a, T>(ptr: *const T, len: usize) -> &'a [T] {
    if len == 0 {
        &[]
    } else {
        // SAFETY: the nonempty span meets the slice preconditions by contract.
        unsafe { slice::from_raw_parts(ptr, len) }
    }
}

/// # Safety
/// `collator` must remain live throughout the call. Each nonempty input must
/// be an aligned, initialized span of UTF-16 units or Latin-1 bytes according
/// to its flag, contained in one allocation and at most `isize::MAX` bytes.
/// Input memory must not change during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn node_icu4x_collator_compare(
    collator: *const Collator,
    left: *const u8,
    left_len: usize,
    left_latin1: bool,
    right: *const u8,
    right_len: usize,
    right_latin1: bool,
) -> i32 {
    let ordering = panic::catch_unwind(|| {
        // SAFETY: the caller retains the live handle for this comparison.
        let collator = unsafe { &*collator }.as_borrowed();
        let left16 = || {
            // SAFETY: this conversion is only used when left_latin1 is false.
            unsafe { input(left.cast::<u16>(), left_len) }
        };
        let right16 = || {
            // SAFETY: this conversion is only used when right_latin1 is false.
            unsafe { input(right.cast::<u16>(), right_len) }
        };
        let left8 = || {
            // SAFETY: this conversion is only used when left_latin1 is true.
            unsafe { input(left, left_len) }
        };
        let right8 = || {
            // SAFETY: this conversion is only used when right_latin1 is true.
            unsafe { input(right, right_len) }
        };
        let malformed =
            |units: &[u16]| char::decode_utf16(units.iter().copied()).any(|c| c.is_err());
        match (left_latin1, right_latin1) {
            (true, true) => collator.compare_latin1(left8(), right8()),
            (true, false) if malformed(right16()) => collator.compare_wtf16(
                &left8().iter().copied().map(u16::from).collect::<Vec<_>>(),
                right16(),
            ),
            (true, false) => collator.compare_latin1_utf16(left8(), right16()),
            (false, true) if malformed(left16()) => collator.compare_wtf16(
                left16(),
                &right8().iter().copied().map(u16::from).collect::<Vec<_>>(),
            ),
            (false, true) => collator.compare_latin1_utf16(right8(), left16()).reverse(),
            (false, false) if malformed(left16()) || malformed(right16()) => {
                collator.compare_wtf16(left16(), right16())
            }
            (false, false) => collator.compare_utf16(left16(), right16()),
        }
    });
    match ordering {
        Ok(Ordering::Less) => -1,
        Ok(Ordering::Equal) => 0,
        Ok(Ordering::Greater) => 1,
        Err(_) => 2,
    }
}
