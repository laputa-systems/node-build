use std::ffi::{c_char, c_void};
use std::ptr;
use std::slice;
use std::str;

include!(concat!(env!("NODE_ICU4X_DATA"), "/display_locale_names.rs"));

#[repr(C)]
#[derive(Debug)]
pub struct DisplayLocaleName {
    data: *const c_char,
    length: usize,
}

fn name<const N: usize>(
    mut locale: &str, code: &str, short: bool, codes: &[&str],
    labels: (&'static str, &[u32]), rows: &[[u16; N]], locales: &[(&str, (usize, usize))],
) -> Option<&'static str> {
    let column = codes.binary_search(&code).ok()?;
    locale = locale.split("-u-").next()?;
    loop {
        if let Ok(index) = locales.binary_search_by_key(&locale, |&(key, _)| key) {
            let (full_row, short_row) = locales[index].1;
            let id = usize::from(rows[if short { short_row } else { full_row }][column]);
            return (id != 0).then(|| &labels.0[labels.1[id] as usize..labels.1[id + 1] as usize]);
        }
        locale = match locale.rsplit_once('-') {
            Some((parent, _)) => parent,
            None if locale != "und" => "und",
            None => return None,
        };
    }
}

fn language_label(locale: &str, code: &str, short: bool) -> Option<&'static str> {
    name(locale, code, short, language::CODES, (language::LABELS, language::LABEL_OFFSETS),
         language::ROWS, language::LOCALES)
}

fn combine(pattern: &str, first: &str, second: &str) -> Option<String> {
    let (prefix, suffix) = pattern.split_once("{0}")?;
    let (middle, suffix) = suffix.split_once("{1}")?;
    Some([prefix, first, middle, second, suffix].concat())
}

fn display_language(locale: &str, id: &str, short: bool, dialect: bool,
                    fallback: bool, has_language_data: bool, has_region_data: bool) -> Option<String> {
    let mut fields = id.split('_').peekable();
    let lang = fields.next().filter(|s| !s.is_empty()).unwrap_or("root");
    let mut script = fields.next_if(|s| s.len() == 4);
    let mut region = fields.next_if(|s| s.is_empty() || s.len() <= 3).filter(|s| !s.is_empty());
    let variant = fields.collect::<Vec<_>>().join("_");
    let mut base = None;
    if has_language_data && dialect {
        match (script, region) {
            (Some(s), Some(r)) => {
                base = language_label(locale, &format!("{lang}-{s}-{r}"), short);
                if base.is_some() {
                    script = None;
                    region = None;
                }
            }
            (Some(s), None) => {
                base = language_label(locale, &format!("{lang}-{s}"), short);
                if base.is_some() {
                    script = None;
                }
            }
            (None, Some(r)) => {
                base = language_label(locale, &format!("{lang}-{r}"), short);
                if base.is_some() {
                    region = None;
                }
            }
            (None, None) => {}
        }
    }
    let base = base.or_else(|| has_language_data.then(|| language_label(locale, lang, short)).flatten())
        .or(fallback.then_some(lang))?;

    let separator = if has_language_data {
        name(locale, "localeSeparator", false, pattern::CODES, (pattern::LABELS, pattern::LABEL_OFFSETS),
             pattern::ROWS, pattern::LOCALES)
    } else { None }.unwrap_or("{0}, {1}");
    let mut remainder = String::new();
    for (subtag, label) in [
        (script, script.filter(|_| has_language_data).and_then(|s|
            name(locale, s, short, script::CODES, (script::LABELS, script::LABEL_OFFSETS), script::ROWS, script::LOCALES))),
        (region, region.filter(|_| has_region_data).and_then(|r|
            name(locale, r, short, region::CODES, (region::LABELS, region::LABEL_OFFSETS), region::ROWS, region::LOCALES))),
        ((!variant.is_empty()).then_some(variant.as_str()), has_language_data.then(||
            name(locale, &variant, false, variant::CODES, (variant::LABELS, variant::LABEL_OFFSETS),
                 variant::ROWS, variant::LOCALES)
        ).flatten()),
    ] {
        if let Some(subtag) = subtag {
            let label = label.or(fallback.then_some(subtag))?;
            remainder = if remainder.is_empty() { label.to_owned() } else {
                combine(separator, &remainder, label)?
            };
        }
    }
    if remainder.is_empty() {
        return Some(base.to_owned());
    }
    let pattern = if has_language_data {
        name(locale, "localePattern", false, pattern::CODES, (pattern::LABELS, pattern::LABEL_OFFSETS),
             pattern::ROWS, pattern::LOCALES)
    } else { None }.unwrap_or("{0} ({1})");
    let remainder = if pattern.contains('（') {
        remainder.replace('（', "［").replace('）', "］")
    } else {
        remainder.replace('(', "[").replace(')', "]")
    };
    combine(pattern, base, &remainder)
}

type DisplayLanguageSink = unsafe extern "C" fn(*mut c_void, *const c_char, usize);

/// Sends the composed UTF-8 name to the callback, or returns false for a missing name.
///
/// # Safety
/// Both ranges must be initialized, valid for reads, and contained in single
/// allocations for the call. The callback must not unwind or retain the bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn node_icu4x_display_language(
    locale: *const c_char, locale_len: usize, id: *const c_char, id_len: usize,
    short: bool, dialect: bool, fallback: bool, has_language_data: bool, has_region_data: bool,
    sink: DisplayLanguageSink, context: *mut c_void,
) -> bool {
    if locale.is_null() || id.is_null() || locale_len > isize::MAX as usize || id_len > isize::MAX as usize {
        return false;
    }
    std::panic::catch_unwind(|| {
        // SAFETY: The caller provides both readable byte ranges.
        let locale = unsafe { slice::from_raw_parts(locale.cast(), locale_len) };
        // SAFETY: The id range is readable even when its length is zero.
        let id = unsafe { slice::from_raw_parts(id.cast(), id_len) };
        let (Ok(locale), Ok(id)) = (str::from_utf8(locale), str::from_utf8(id)) else {
            return false;
        };
        let Some(result) = display_language(locale, id, short, dialect, fallback, has_language_data, has_region_data) else {
            return false;
        };
        // SAFETY: The callback borrows the UTF-8 result for this call only.
        unsafe { sink(context, result.as_ptr().cast(), result.len()) };
        true
    }).unwrap_or(false)
}

/// Returns a static UTF-8 label, or a null pointer for missing or invalid input.
///
/// # Safety
/// Non-null pointers with lengths in 1..=isize::MAX must reference initialized
/// bytes in one allocation and stay readable for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn node_icu4x_display_locale_name(
    locale: *const c_char, locale_len: usize,
    code: *const c_char, code_len: usize, kind: u32, short: bool,
) -> DisplayLocaleName {
    let missing = DisplayLocaleName { data: ptr::null(), length: 0 };
    if locale.is_null() || locale_len == 0 || locale_len > isize::MAX as usize
        || code.is_null() || code_len == 0 || code_len > isize::MAX as usize
    {
        return missing;
    }
    // SAFETY: The locale byte range is readable for this call.
    let locale = unsafe { slice::from_raw_parts(locale.cast(), locale_len) };
    // SAFETY: The code byte range is readable for this call.
    let code = unsafe { slice::from_raw_parts(code.cast(), code_len) };
    let (Ok(locale), Ok(code)) = (str::from_utf8(locale), str::from_utf8(code)) else {
        return missing;
    };
    let label = match kind {
        0 => name(locale, code, short, region::CODES, (region::LABELS, region::LABEL_OFFSETS),
                  region::ROWS, region::LOCALES),
        1 => name(locale, code, short, calendar::CODES, (calendar::LABELS, calendar::LABEL_OFFSETS),
                  calendar::ROWS, calendar::LOCALES),
        2 => name(locale, code, short, script::CODES, (script::LABELS, script::LABEL_OFFSETS),
                  script::ROWS, script::LOCALES),
        3 => name(locale, code, false, currency::CODES, (currency::LABELS, currency::LABEL_OFFSETS),
                  currency::ROWS, currency::LOCALES),
        _ => None,
    };
    match label {
        Some(text) => DisplayLocaleName { data: text.as_ptr().cast(), length: text.len() },
        None => missing,
    }
}
