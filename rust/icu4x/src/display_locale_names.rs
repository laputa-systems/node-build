use std::ffi::c_char;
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
    labels: &[&'static str], rows: &[[u16; N]], locales: &[(&str, (usize, usize))],
) -> Option<&'static str> {
    let column = codes.binary_search(&code).ok()?;
    locale = locale.split("-u-").next()?;
    loop {
        if let Ok(index) = locales.binary_search_by_key(&locale, |&(key, _)| key) {
            let (full_row, short_row) = locales[index].1;
            let id = rows[if short { short_row } else { full_row }][column];
            return (id != 0).then(|| labels[usize::from(id)]);
        }
        locale = match locale.rsplit_once('-') {
            Some((parent, _)) => parent,
            None if locale != "und" => "und",
            None => return None,
        };
    }
}

/// Returns a static UTF-8 label, or a null pointer for missing or invalid input.
///
/// # Safety
/// Non-null pointers with lengths in 1..=isize::MAX must reference initialized
/// bytes in one allocation and stay readable for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn node_icu4x_display_locale_name(
    locale: *const c_char, locale_len: usize,
    code: *const c_char, code_len: usize, calendar: bool, short: bool,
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
    let label = if calendar {
        name(locale, code, short, calendar::CODES, calendar::LABELS, calendar::ROWS, calendar::LOCALES)
    } else {
        name(locale, code, short, region::CODES, region::LABELS, region::ROWS, region::LOCALES)
    };
    match label {
        Some(text) => DisplayLocaleName { data: text.as_ptr().cast(), length: text.len() },
        None => missing,
    }
}
