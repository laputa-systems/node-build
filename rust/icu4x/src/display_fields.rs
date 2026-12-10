use std::{ffi::c_char, ptr, slice, str};

include!(concat!(env!("NODE_ICU4X_DATA"), "/display_fields.rs"));

const FIELDS: [&str; 12] = [
    "era", "year", "quarter", "month", "weekOfYear", "weekday",
    "day", "dayPeriod", "hour", "minute", "second", "timeZoneName",
];

#[repr(C)]
pub struct DisplayField {
    data: *const c_char,
    length: usize,
}

fn label(mut locale: &str, width: usize, field: &str) -> Option<&'static str> {
    if width >= 3 {
        return None;
    }
    let field = FIELDS.iter().position(|&code| code == field)?;
    let column = width * FIELDS.len() + field;
    locale = locale.split("-u-").next()?;
    loop {
        if let Ok(index) = LOCALES.binary_search_by_key(&locale, |&(key, _)| key) {
            return Some(LABELS[usize::from(ROWS[LOCALES[index].1][column])]);
        }
        locale = match locale.rsplit_once('-') {
            Some((parent, _)) => parent,
            None if locale != "und" => "und",
            None => return None,
        };
    }
}

/// Returns a static UTF-8 name, or a null pointer for invalid input.
///
/// # Safety
/// Each non-null input with nonzero length must reference that many
/// initialized bytes in one allocation and stay readable for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn node_icu4x_display_field(
    locale: *const c_char, locale_len: usize,
    field: *const c_char, field_len: usize, width: u32,
) -> DisplayField {
    let missing = DisplayField { data: ptr::null(), length: 0 };
    if locale.is_null() || locale_len == 0 || locale_len > isize::MAX as usize
        || field.is_null() || field_len == 0 || field_len > isize::MAX as usize
    {
        return missing;
    }
    // SAFETY: both byte ranges are readable for the call.
    let (locale, field) = unsafe {
        (slice::from_raw_parts(locale.cast(), locale_len),
         slice::from_raw_parts(field.cast(), field_len))
    };
    match str::from_utf8(locale).ok().zip(str::from_utf8(field).ok())
        .and_then(|(locale, field)| label(locale, width as usize, field))
    {
        Some(text) => DisplayField { data: text.as_ptr().cast(), length: text.len() },
        None => missing,
    }
}
