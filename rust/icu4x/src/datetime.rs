use std::{
    ffi::{c_char, c_void},
    fmt, panic, slice, str,
    sync::OnceLock,
};

use icu_calendar::Gregorian;
use icu_datetime::{
    fieldsets::enums::CompositeFieldSet,
    input::{DateTime, ZonedDateTime},
    pattern::{DateTimePattern, FixedCalendarDateTimeNames},
};
use icu_locale_core::Locale;
use icu_time::zone::{IanaParser, TimeZone, UtcOffset};
use writeable::{Part, PartsWrite, TryWriteable};

use crate::{SegmenterData, relative::RelativeData};

type Emit = unsafe extern "C" fn(*mut c_void, *const c_char, usize, *const c_char, usize);

#[derive(Default)]
struct Parts {
    text: String,
    fields: Vec<(usize, usize, &'static str)>,
}

impl fmt::Write for Parts {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.text.push_str(text);
        Ok(())
    }
}

impl PartsWrite for Parts {
    type SubPartsWrite = Self;

    fn with_part(
        &mut self,
        part: Part,
        mut write: impl FnMut(&mut Self) -> fmt::Result,
    ) -> fmt::Result {
        let start = self.text.len();
        let first = self.fields.len();
        write(self)?;
        let end = self.text.len();
        if start == end {
            self.fields.truncate(first);
            return Ok(());
        }
        if part == icu_datetime::parts::SECOND && self.fields.len() > first {
            self.fields
                .insert(first, (start, self.fields[first].0, "second"));
        } else if part.category == "datetime" {
            self.fields.truncate(first);
            self.fields.push((start, end, part.value));
        } else if part == icu_decimal::parts::FRACTION {
            self.fields.push((start, end, "fractionalSecond"));
        } else if part == icu_decimal::parts::DECIMAL {
            self.fields.push((start, end, "literal"));
        }
        Ok(())
    }
}

fn render(locale: &Locale, pattern: &str, zone: &str, offset: i32, millis: i64) -> Option<Parts> {
    static IANA: OnceLock<Option<IanaParser>> = OnceLock::new();
    let mut quoted = false;
    let mut has_zone = false;
    if offset.unsigned_abs() >= 24 * 3600
        || pattern.bytes().any(|ch| {
            if ch == b'\'' {
                quoted = !quoted;
            }
            has_zone |= !quoted && matches!(ch, b'z' | b'Z' | b'O' | b'v' | b'V' | b'x' | b'X');
            !quoted && ch == b'k'
        })
    {
        return None;
    }
    let offset = UtcOffset::from_seconds_unchecked(offset);
    let local = ZonedDateTime::from_epoch_milliseconds_and_utc_offset(millis, offset);
    let zone = if zone.is_empty() {
        TimeZone::UNKNOWN
    } else {
        IANA.get_or_init(|| IanaParser::try_new_unstable(&SegmenterData).ok())
            .as_ref()?
            .as_borrowed()
            .parse(zone)
    };
    let datetime = ZonedDateTime {
        date: local.date.to_calendar(Gregorian),
        time: local.time,
        zone: zone.with_offset(Some(offset)).at_date_time(DateTime {
            date: local.date,
            time: local.time,
        }),
    };
    let pattern: DateTimePattern = pattern.parse().ok()?;
    let mut names =
        FixedCalendarDateTimeNames::<Gregorian, CompositeFieldSet>::new_without_number_formatting(
            locale.into(),
        );
    let formatter = names.load_for_pattern(&RelativeData, &pattern).ok()?;
    let mut parts = Parts::default();
    formatter
        .format(&datetime)
        .try_write_to_parts(&mut parts)
        .ok()?
        .ok()?;
    if has_zone
        && !parts
            .fields
            .iter()
            .any(|&(_, _, field)| field == icu_datetime::parts::TIME_ZONE_NAME.value)
    {
        return None;
    }
    Some(parts)
}

/// # Safety
/// Each input references the corresponding number of readable bytes.
/// The callback must not retain the borrowed output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn node_icu4x_format_datetime(
    locale: *const c_char,
    locale_len: usize,
    pattern: *const c_char,
    pattern_len: usize,
    zone: *const c_char,
    zone_len: usize,
    offset: i32,
    millis: i64,
    emit: Option<Emit>,
    context: *mut c_void,
) -> bool {
    let Some(emit) = emit else { return false };
    if [locale, pattern, zone].iter().any(|ptr| ptr.is_null())
        || [locale_len, pattern_len, zone_len]
            .iter()
            .any(|&len| len > isize::MAX as usize)
    {
        return false;
    }
    panic::catch_unwind(|| {
        let read = |ptr: *const c_char, len| {
            str::from_utf8(unsafe { slice::from_raw_parts(ptr.cast(), len) }).ok()
        };
        let Some(parts) = (|| {
            render(
                &read(locale, locale_len)?.parse().ok()?,
                read(pattern, pattern_len)?,
                read(zone, zone_len)?,
                offset,
                millis,
            )
        })() else {
            return false;
        };
        let mut end = 0;
        let send = |kind: &str, value: &str| {
            if !value.is_empty() {
                unsafe {
                    emit(
                        context,
                        kind.as_ptr().cast(),
                        kind.len(),
                        value.as_ptr().cast(),
                        value.len(),
                    )
                }
            }
        };
        for (start, next, kind) in parts.fields {
            send("literal", &parts.text[end..start]);
            send(kind, &parts.text[start..next]);
            end = next;
        }
        send("literal", &parts.text[end..]);
        true
    })
    .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gregorian_named_zone_and_fractional_seconds() {
        let output = render(
            &"en".parse().unwrap(),
            "MMMM d, y HH:mm:ss.SSS zzzz",
            "America/New_York",
            -18_000,
            123,
        )
        .unwrap();
        assert_eq!(
            output.text,
            "December 31, 1969 19:00:00.123 Eastern Standard Time"
        );
        assert!(
            output
                .fields
                .iter()
                .any(|&(start, end, field)| field == "fractionalSecond"
                    && &output.text[start..end] == "123")
        );
    }

    #[test]
    fn unsupported_h24_is_not_rendered_as_a_literal() {
        let locale = "en".parse().unwrap();
        assert!(render(&locale, "kk:mm", "UTC", 0, 0).is_none());
        assert_eq!(
            render(&locale, "'k' HH:mm", "UTC", 0, 0).unwrap().text,
            "k 00:00"
        );
    }
}
