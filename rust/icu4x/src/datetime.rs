use std::{
    borrow::Cow,
    ffi::{c_char, c_void},
    fmt, panic, slice, str,
    sync::OnceLock,
};

use fixed_decimal::Decimal;
use icu_calendar::cal::{
    Buddhist, ChineseTraditional, Coptic, Ethiopian, EthiopianEraStyle, Gregorian, Hebrew, Hijri,
    Indian, Japanese, KoreanTraditional, Persian, Roc,
    hijri::{TabularAlgorithmEpoch, TabularAlgorithmLeapYears},
};
use icu_calendar::Calendar;
use icu_datetime::{
    DateTimeFormatterPreferences,
    fieldsets::enums::CompositeFieldSet,
    input::{DateTime, ZonedDateTime},
    pattern::{DateTimePattern, FixedCalendarDateTimeNames},
    scaffold::CldrCalendar,
};
use icu_decimal::{DecimalFormatter, options::GroupingStrategy};
use icu_locale_core::Locale;
use icu_locale_core::extensions::unicode::key;
use icu_provider::DataProvider;
use icu_time::zone::{IanaParser, TimeZone, UtcOffset};
use writeable::{Part, PartsWrite, TryWriteable};

use crate::{SegmenterData, relative::RelativeData};

type Emit = unsafe extern "C" fn(*mut c_void, *const c_char, usize, *const c_char, usize);
type EmitRange = unsafe extern "C" fn(*mut c_void, u8, *const c_char, usize, *const c_char, usize);

include!(concat!(env!("NODE_ICU4X_DATA"), "/date_range_patterns.rs"));
include!(concat!(env!("NODE_ICU4X_DATA"), "/date_patterns.rs"));

fn date_pattern(locale: &str, calendar: &str, key: &str) -> Option<&'static str> {
    [(locale, calendar), ("en", calendar), ("und", calendar),
     (locale, "gregory"), ("en", "gregory"), ("und", "gregory")]
        .into_iter()
        .find_map(|(locale, calendar)| {
            DATE_PATTERNS.binary_search_by_key(&(locale, calendar, key), |&(key, _)| key)
                .ok().map(|index| DATE_PATTERNS[index].1)
        })
}

fn field_group(field: u8) -> u8 {
    match field {
        b'L' => b'M',
        b'c' | b'e' => b'E',
        b'K' => b'h',
        b'k' => b'H',
        b'b' => b'B',
        b'O' | b'v' => b'z',
        _ => field,
    }
}

fn pattern_fields(text: &str) -> impl Iterator<Item = (usize, usize, u8)> + '_ {
    let mut quoted = false;
    let mut index = 0;
    let bytes = text.as_bytes();
    std::iter::from_fn(move || {
        while let Some(&field) = bytes.get(index) {
            let start = index;
            index += 1;
            if field == b'\'' {
                quoted = !quoted;
            } else if !quoted && field.is_ascii_alphabetic() {
                while bytes.get(index) == Some(&field) {
                    index += 1;
                }
                return Some((start, index, field));
            }
        }
        None
    })
}

fn select_components(locale: &str, calendar: &str, skeleton: &str) -> String {
    let runs: Vec<_> = pattern_fields(skeleton).collect();
    let find = |group| runs.iter().find(|&&(_, _, field)| field_group(field) == group);
    let normalized = |text: &str| {
        let mut fields: Vec<_> = pattern_fields(text)
            .map(|(start, end, field)| (field_group(field), end - start))
            .collect();
        fields.sort_unstable();
        fields
    };
    let wanted = normalized(skeleton);
    let matched = [locale, "en", "und"].into_iter().filter_map(|loc| {
        let start = DATE_PATTERNS.partition_point(|&((l, c, _), _)| (l, c) < (loc, calendar));
        DATE_PATTERNS[start..].iter()
            .take_while(|&&((l, c, _), _)| (l, c) == (loc, calendar))
            .filter_map(|&((_, _, key), pattern)| {
                if key.contains('-') { return None; }
                let fields = normalized(key);
                if !wanted.iter().map(|&(field, _)| field).eq(fields.iter().map(|&(field, _)| field)) {
                    return None;
                }
                let cost: usize = wanted.iter().zip(fields)
                    .map(|(&(_, a), (_, b))| a.abs_diff(b)).sum();
                Some((cost, pattern))
            }).min_by_key(|&(cost, _)| cost)
    }).next();
    if let Some((_, template)) = matched {
        let mut output = String::new();
        let mut tail = 0;
        for (start, end, field) in pattern_fields(template) {
            output.push_str(&template[tail..start]);
            if let Some(&(a, b, requested)) = find(field_group(field)) {
                let width = if matches!(field, b'h' | b'H' | b'k' | b'K' | b'm' | b's') {
                    (end - start).max(b - a)
                } else {
                    b - a
                };
                let symbol = if matches!(requested, b'K' | b'k' | b'O' | b'v') {
                    requested
                } else {
                    field
                };
                output.extend(std::iter::repeat_n(char::from(symbol), width));
            } else {
                output.push_str(&template[start..end]);
            }
            tail = end;
        }
        output.push_str(&template[tail..]);
        output
    } else {
        runs.iter().map(|&(start, end, _)| &skeleton[start..end]).collect::<Vec<_>>().join(" ")
    }
}

fn select_pattern(locale: &str, calendar: &str, skeleton: &str, date: u8, time: u8) -> Option<String> {
    let calendar = match calendar {
        "iso8601" => "gregory",
        "islamic-rgsa" => "islamic",
        _ => calendar,
    };
    let styles = ["", "full", "long", "medium", "short"];
    let date_style = *styles.get(usize::from(date))?;
    let time_style = *styles.get(usize::from(time))?;
    let pattern = match (date, time) {
        (0, 0) if skeleton.is_empty() => return None,
        (0, 0) => select_components(locale, calendar, skeleton),
        (0, _) => date_pattern(locale, calendar, &format!("time-{time_style}"))?.to_owned(),
        (_, 0) => date_pattern(locale, calendar, &format!("date-{date_style}"))?.to_owned(),
        (_, _) => {
            let date = date_pattern(locale, calendar, &format!("date-{date_style}"))?;
            let time = date_pattern(locale, calendar, &format!("time-{time_style}"))?;
            date_pattern(locale, calendar, &format!("join-{date_style}"))?
                .replace("{1}", date).replace("{0}", time)
        }
    };
    Some(pattern)
}

/// Returns the number of pattern bytes, or -1 if the options are invalid.
/// A short destination is not written.
///
/// # Safety
/// The input and output must be valid for their lengths and not overlap.
/// A null output is allowed with zero capacity to query the length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn node_icu4x_datetime_pattern(
    locale: *const u8, locale_len: usize, skeleton: *const u8, skeleton_len: usize,
    date: u8, time: u8, output: *mut u8, capacity: usize,
) -> isize {
    if locale.is_null() || skeleton.is_null() || locale_len > isize::MAX as usize
        || skeleton_len > isize::MAX as usize || (output.is_null() && capacity != 0)
    {
        return -1;
    }
    panic::catch_unwind(|| {
        let Ok(locale) = Locale::try_from_utf8(unsafe {
            slice::from_raw_parts(locale, locale_len)
        }) else {
            return -1;
        };
        let Ok(skeleton) = str::from_utf8(unsafe {
            slice::from_raw_parts(skeleton, skeleton_len)
        }) else {
            return -1;
        };
        if !skeleton.bytes().all(|byte| byte.is_ascii_alphabetic()) {
            return -1;
        }
        let calendar = locale.extensions.unicode.keywords.get(&key!("ca"))
            .map(ToString::to_string);
        let Some(pattern) = select_pattern(
            &locale.id.to_string(), calendar.as_deref().unwrap_or("gregory"), skeleton, date, time,
        ) else {
            return -1;
        };
        if pattern.len() <= capacity {
            unsafe { std::ptr::copy_nonoverlapping(pattern.as_ptr(), output, pattern.len()) };
        }
        pattern.len() as isize
    }).unwrap_or(-1)
}

#[derive(Default, PartialEq)]
struct Parts {
    text: String,
    fields: Vec<(usize, usize, &'static str)>,
}

impl Parts {
    fn emit(self, mut send: impl FnMut(&str, &str)) {
        let mut end = 0;
        for (start, next, kind) in self.fields {
            if start > end {
                send("literal", &self.text[end..start]);
            }
            send(kind, &self.text[start..next]);
            end = next;
        }
        if end < self.text.len() {
            send("literal", &self.text[end..]);
        }
    }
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

#[allow(deprecated)]
fn render(locale: &Locale, pattern: &str, zone: &str, offset: i32, millis: i64) -> Option<Parts> {
    let calendar = locale.extensions.unicode.keywords.get(&key!("ca"))
        .map(ToString::to_string);
    macro_rules! render_with {
        ($calendar:expr) => {
            render_calendar($calendar, locale, pattern, zone, offset, millis)
        };
    }
    match calendar.as_deref() {
        None | Some("gregory" | "iso8601") => render_with!(Gregorian),
        Some("buddhist") => render_with!(Buddhist),
        Some("chinese") => render_with!(ChineseTraditional::new()),
        Some("coptic") => render_with!(Coptic),
        Some("dangi") => render_with!(KoreanTraditional::new()),
        Some("ethioaa") => render_with!(Ethiopian::new_with_era_style(EthiopianEraStyle::AmeteAlem)),
        Some("ethiopic") => render_with!(Ethiopian::new()),
        Some("hebrew") => render_with!(Hebrew),
        Some("indian") => render_with!(Indian),
        Some("islamic" | "islamic-rgsa") => render_with!(Hijri::new_simulated_mecca()),
        Some("islamic-civil") => render_with!(Hijri::new_tabular(
            TabularAlgorithmLeapYears::TypeII, TabularAlgorithmEpoch::Friday,
        )),
        Some("islamic-tbla") => render_with!(Hijri::new_tabular(
            TabularAlgorithmLeapYears::TypeII, TabularAlgorithmEpoch::Thursday,
        )),
        Some("islamic-umalqura") => render_with!(Hijri::new_umm_al_qura()),
        Some("japanese") => render_with!(Japanese::try_new_unstable(&SegmenterData).ok()?),
        Some("persian") => render_with!(Persian),
        Some("roc") => render_with!(Roc),
        _ => None,
    }
}

fn render_calendar<C: Calendar + CldrCalendar>(
    calendar: C, locale: &Locale, pattern: &str, zone: &str, offset: i32, millis: i64,
) -> Option<Parts>
where
    SegmenterData: DataProvider<C::YearNamesV1> + DataProvider<C::MonthNamesV1>,
{
    static IANA: OnceLock<Option<IanaParser>> = OnceLock::new();
    if offset.unsigned_abs() >= 24 * 3600 {
        return None;
    }
    let mut quoted = false;
    let mut has_zone = false;
    let mut h24 = false;
    for ch in pattern.bytes() {
        if ch == b'\'' {
            quoted = !quoted;
        } else if !quoted {
            has_zone |= matches!(ch, b'z' | b'Z' | b'O' | b'v' | b'V' | b'x' | b'X');
            h24 |= ch == b'k';
        }
    }
    let pattern = if h24 {
        let mut quoted = false;
        Cow::Owned(pattern.chars().map(|ch| {
            if ch == '\'' {
                quoted = !quoted;
            }
            if !quoted && ch == 'k' { 'H' } else { ch }
        }).collect::<String>())
    } else {
        Cow::Borrowed(pattern)
    };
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
        date: local.date.to_calendar(calendar),
        time: local.time,
        zone: zone.with_offset(Some(offset)).at_date_time(DateTime {
            date: local.date,
            time: local.time,
        }),
    };
    let pattern: DateTimePattern = pattern.parse().ok()?;
    let prefs: DateTimeFormatterPreferences = locale.into();
    let mut names =
        FixedCalendarDateTimeNames::<C, CompositeFieldSet>::new_without_number_formatting(
            prefs,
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
    if h24 && local.time.hour.number() == 0 {
        let formatter = DecimalFormatter::try_new_unstable(
            &RelativeData, (&prefs).into(), GroupingStrategy::Never.into(),
        ).ok()?;
        let hour = formatter.format_to_string(&Decimal::from(24));
        if let Some(index) = parts.fields.iter().position(|&(_, _, kind)| kind == "hour") {
            let (start, end, _) = parts.fields[index];
            parts.text.replace_range(start..end, &hour);
            parts.fields[index].1 = start + hour.len();
            for (next_start, next_end, _) in &mut parts.fields[index + 1..] {
                *next_start = *next_start - (end - start) + hour.len();
                *next_end = *next_end - (end - start) + hour.len();
            }
        }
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
        parts.emit(|kind, value| unsafe {
            emit(context, kind.as_ptr().cast(), kind.len(), value.as_ptr().cast(), value.len())
        });
        true
    })
    .unwrap_or(false)
}

fn range_pattern(locale: &Locale) -> &'static str {
    let mut id = locale.id.clone();
    loop {
        let tag = id.to_string();
        if let Ok(index) = DATE_RANGE_PATTERNS.binary_search_by_key(&tag.as_str(), |&(tag, _)| tag) {
            return DATE_RANGE_PATTERNS[index].1;
        }
        if !id.variants.is_empty() {
            id.variants.clear();
        } else if id.region.take().is_none() && id.script.take().is_none() {
            return "{0} – {1}";
        }
    }
}

fn emit_range(locale: &Locale, start: Parts, end: Parts, mut send: impl FnMut(u8, &str, &str)) {
    if start == end {
        start.emit(|kind, value| send(0, kind, value));
        return;
    }
    let pattern = range_pattern(locale);
    let (start_key, end_key, first, second) = if pattern.find("{0}") < pattern.find("{1}") {
        ("{0}", "{1}", (1, start), (2, end))
    } else {
        ("{1}", "{0}", (2, end), (1, start))
    };
    let (prefix, rest) = pattern.split_once(start_key).unwrap();
    let (infix, suffix) = rest.split_once(end_key).unwrap();
    let mut literal = |value: &str| {
        if !value.is_empty() {
            send(0, "literal", value);
        }
    };
    literal(prefix);
    first.1.emit(|kind, value| send(first.0, kind, value));
    if !infix.is_empty() {
        send(0, "literal", infix);
    }
    second.1.emit(|kind, value| send(second.0, kind, value));
    if !suffix.is_empty() {
        send(0, "literal", suffix);
    }
}

/// # Safety
/// Each input references the corresponding number of readable bytes.
/// The callback must not retain the borrowed output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn node_icu4x_format_datetime_range(
    locale: *const c_char,
    locale_len: usize,
    pattern: *const c_char,
    pattern_len: usize,
    zone: *const c_char,
    zone_len: usize,
    start_offset: i32,
    millis_start: i64,
    end_offset: i32,
    millis_end: i64,
    emit: Option<EmitRange>,
    context: *mut c_void,
) -> bool {
    let Some(emit) = emit else { return false };
    let read = |ptr: *const c_char, len| {
        if ptr.is_null() || len > isize::MAX as usize {
            return None;
        }
        str::from_utf8(unsafe { slice::from_raw_parts(ptr.cast(), len) }).ok()
    };
    panic::catch_unwind(|| {
        let Some((locale, start, end)) = (|| {
            let locale = read(locale, locale_len)?.parse().ok()?;
            let pattern = read(pattern, pattern_len)?;
            let zone = read(zone, zone_len)?;
            let start = render(&locale, pattern, zone, start_offset, millis_start)?;
            let end = render(&locale, pattern, zone, end_offset, millis_end)?;
            Some((locale, start, end))
        })() else {
            return false;
        };
        emit_range(&locale, start, end, |source, kind, value| unsafe {
            emit(context, source, kind.as_ptr().cast(), kind.len(), value.as_ptr().cast(), value.len())
        });
        true
    })
    .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selects_locked_calendar_patterns() {
        let pattern = select_pattern("en", "hebrew", "", 1, 0).unwrap();
        let locale = "en-u-ca-hebrew".parse().unwrap();
        assert_eq!(render(&locale, &pattern, "UTC", 0, 0).unwrap().text,
                   "Thursday, 23 Tevet 5730");
        assert_eq!(select_pattern("en", "iso8601", "yMd", 0, 0).as_deref(), Some("M/d/y"));
        assert!(select_pattern("en", "gregory", "", 5, 0).is_none());
    }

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
    fn h24_uses_localized_midnight_and_preserves_literals() {
        let locale = "en".parse().unwrap();
        assert_eq!(
            render(&locale, "'k' k:mm", "UTC", 0, 0).unwrap().text,
            "k 24:00"
        );
        assert_eq!(render(&locale, "kk:mm", "UTC", 0, 3_600_000).unwrap().text, "01:00");
        let locale = "en-u-nu-arab".parse().unwrap();
        let mut fields = Vec::new();
        render(&locale, "k:mm", "UTC", 0, 0).unwrap()
            .emit(|kind, value| fields.push((kind.to_owned(), value.to_owned())));
        assert_eq!(fields, [
            ("hour".into(), "٢٤".into()),
            ("literal".into(), ":".into()),
            ("minute".into(), "٠٠".into()),
        ]);
    }

    #[test]
    fn renders_non_gregorian_years() {
        for (calendar, year) in [("buddhist", "2513"), ("hebrew", "5730"),
                                 ("islamic-civil", "1389"), ("japanese", "45")] {
            let locale = format!("en-u-ca-{calendar}").parse().unwrap();
            let parts = render(&locale, "y", "UTC", 0, 0).unwrap();
            assert_eq!(parts.text, year, "{calendar}");
            assert_eq!(parts.fields, [(0, year.len(), "year")]);
        }
    }

    #[test]
    fn islamic_rgsa_uses_simulated_mecca() {
        let render_day = |tag: &str| {
            render(&tag.parse().unwrap(), "d", "UTC", 0, 0).unwrap().text
        };
        assert_eq!(render_day("en-u-ca-islamic-rgsa"), render_day("en-u-ca-islamic"));
    }

    #[test]
    fn range_tags_endpoints_and_collapses_equal_display_values() {
        let locale = "en".parse().unwrap();
        let day = |millis| render(&locale, "d", "UTC", 0, millis).unwrap();
        let parts = |start, end| {
            let mut parts = Vec::new();
            emit_range(&locale, day(start), day(end), |source, kind, value| {
                parts.push((source, kind.to_owned(), value.to_owned()));
            });
            parts
        };
        assert_eq!(parts(0, 1), [(0, "day".into(), "1".into())]);
        assert_eq!(
            parts(0, 86_400_000),
            [
                (1, "day".into(), "1".into()),
                (0, "literal".into(), " – ".into()),
                (2, "day".into(), "2".into()),
            ]
        );
    }
}
