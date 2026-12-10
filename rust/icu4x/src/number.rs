use std::{ffi::{c_char, c_void}, fmt, panic, slice, str};

use fixed_decimal::{
    Decimal, RoundingIncrement, SignDisplay, SignedRoundingMode, UnsignedRoundingMode,
};
use icu_decimal::{DecimalFormatter, options::GroupingStrategy, parts,
    provider::{DecimalDigitsV1, DecimalSymbolsV1}};
use icu_locale_core::Locale;
use icu_locale_core::extensions::unicode::key;
use icu_provider::prelude::*;
use writeable::{Part, PartsWrite, Writeable};

use crate::relative::RelativeData;

include!(concat!(env!("NODE_ICU4X_DATA"), "/numbering_digits.rs"));
include!(concat!(env!("NODE_ICU4X_DATA"), "/number_affixes.rs"));

#[derive(Clone, Copy)]
struct Affixes(&'static str, &'static str, &'static str, &'static str, &'static str);

fn affixes(locale: &Locale, system: &str) -> Affixes {
    let lookup = |locale: &str, system: &str| {
        NUMBER_AFFIXES.binary_search_by(|(key, _)| key.cmp(&(locale, system)))
            .ok().map(|index| NUMBER_AFFIXES[index].1)
    };
    let mut id = locale.id.clone();
    let local = loop {
        let tag = id.to_string();
        if let Some(value) = lookup(&tag, system) {
            return value;
        }
        if let Some(value) = lookup(&tag, "latn") {
            break value;
        }
        if !id.variants.is_empty() {
            id.variants.clear();
        } else if id.region.take().is_none() && id.script.take().is_none() {
            break lookup("und", "latn").unwrap_or(Affixes("#,##0%", "%", "E", "∞", "NaN"));
        }
    };
    match system {
        "arab" => Affixes(local.0, "٪\u{061c}", "اس", local.3, local.4),
        "arabext" => Affixes(local.0, "٪", "×۱۰^", local.3, local.4),
        _ => local,
    }
}

struct NumberData;

impl DataProvider<DecimalDigitsV1> for NumberData {
    fn load(&self, req: DataRequest) -> Result<DataResponse<DecimalDigitsV1>, DataError> {
        let system = req.id.marker_attributes.as_str();
        let index = NUMBERING_DIGITS.binary_search_by_key(&system, |&(name, _)| name)
            .map_err(|_| DataErrorKind::IdentifierNotFound.with_req(DecimalDigitsV1::INFO, req))?;
        Ok(DataResponse {
            metadata: Default::default(),
            payload: DataPayload::from_owned(NUMBERING_DIGITS[index].1),
        })
    }
}

impl DataProvider<DecimalSymbolsV1> for NumberData {
    fn load(&self, req: DataRequest) -> Result<DataResponse<DecimalSymbolsV1>, DataError> {
        let result = RelativeData.load(req);
        if !matches!(req.id.marker_attributes.as_str(), "arab" | "arabext")
            || !matches!(&result, Err(error) if error.kind == DataErrorKind::IdentifierNotFound)
        {
            return result;
        }
        let default: DataResponse<DecimalSymbolsV1> = RelativeData.load(DataRequest {
            id: DataIdentifierBorrowed::for_locale(req.id.locale),
            metadata: req.metadata,
        })?;
        let (plus, minus) = if req.id.marker_attributes.as_str() == "arab" {
            ("\u{061c}+", "\u{061c}-")
        } else {
            ("\u{200e}+\u{200e}", "\u{200e}-\u{200e}")
        };
        use icu_decimal::provider::{DecimalSymbolStrsBuilder, DecimalSymbols};
        use zerovec::VarZeroCow;
        let symbols = DecimalSymbols {
            grouping_sizes: default.payload.get().grouping_sizes,
            strings: DecimalSymbolStrsBuilder {
                minus_sign_prefix: VarZeroCow::new_borrowed(minus),
                minus_sign_suffix: VarZeroCow::new_borrowed(""),
                plus_sign_prefix: VarZeroCow::new_borrowed(plus),
                plus_sign_suffix: VarZeroCow::new_borrowed(""),
                decimal_separator: VarZeroCow::new_borrowed("٫"),
                grouping_separator: VarZeroCow::new_borrowed("٬"),
                numsys: VarZeroCow::new_owned(req.id.marker_attributes.as_str().into()),
            }.build(),
        };
        Ok(DataResponse { metadata: default.metadata, payload: DataPayload::from_owned(symbols) })
    }
}

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum NumberPart {
    Literal,
    Integer,
    Group,
    Decimal,
    Fraction,
    PlusSign,
    MinusSign,
    PercentSign,
    ExponentSeparator,
    ExponentMinusSign,
    ExponentInteger,
    Nan,
    Infinity,
}

struct NumberParts(Vec<(NumberPart, String)>, NumberPart);

impl NumberParts {
    fn push(&mut self, kind: NumberPart, text: &str) -> fmt::Result {
        let previous = std::mem::replace(&mut self.1, kind);
        let result = fmt::Write::write_str(self, text);
        self.1 = previous;
        result
    }
}

impl fmt::Write for NumberParts {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        if matches!(self.1, NumberPart::PlusSign | NumberPart::MinusSign | NumberPart::PercentSign)
            && text.contains(['\u{061c}', '\u{200e}', '\u{200f}'])
        {
            let sign = self.1;
            let mut rest = text;
            while let Some(index) = rest.find(['\u{061c}', '\u{200e}', '\u{200f}']) {
                self.write_str(&rest[..index])?;
                let end = index + rest[index..].chars().next().unwrap().len_utf8();
                self.1 = NumberPart::Literal;
                self.write_str(&rest[index..end])?;
                self.1 = sign;
                rest = &rest[end..];
            }
            return self.write_str(rest);
        }
        if !text.is_empty() {
            if let Some((kind, previous)) = self.0.last_mut()
                && *kind == self.1
            {
                previous.push_str(text);
            } else {
                self.0.push((self.1, text.to_owned()));
            }
        }
        Ok(())
    }
}

impl PartsWrite for NumberParts {
    type SubPartsWrite = Self;

    fn with_part(&mut self, part: Part, mut write: impl FnMut(&mut Self) -> fmt::Result) -> fmt::Result {
        let kind = match part {
            parts::INTEGER => NumberPart::Integer,
            parts::GROUP => NumberPart::Group,
            parts::DECIMAL => NumberPart::Decimal,
            parts::FRACTION => NumberPart::Fraction,
            parts::PLUS_SIGN => NumberPart::PlusSign,
            parts::MINUS_SIGN => NumberPart::MinusSign,
            _ => NumberPart::Literal,
        };
        let previous = std::mem::replace(&mut self.1, kind);
        let result = write(self);
        self.1 = previous;
        result
    }
}

#[repr(C)]
pub struct DigitOptions {
    pub minimum_integer_digits: u8,
    pub minimum_fraction_digits: u8,
    pub maximum_fraction_digits: u8,
    pub minimum_significant_digits: u8,
    pub maximum_significant_digits: u8,
    pub rounding_type: u8,
    pub rounding_mode: u8,
    pub strip_if_integer: bool,
    pub increment: u16,
    pub percent: bool,
    pub exponent_interval: u8,
}

impl DigitOptions {
    fn mode(&self) -> Option<SignedRoundingMode> {
        use SignedRoundingMode::*;
        use UnsignedRoundingMode::*;
        Some(match self.rounding_mode {
            0 => Ceil,
            1 => Floor,
            2 => Unsigned(Expand),
            3 => Unsigned(Trunc),
            4 => HalfCeil,
            5 => HalfFloor,
            6 => Unsigned(HalfExpand),
            7 => Unsigned(HalfTrunc),
            8 => Unsigned(HalfEven),
            _ => return None,
        })
    }

    fn increment(&self) -> Option<(i16, RoundingIncrement)> {
        use RoundingIncrement::*;
        let mut increment = self.increment;
        if increment == 0 {
            return None;
        }
        let mut shift = 0;
        while increment % 10 == 0 {
            shift += 1;
            increment /= 10;
        }
        Some((shift, match increment {
            1 => MultiplesOf1,
            2 => MultiplesOf2,
            5 => MultiplesOf5,
            25 => MultiplesOf25,
            _ => return None,
        }))
    }

    fn round(&self, mut value: Decimal) -> Option<Decimal> {
        let mode = self.mode()?;
        let fraction_position = -i16::from(self.maximum_fraction_digits);
        let significant_position = value.nonzero_magnitude_start()
            .saturating_sub(i16::from(self.maximum_significant_digits) - 1);
        let mut fractional = match self.rounding_type {
            0 => true,
            1 => false,
            2 => fraction_position < significant_position,
            3 => fraction_position >= significant_position,
            _ => return None,
        };
        if self.rounding_type >= 2 {
            let original_magnitude = value.nonzero_magnitude_start();
            value.round_with_mode(
                if fractional { fraction_position } else { significant_position }, mode,
            );
            if fraction_position == significant_position && !value.is_zero()
                && value.nonzero_magnitude_start() != original_magnitude
            {
                fractional = self.rounding_type == 2;
            }
        } else if fractional {
            let (shift, increment) = self.increment()?;
            value.round_with_mode_and_increment(fraction_position + shift, mode, increment);
        } else {
            value.round_with_mode(significant_position, mode);
        }
        let minimum_position = if fractional {
            -i16::from(self.minimum_fraction_digits)
        } else {
            value.nonzero_magnitude_start()
                .saturating_sub(i16::from(self.minimum_significant_digits) - 1)
        };
        value.trim_start();
        value.trim_end();
        if !self.strip_if_integer || value.nonzero_magnitude_end() < 0 {
            value.pad_end(minimum_position.min(0));
        }
        value.pad_start(i16::from(self.minimum_integer_digits));
        Some(value)
    }
}

fn increment_input(value: f64, increment: u16) -> Option<Decimal> {
    if matches!(increment, 1 | 5) || value == 0.0 || !value.is_finite() {
        return None;
    }
    let magnitude = ((value.to_bits() >> 52) & 0x7ff) as i32 - 1023;
    if magnitude == -1023 || (magnitude <= 52 && value.fract() == 0.0) {
        return None;
    }
    let mut places = (f64::from(52 - magnitude) / std::f64::consts::LOG2_10) as i16;
    let mut scaled = value.abs();
    let shift = -places;
    while places >= 22 {
        scaled *= 1e22;
        places -= 22;
    }
    while places <= -22 {
        scaled /= 1e22;
        places += 22;
    }
    let power = 10_u128.pow(u32::from(places.unsigned_abs())) as f64;
    scaled = if places >= 0 { scaled * power } else { scaled / power };
    if value.is_sign_negative() {
        scaled = -scaled;
    }
    let mut decimal = Decimal::from(scaled.round() as i64);
    decimal.multiply_pow10(shift);
    Some(decimal)
}

fn parse_decimal(text: &str) -> Option<Decimal> {
    let (mantissa, exponent) = text.split_once(['e', 'E']).unwrap_or((text, ""));
    let mantissa = mantissa.strip_suffix('.').unwrap_or(mantissa);
    if exponent.is_empty() {
        mantissa.parse().ok()
    } else {
        let exponent: i32 = exponent.parse().ok()?;
        let mut value: Decimal = mantissa.parse().ok()?;
        if !value.is_zero() {
            let exponent = i16::try_from(exponent).ok()?;
            value.nonzero_magnitude_start().checked_add(exponent)?;
            value.nonzero_magnitude_end().checked_add(exponent)?;
            value.trim_start();
            value.trim_end();
            value.multiply_pow10(exponent);
        }
        Some(value)
    }
}

type EmitPart = unsafe extern "C" fn(*mut c_void, u8, *const c_char, usize);

fn render_decimal(
    locale: &Locale, digits: &DigitOptions, grouping: u8, sign: u8, text: &str,
    numeric_input: f64,
) -> Option<NumberParts> {
    let grouping = match grouping {
        0 => GroupingStrategy::Auto,
        1 => GroupingStrategy::Never,
        2 => GroupingStrategy::Always,
        3 => GroupingStrategy::Min2,
        _ => return None,
    };
    let sign = match sign {
        0 => SignDisplay::Auto,
        1 => SignDisplay::Never,
        2 => SignDisplay::Always,
        3 => SignDisplay::ExceptZero,
        4 => SignDisplay::Negative,
        _ => return None,
    };
    let formatter = DecimalFormatter::try_new_unstable(
        &NumberData, locale.into(), grouping.into(),
    ).ok()?;
    let system = locale.extensions.unicode.keywords.get(&key!("nu"))
        .and_then(|v| v.as_single_subtag()).map_or("latn", |v| v.as_str());
    let Affixes(pattern, percent, exponential, infinity, nan) = affixes(locale, system);
    let mut output = NumberParts(Vec::new(), NumberPart::Literal);
    let (prefix, suffix) = if digits.percent {
        let start = pattern.find('#')?;
        let end = pattern.rfind('0')? + 1;
        if pattern.contains(';') || end < start {
            return None;
        }
        (&pattern[..start], &pattern[end..])
    } else {
        ("", "")
    };
    let write_affix = |output: &mut NumberParts, pattern: &str| {
        if let Some((before, after)) = pattern.split_once('%') {
            output.push(NumberPart::Literal, before)?;
            output.push(NumberPart::PercentSign, percent)?;
            output.push(NumberPart::Literal, after)?;
        }
        Ok::<(), fmt::Error>(())
    };
    let mut number = NumberParts(Vec::new(), NumberPart::Literal);
    if matches!(text, "NaN" | "Infinity" | "-Infinity") {
        let mut value = Decimal::from(match text {
            "-Infinity" => -1,
            "Infinity" => 1,
            _ => 0,
        });
        value.apply_sign_display(sign);
        formatter.format(&value).write_to_parts(&mut number).ok()?;
        let (kind, symbol) = if text == "NaN" {
            (NumberPart::Nan, nan)
        } else {
            (NumberPart::Infinity, infinity)
        };
        for (part, text) in &mut number.0 {
            if *part == NumberPart::Integer {
                *part = kind;
                *text = symbol.to_owned();
            }
        }
    } else {
        let mut input = increment_input(numeric_input, digits.increment).or_else(|| parse_decimal(text))?;
        if digits.percent {
            input.nonzero_magnitude_start().checked_add(2)?;
            input.trim_start();
            input.trim_end();
            input.multiply_pow10(2);
        }
        let interval = i16::from(digits.exponent_interval);
        let mut exponent = 0;
        if interval != 0 {
            let magnitude = input.nonzero_magnitude_start();
            exponent = magnitude.div_euclid(interval).checked_mul(interval)?;
        }
        let round = |exponent: i16| {
            let mut value = input.clone();
            value.trim_start();
            value.trim_end();
            value.multiply_pow10(exponent.checked_neg()?);
            digits.round(value)
        };
        let mut value = round(exponent)?;
        if interval != 0 && value.nonzero_magnitude_start() >= interval {
            exponent = exponent.checked_add(interval)?;
            value = round(exponent)?;
        }
        value.apply_sign_display(sign);
        formatter.format(&value).write_to_parts(&mut number).ok()?;
        if interval != 0 {
            number.push(NumberPart::ExponentSeparator, exponential).ok()?;
            let ungrouped = DecimalFormatter::try_new_unstable(
                &NumberData, locale.into(), GroupingStrategy::Never.into(),
            ).ok()?;
            let mut parts = NumberParts(Vec::new(), NumberPart::Literal);
            ungrouped.format(&Decimal::from(exponent)).write_to_parts(&mut parts).ok()?;
            for (kind, text) in parts.0 {
                let kind = match kind {
                    NumberPart::Integer => NumberPart::ExponentInteger,
                    NumberPart::MinusSign => NumberPart::ExponentMinusSign,
                    kind => kind,
                };
                number.push(kind, &text).ok()?;
            }
        }
    }
    let prefix_index = number.0.iter().position(|(kind, _)| {
        matches!(kind, NumberPart::Integer | NumberPart::Nan | NumberPart::Infinity)
    })?;
    for (index, (kind, text)) in number.0.into_iter().enumerate() {
        if index == prefix_index {
            write_affix(&mut output, prefix).ok()?;
        }
        output.push(kind, &text).ok()?;
    }
    write_affix(&mut output, suffix).ok()?;
    Some(output)
}

/// Formats a decimal without converting its significant digits to a double.
///
/// # Safety
/// The locale and decimal must be readable UTF-8 buffers of their given lengths,
/// each in one allocation. Options must reference a live shared-readable struct.
/// The callback must not unwind or retain the borrowed bytes past the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn node_icu4x_format_decimal(
    locale: *const c_char, locale_len: usize, digits: *const DigitOptions,
    grouping: u8, sign: u8, text: *const c_char, text_len: usize, numeric_input: f64,
    emit: Option<EmitPart>, context: *mut c_void,
) -> bool {
    let Some(emit) = emit else { return false };
    if locale.is_null() || locale_len == 0 || locale_len > isize::MAX as usize
        || text.is_null() || text_len == 0 || text_len > isize::MAX as usize
        || digits.is_null() || !digits.is_aligned()
    {
        return false;
    }
    panic::catch_unwind(|| {
        let locale = unsafe { slice::from_raw_parts(locale.cast::<u8>(), locale_len) };
        let text = unsafe { slice::from_raw_parts(text.cast::<u8>(), text_len) };
        let Some(locale) = str::from_utf8(locale).ok().and_then(|tag| tag.parse().ok()) else {
            return false;
        };
        let Ok(text) = str::from_utf8(text) else { return false };
        let Some(parts) = render_decimal(&locale, unsafe { &*digits }, grouping, sign, text, numeric_input) else {
            return false;
        };
        for (kind, value) in parts.0 {
            unsafe { emit(context, kind as u8, value.as_ptr().cast(), value.len()) };
        }
        true
    }).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_fraction_and_increment_rounding() {
        let mut options = DigitOptions {
            minimum_integer_digits: 1,
            minimum_fraction_digits: 2,
            maximum_fraction_digits: 2,
            minimum_significant_digits: 1,
            maximum_significant_digits: 21,
            rounding_type: 0,
            rounding_mode: 6,
            strip_if_integer: false,
            increment: 25,
            percent: false,
            exponent_interval: 0,
        };
        let format = |options: &DigitOptions, input| {
            options.round(parse_decimal(input).unwrap()).unwrap().to_string()
        };
        assert_eq!(format(&options, "-9007199254740993.125"), "-9007199254740993.25");
        options.rounding_mode = 8;
        assert_eq!(format(&options, "-9007199254740993.125"), "-9007199254740993.00");
        options.increment = 2500;
        assert_eq!(format(&options, "1.e+2"), "100.00");
        options.strip_if_integer = true;
        assert_eq!(format(&options, "-12.5"), "-0");
    }

    #[test]
    fn legacy_increment_conversion_only_applies_to_doubles() {
        let input = 0.025_f64 * 3.0;
        let mut decimal = increment_input(input, 50).unwrap();
        decimal.trim_end();
        assert_eq!(decimal.to_string(), "0.075");
        assert!(increment_input(input, 5).is_none());
        assert!(increment_input(f64::NAN, 50).is_none());
    }

    #[test]
    fn percent_scientific_and_nonfinite_parts() {
        let mut options = DigitOptions {
            minimum_integer_digits: 1,
            minimum_fraction_digits: 0,
            maximum_fraction_digits: 2,
            minimum_significant_digits: 1,
            maximum_significant_digits: 21,
            rounding_type: 0,
            rounding_mode: 6,
            strip_if_integer: false,
            increment: 1,
            percent: true,
            exponent_interval: 0,
        };
        let locale = "en-u-nu-arab".parse().unwrap();
        let format = |options: &DigitOptions, value: &str, sign| {
            render_decimal(&locale, options, 0, sign, value, f64::NAN).unwrap().0
        };
        let percent = format(&options, "-.023", 0);
        assert_eq!(percent.iter().map(|(_, s)| s.as_str()).collect::<String>(), "؜-٢٫٣٪؜");
        assert!(percent.iter().any(|(p, s)| *p == NumberPart::PercentSign && s == "٪"));
        let special = format(&options, "NaN", 2);
        assert!(special.iter().any(|(p, s)| *p == NumberPart::Nan && s == "NaN"));
        options.percent = false;
        options.exponent_interval = 3;
        let engineering = format(&options, "999.999", 0);
        assert!(engineering.iter().any(|(p, s)| *p == NumberPart::ExponentInteger && s == "٣"));
        let fractional = format(&options, ".000012345", 0);
        assert!(fractional.iter().any(|(p, s)| *p == NumberPart::ExponentMinusSign && s == "-"));
    }
}
