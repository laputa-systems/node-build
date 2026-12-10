use std::{ffi::{c_char, c_void}, fmt, panic, slice, str};

use fixed_decimal::{
    Decimal, RoundingIncrement, SignDisplay, SignedRoundingMode, UnsignedRoundingMode,
};
use icu_decimal::{CompactDecimalFormatter, DecimalFormatter, options::GroupingStrategy, parts,
    provider::{DecimalCompactLongV1, DecimalCompactShortV1, DecimalDigitsV1, DecimalSymbolsV1}};
use icu_locale_core::Locale;
use icu_locale_core::extensions::unicode::key;
use icu_plurals::{PluralCategory, PluralRules, provider::PluralsCardinalV1};
use icu_provider::prelude::*;
use writeable::{Part, PartsWrite, Writeable};

use crate::relative::RelativeData;

include!(concat!(env!("NODE_ICU4X_DATA"), "/numbering_digits.rs"));
include!(concat!(env!("NODE_ICU4X_DATA"), "/number_affixes.rs"));
include!(concat!(env!("NODE_ICU4X_DATA"), "/number_units.rs"));
include!(concat!(env!("NODE_ICU4X_DATA"), "/number_currencies.rs"));

#[derive(Clone, Copy)]
enum Measure<'a> {
    Unit(&'a str, u8),
    Currency(&'a str, u8, bool),
}

fn category_name(category: PluralCategory) -> &'static str {
    match category {
        PluralCategory::Zero => "zero",
        PluralCategory::One => "one",
        PluralCategory::Two => "two",
        PluralCategory::Few => "few",
        PluralCategory::Many => "many",
        PluralCategory::Other => "other",
    }
}

fn unit_pattern(locale: &Locale, width: u8, unit: &str, category: &str) -> Option<String> {
    let mut id = locale.id.clone();
    let mut locales = Vec::new();
    loop {
        locales.push(id.to_string());
        if !id.variants.is_empty() {
            id.variants.clear();
        } else if id.region.take().is_none() && id.script.take().is_none() {
            break;
        }
    }
    locales.push("en".into());
    locales.push("und".into());
    let lookup = |unit, category| {
        locales.iter().find_map(|locale| {
            UNIT_PATTERNS.binary_search_by(|(key, _)| {
                key.cmp(&(locale.as_str(), width, unit, category))
            }).ok().map(|index| UNIT_PATTERNS[index].1)
        })
    };
    let pattern = |unit, category| lookup(unit, category).or_else(|| lookup(unit, "other"));
    if let Some(found) = pattern(unit, category) {
        return Some(found.into());
    }
    let (numerator, denominator) = unit.split_once("-per-")?;
    let numerator = pattern(numerator, category)?;
    if let Some(per) = lookup(denominator, "perUnitPattern") {
        return Some(per.replace("{0}", numerator));
    }
    let denominator = pattern(denominator, "one")?.replace("{0}", "");
    Some(lookup("per", "compoundUnitPattern")?.replace("{0}", numerator)
        .replace("{1}", denominator.trim()))
}

fn write_unit(output: &mut NumberParts, text: &str) -> fmt::Result {
    let body = text.trim();
    let start = text.len() - text.trim_start().len();
    output.push(NumberPart::Literal, &text[..start])?;
    output.push(NumberPart::Unit, body)?;
    output.push(NumberPart::Literal, &text[start + body.len()..])
}

fn write_currency(
    parts: NumberParts, locale: &Locale, code: &str, display: u8, accounting: bool,
    compact: bool, category: PluralCategory,
) -> Option<NumberParts> {
    let locale = locale.id.to_string();
    let lookup = |field: &str| {
        [locale.as_str(), "en", "und"].into_iter().find_map(|locale| {
            CURRENCY_LABELS.binary_search_by(|(key, _)| key.cmp(&(locale, code, field)))
                .ok().map(|index| CURRENCY_LABELS[index].1)
        })
    };
    let label = match display {
        0 => lookup("symbol"),
        1 => lookup("symbol-alt-narrow").or_else(|| lookup("symbol")),
        2 => None,
        3 => lookup(&format!("displayName-count-{}", category_name(category)))
            .or_else(|| lookup("displayName-count-other")).or_else(|| lookup("displayName")),
        _ => return None,
    }.unwrap_or(code);
    let accounting = accounting && display != 3 && !compact
        && parts.0.iter().any(|(part, _)| *part == NumberPart::MinusSign);
    let mut output = NumberParts(Vec::new(), NumberPart::Literal, parts.2);
    if accounting {
        output.push(NumberPart::Literal, "(").ok()?;
    }
    let mut currency = display != 3;
    for (part, text) in parts.0 {
        if accounting && part == NumberPart::MinusSign {
            continue;
        }
        if currency && matches!(part, NumberPart::Integer | NumberPart::Infinity | NumberPart::Nan) {
            output.push(NumberPart::Currency, label).ok()?;
            if label.ends_with(char::is_alphabetic) {
                output.push(NumberPart::Literal, "\u{a0}").ok()?;
            }
            currency = false;
        }
        output.push(part, &text).ok()?;
    }
    if display == 3 {
        output.push(NumberPart::Literal, " ").ok()?;
        output.push(NumberPart::Currency, label).ok()?;
    }
    if accounting {
        output.push(NumberPart::Literal, ")").ok()?;
    }
    Some(output)
}

#[derive(Clone, Copy)]
struct Affixes(
    &'static str, &'static str, &'static str, &'static str, &'static str, &'static str, &'static str,
);

fn numbering(locale: &Locale) -> &str {
    locale.extensions.unicode.keywords.get(&key!("nu"))
        .and_then(|v| v.as_single_subtag()).map_or("latn", |v| v.as_str())
}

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
            break lookup("und", "latn")
                .unwrap_or(Affixes("#,##0%", "%", "E", "∞", "NaN", "~", "{0}–{1}"));
        }
    };
    match system {
        "arab" => Affixes(local.0, "٪\u{061c}", "اس", local.3, local.4, local.5, local.6),
        "arabext" => Affixes(local.0, "٪", "×۱۰^", local.3, local.4, local.5, local.6),
        _ => local,
    }
}

struct NumberData;

macro_rules! delegate_data {
    ($($marker:ident),+) => {$(
        impl DataProvider<$marker> for NumberData {
            fn load(&self, req: DataRequest) -> Result<DataResponse<$marker>, DataError> {
                RelativeData.load(req)
            }
        }
    )+};
}

delegate_data!(DecimalCompactLongV1, DecimalCompactShortV1, PluralsCardinalV1);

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
    ApproximatelySign,
    Compact,
    Unit,
    Currency,
}

struct NumberParts(Vec<(NumberPart, String)>, NumberPart, bool);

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
    pub compact: u8,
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

type EmitPart = unsafe extern "C" fn(*mut c_void, u8, u8, *const c_char, usize);

fn round_with_notation(
    input: Decimal, digits: &DigitOptions, compact: Option<&CompactDecimalFormatter>,
) -> Option<(Decimal, i16)> {
    let interval = i16::from(digits.exponent_interval);
    let exponent_for = |magnitude: i16| {
        if let Some(compact) = compact {
            Some(i16::from(compact.compact_exponent_for_magnitude(magnitude)))
        } else if interval != 0 {
            magnitude.div_euclid(interval).checked_mul(interval)
        } else {
            Some(0)
        }
    };
    let exponent = exponent_for(input.nonzero_magnitude_start())?;
    let round = |exponent: i16| {
        let mut value = input.clone();
        value.trim_start();
        value.trim_end();
        value.multiply_pow10(exponent.checked_neg()?);
        digits.round(value)
    };
    let value = round(exponent)?;
    let magnitude = value.nonzero_magnitude_start().checked_add(exponent)?;
    let rounded_exponent = exponent_for(magnitude)?;
    if rounded_exponent > exponent && !value.is_zero() {
        return Some((round(rounded_exponent)?, rounded_exponent));
    }
    Some((value, exponent))
}

fn compact_formatter(
    locale: &Locale, compact: u8, grouping: GroupingStrategy,
) -> Option<Option<CompactDecimalFormatter>> {
    Some(match compact {
        0 => None,
        1 => Some(CompactDecimalFormatter::try_new_short_unstable(
            &NumberData, locale.into(), grouping.into(),
        ).ok()?),
        2 => Some(CompactDecimalFormatter::try_new_long_unstable(
            &NumberData, locale.into(), grouping.into(),
        ).ok()?),
        _ => return None,
    })
}

pub(crate) fn plural_decimal(
    locale: &Locale, digits: &DigitOptions, number: f64,
) -> Option<(Decimal, i16)> {
    let input = increment_input(number, digits.increment)
        .or_else(|| parse_decimal(&number.to_string()))?;
    let compact = compact_formatter(locale, digits.compact, GroupingStrategy::Never)?;
    round_with_notation(input, digits, compact.as_ref())
}

fn render_decimal(
    locale: &Locale, digits: &DigitOptions, grouping: u8, sign: u8, text: &str,
    numeric_input: f64, measure: Option<Measure<'_>>,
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
    let Affixes(pattern, percent, exponential, infinity, nan, ..) =
        affixes(locale, numbering(locale));
    let mut output = NumberParts(Vec::new(), NumberPart::Literal, false);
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
    let mut number = NumberParts(Vec::new(), NumberPart::Literal, false);
    let mut category = PluralCategory::Other;
    if matches!(text, "NaN" | "Infinity" | "-Infinity") {
        let mut value = Decimal::from(match text {
            "-Infinity" => -1,
            "Infinity" => 1,
            _ => 0,
        });
        output.2 = text == "-Infinity";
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
        let compact = compact_formatter(locale, digits.compact, grouping)?;
        let (mut value, exponent) = round_with_notation(input, digits, compact.as_ref())?;
        output.2 = value.sign() == fixed_decimal::Sign::Negative && !value.is_zero();
        if measure.is_some() {
            let mut plural_value = value.clone();
            if interval != 0 {
                plural_value.multiply_pow10(exponent);
            }
            category = PluralRules::try_new_cardinal_unstable(&NumberData, locale.into())
                .ok()?.category_for(&plural_value);
        }
        value.apply_sign_display(sign);
        if let Some(compact) = compact {
            compact.format_with_exponent(&value, u8::try_from(exponent).ok()?).ok()?
                .write_to_parts(&mut number).ok()?;
            let mut annotated = NumberParts(Vec::new(), NumberPart::Literal, false);
            for (kind, text) in number.0 {
                if kind == NumberPart::Literal {
                    let trimmed = text.trim_start();
                    let start = text.len() - trimmed.len();
                    let body = trimmed.trim_end();
                    annotated.push(kind, &text[..start]).ok()?;
                    annotated.push(NumberPart::Compact, body).ok()?;
                    annotated.push(kind, &text[start + body.len()..]).ok()?;
                } else {
                    annotated.push(kind, &text).ok()?;
                }
            }
            number = annotated;
        } else {
            formatter.format(&value).write_to_parts(&mut number).ok()?;
        }
        if interval != 0 {
            number.push(NumberPart::ExponentSeparator, exponential).ok()?;
            let ungrouped = DecimalFormatter::try_new_unstable(
                &NumberData, locale.into(), GroupingStrategy::Never.into(),
            ).ok()?;
            let mut parts = NumberParts(Vec::new(), NumberPart::Literal, false);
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
    if let Some(Measure::Currency(code, display, accounting)) = measure {
        return write_currency(output, locale, code, display, accounting, digits.compact != 0, category);
    }
    if let Some(Measure::Unit(unit, width)) = measure {
        let pattern = unit_pattern(locale, width, unit, category_name(category))?;
        let (before, after) = pattern.split_once("{0}")?;
        let mut decorated = NumberParts(Vec::new(), NumberPart::Literal, output.2);
        write_unit(&mut decorated, before).ok()?;
        for (part, text) in output.0 {
            decorated.push(part, &text).ok()?;
        }
        write_unit(&mut decorated, after).ok()?;
        return Some(decorated);
    }
    Some(output)
}

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum Source {
    Shared,
    Start,
    End,
}

type RangePart = (NumberPart, Source, String);

fn render_range(
    locale: &Locale, mut first: NumberParts, mut last: NumberParts,
) -> Option<Vec<RangePart>> {
    let Affixes(_, _, _, _, _, approximately, pattern) = affixes(locale, numbering(locale));
    let mut result: Vec<RangePart> = Vec::new();
    let mut push = |kind, source, text: String| {
        if !text.is_empty() {
            if let Some((NumberPart::Literal, prior_source, prior)) = result.last_mut()
                && kind == NumberPart::Literal
            {
                prior.push_str(&text);
                if *prior_source != source {
                    *prior_source = Source::Shared;
                }
            } else {
                result.push((kind, source, text));
            }
        }
    };
    if first.2 == last.2 && first.0 == last.0 {
        push(NumberPart::ApproximatelySign, Source::Shared, approximately.into());
        for (part, value) in first.0 {
            push(part, Source::Shared, value);
        }
        return Some(result);
    }
    let (outer_prefix, rest) = pattern.split_once("{0}")?;
    let (separator, outer_suffix) = rest.split_once("{1}")?;
    let extents = |parts: &NumberParts| {
        let is_number = |(kind, _): &(NumberPart, String)| !matches!(
            kind, NumberPart::Literal | NumberPart::PlusSign | NumberPart::MinusSign |
                NumberPart::PercentSign | NumberPart::Compact | NumberPart::Unit |
                NumberPart::Currency,
        );
        Some((parts.0.iter().position(is_number)?, parts.0.iter().rposition(is_number)? + 1))
    };
    let (start, end) = extents(&first)?;
    let (last_start, last_end) = extents(&last)?;
    let prefix = &first.0[..start];
    let suffix = &first.0[end..];
    let collapse = prefix == &last.0[..last_start] && suffix == &last.0[last_end..]
        && prefix.iter().chain(suffix).map(|(_, s)| s.chars().count()).sum::<usize>() > 1;
    let repeated_affix = !collapse && (!prefix.is_empty() || !suffix.is_empty());
    let repeated_exponent = first.0.iter().any(|(kind, _)| *kind == NumberPart::ExponentSeparator);
    push(NumberPart::Literal, Source::Shared, outer_prefix.into());
    let shared_suffix = if collapse {
        last.0.truncate(last_end);
        last.0.drain(..last_start);
        let tail = first.0.split_off(end);
        for (part, value) in first.0.drain(..start) {
            push(part, Source::Shared, value);
        }
        tail
    } else {
        Vec::new()
    };
    for (part, value) in first.0 {
        push(part, Source::Start, value);
    }
    let mut infix = separator.to_owned();
    if repeated_affix || repeated_exponent {
        let whitespace = |c: char| matches!(c, '\u{0009}'..='\u{000d}' | ' ' | '\u{0085}' |
            '\u{200e}' | '\u{200f}' | '\u{2028}' | '\u{2029}');
        if !infix.starts_with(whitespace) {
            infix.insert(0, ' ');
        }
        if !infix.ends_with(whitespace) {
            infix.push(' ');
        }
    }
    push(NumberPart::Literal, Source::Shared, infix);
    for (part, value) in last.0 {
        push(part, Source::End, value);
    }
    for (part, value) in shared_suffix {
        push(part, Source::Shared, value);
    }
    push(NumberPart::Literal, Source::Shared, outer_suffix.into());
    Some(result)
}

/// Formats a decimal or decimal range without losing significant digits.
///
/// # Safety
/// The locale, decimals, and any nonempty measure must be readable UTF-8 buffers
/// of their given lengths, each in one allocation. Options must reference a live
/// shared-readable struct.
/// A null end pointer requests single-value formatting.
/// The callback must not unwind or retain the borrowed bytes past the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn node_icu4x_format_decimal(
    locale: *const c_char, locale_len: usize, digits: *const DigitOptions,
    measure: *const c_char, measure_len: usize, measure_width: u8, measure_kind: u8,
    grouping: u8, sign: u8, text: *const c_char, text_len: usize, numeric_input: f64,
    end: *const c_char, end_len: usize, numeric_end: f64,
    emit: Option<EmitPart>, context: *mut c_void,
) -> bool {
    let Some(emit) = emit else { return false };
    if locale.is_null() || locale_len == 0 || locale_len > isize::MAX as usize
        || text.is_null() || text_len == 0 || text_len > isize::MAX as usize
        || (!end.is_null() && (end_len == 0 || end_len > isize::MAX as usize))
        || digits.is_null() || !digits.is_aligned()
        || measure_len > isize::MAX as usize || (measure_len != 0 && measure.is_null())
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
        let digits = unsafe { &*digits };
        let measure = if measure_len == 0 {
            None
        } else {
            let measure = unsafe { slice::from_raw_parts(measure.cast::<u8>(), measure_len) };
            let Ok(measure) = str::from_utf8(measure) else { return false };
            match measure_kind {
                0 => Some(Measure::Unit(measure, measure_width)),
                1 | 2 => Some(Measure::Currency(measure, measure_width, measure_kind == 2)),
                _ => return false,
            }
        };
        let Some(parts) = render_decimal(&locale, digits, grouping, sign, text, numeric_input, measure) else {
            return false;
        };
        if end.is_null() {
            for (kind, value) in parts.0 {
                unsafe { emit(context, kind as u8, Source::Shared as u8, value.as_ptr().cast(), value.len()) };
            }
        } else {
            let end = unsafe { slice::from_raw_parts(end.cast::<u8>(), end_len) };
            let Ok(end) = str::from_utf8(end) else { return false };
            let Some(last) = render_decimal(&locale, digits, grouping, sign, end, numeric_end, measure) else {
                return false;
            };
            let Some(range) = render_range(&locale, parts, last) else { return false };
            for (kind, source, value) in range {
                unsafe { emit(context, kind as u8, source as u8, value.as_ptr().cast(), value.len()) };
            }
        }
        true
    }).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn currency_affixes_preserve_accounting_and_plural_parts() {
        let locale = "en".parse().unwrap();
        let parts = || NumberParts(vec![
            (NumberPart::MinusSign, "-".into()),
            (NumberPart::Integer, "2".into()),
        ], NumberPart::Literal, true);
        let render = |code, display, accounting| {
            write_currency(parts(), &locale, code, display, accounting, false, PluralCategory::Other)
                .unwrap().0
        };
        let accounting = render("USD", 0, true);
        assert!(accounting.iter().map(|(kind, text)| (*kind, text.as_str())).eq([
            (NumberPart::Literal, "("),
            (NumberPart::Currency, "$"),
            (NumberPart::Integer, "2"),
            (NumberPart::Literal, ")"),
        ]));
        assert_eq!(render("USD", 3, true).last().unwrap().1, "US dollars");
        assert_eq!(render("ZZZ", 2, false)[2].1, "\u{a0}");
    }

    #[test]
    fn units_use_rounded_plural_and_compound_patterns() {
        let options = DigitOptions {
            minimum_integer_digits: 1,
            minimum_fraction_digits: 0,
            maximum_fraction_digits: 0,
            minimum_significant_digits: 1,
            maximum_significant_digits: 21,
            rounding_type: 0,
            rounding_mode: 6,
            strip_if_integer: false,
            increment: 1,
            percent: false,
            exponent_interval: 0,
            compact: 0,
        };
        let locale = "en".parse().unwrap();
        let render = |text, unit| {
            render_decimal(&locale, &options, 0, 0, text, f64::NAN, Some(Measure::Unit(unit, 2)))
                .unwrap()
        };
        assert!(render("1.2", "meter-per-second").0.iter().map(|(kind, text)| {
            (*kind, text.as_str())
        }).eq([
            (NumberPart::Integer, "1"),
            (NumberPart::Literal, " "),
            (NumberPart::Unit, "meter per second"),
        ]));
        assert_eq!(render("2", "mile-per-second").0.last().unwrap().1, "miles per second");
        let range = render_range(&locale, render("2", "meter"), render("3", "meter")).unwrap();
        assert!(range.iter().any(|(kind, source, text)| {
            *kind == NumberPart::Unit && *source == Source::Shared && text == "meters"
        }));
    }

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
            compact: 0,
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
            compact: 0,
        };
        let locale = "en-u-nu-arab".parse().unwrap();
        let format = |options: &DigitOptions, value: &str, sign| {
            render_decimal(&locale, options, 0, sign, value, f64::NAN, None).unwrap().0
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

    #[test]
    fn compact_rounding_promotes_magnitude_and_annotates_parts() {
        let mut options = DigitOptions {
            minimum_integer_digits: 1,
            minimum_fraction_digits: 0,
            maximum_fraction_digits: 0,
            minimum_significant_digits: 1,
            maximum_significant_digits: 2,
            rounding_type: 2,
            rounding_mode: 6,
            strip_if_integer: false,
            increment: 1,
            percent: false,
            exponent_interval: 0,
            compact: 1,
        };
        let render = |locale: &str, options: &DigitOptions, input| {
            render_decimal(&locale.parse().unwrap(), options, 3, 0, input, f64::NAN, None)
                .unwrap().0
        };
        let short = render("en", &options, "999500");
        assert!(short.iter().map(|(kind, text)| (*kind, text.as_str())).eq([
            (NumberPart::Integer, "1"),
            (NumberPart::Compact, "M"),
        ]));
        options.compact = 2;
        let long = render("en", &options, "1200");
        assert!(long.iter().map(|(kind, text)| (*kind, text.as_str())).eq([
            (NumberPart::Integer, "1"),
            (NumberPart::Decimal, "."),
            (NumberPart::Fraction, "2"),
            (NumberPart::Literal, " "),
            (NumberPart::Compact, "thousand"),
        ]));
    }

    #[test]
    fn range_identity_and_shared_percent_affixes() {
        let options = DigitOptions {
            minimum_integer_digits: 1,
            minimum_fraction_digits: 0,
            maximum_fraction_digits: 0,
            minimum_significant_digits: 1,
            maximum_significant_digits: 21,
            rounding_type: 0,
            rounding_mode: 6,
            strip_if_integer: false,
            increment: 1,
            percent: true,
            exponent_interval: 0,
            compact: 0,
        };
        let locale = "en".parse().unwrap();
        let range = |first, last, sign| {
            let number = |value| render_decimal(&locale, &options, 0, sign, value, f64::NAN, None).unwrap();
            render_range(&locale, number(first), number(last)).unwrap()
        };
        let collapsed = range("-.01", "-.02", 0);
        assert!(collapsed.iter().map(|(kind, source, text)| (*kind, *source, text.as_str())).eq([
            (NumberPart::MinusSign, Source::Shared, "-"),
            (NumberPart::Integer, Source::Start, "1"),
            (NumberPart::Literal, Source::Shared, "–"),
            (NumberPart::Integer, Source::End, "2"),
            (NumberPart::PercentSign, Source::Shared, "%"),
        ]));
        let same = range(".0101", ".0102", 0);
        assert!(same.iter().all(|(_, source, _)| *source == Source::Shared));
        assert!(same[0].0 == NumberPart::ApproximatelySign);
        let opposite = range("-.01", ".01", 1);
        assert!(opposite[0].1 == Source::Start);
        assert!(opposite.last().unwrap().1 == Source::End);
    }
}
