use std::{cell::RefCell, ffi::{c_char, c_void}, fmt, panic, ptr, slice, str};

use fixed_decimal::{
    Decimal, RoundingIncrement, SignDisplay, SignedRoundingMode, UnsignedRoundingMode,
};
use icu_decimal::{DecimalFormatter, options::GroupingStrategy, parts,
    provider::{DecimalDigitsV1, DecimalSymbols, DecimalSymbolsV1, GroupingSizes}};
use icu_locale_core::Locale;
use icu_locale_core::extensions::unicode::key;
use icu_plurals::PluralCategory;
use icu_provider::prelude::*;
use writeable::{Part, PartsWrite, Writeable};

use crate::plurals::PluralRules;
use crate::properties;
use crate::relative::RelativeData;

include!(concat!(env!("NODE_ICU4X_DATA"), "/numbering_digits.rs"));
include!(concat!(env!("NODE_ICU4X_DATA"), "/number_affixes.rs"));
include!(concat!(env!("NODE_ICU4X_DATA"), "/number_format_data.rs"));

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

fn sign_symbols(system: &str) -> (&'static str, &'static str) {
    match system {
        "arab" => ("\u{061c}+", "\u{061c}-"),
        "arabext" => ("\u{200e}+\u{200e}", "\u{200e}-\u{200e}"),
        _ => ("+", "-"),
    }
}

pub(super) struct NumberData;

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
        let (plus, minus) = sign_symbols(req.id.marker_attributes.as_str());
        use icu_decimal::provider::DecimalSymbolStrsBuilder;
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

#[derive(Default)]
struct DecimalCapture {
    symbols: RefCell<Option<DataPayload<DecimalSymbolsV1>>>,
    digits: RefCell<Option<DataPayload<DecimalDigitsV1>>>,
}

impl DataProvider<DecimalSymbolsV1> for DecimalCapture {
    fn load(&self, req: DataRequest) -> Result<DataResponse<DecimalSymbolsV1>, DataError> {
        let response = NumberData.load(req)?;
        *self.symbols.borrow_mut() = Some(response.payload.clone());
        Ok(response)
    }
}

impl DataProvider<DecimalDigitsV1> for DecimalCapture {
    fn load(&self, req: DataRequest) -> Result<DataResponse<DecimalDigitsV1>, DataError> {
        let response = NumberData.load(req)?;
        *self.digits.borrow_mut() = Some(response.payload.clone());
        Ok(response)
    }
}

fn grouping_separator(
    upper_magnitude: i16,
    magnitude: i16,
    strategy: GroupingStrategy,
    sizes: GroupingSizes,
) -> bool {
    let primary = if sizes.primary == 0 {
        return false;
    } else {
        i16::from(sizes.primary)
    };
    if magnitude < primary {
        return false;
    }
    let minimum = match strategy {
        GroupingStrategy::Never => return false,
        GroupingStrategy::Auto | GroupingStrategy::Always => sizes.min_grouping.max(1),
        GroupingStrategy::Min2 => sizes.min_grouping.max(2),
        _ => unreachable!(),
    };
    if upper_magnitude < primary + i16::from(minimum) - 1 {
        return false;
    }
    let secondary = if sizes.secondary == 0 { primary } else { i16::from(sizes.secondary) };
    (magnitude - primary) % secondary == 0
}

fn append_unsigned_decimal(
    output: &mut String,
    decimal: &fixed_decimal::UnsignedDecimal,
    symbols: &DecimalSymbols<'_>,
    digits: &[char; 10],
    strategy: GroupingStrategy,
) {
    let range = decimal.magnitude_range();
    let upper = *range.end();
    for magnitude in (0..=upper).rev() {
        output.push(digits[decimal.digit_at(magnitude) as usize]);
        if grouping_separator(upper, magnitude, strategy, symbols.grouping_sizes) {
            output.push_str(symbols.grouping_separator());
        }
    }
    let lower = *range.start();
    if lower < 0 {
        output.push_str(symbols.decimal_separator());
        for magnitude in (lower..=-1).rev() {
            output.push(digits[decimal.digit_at(magnitude) as usize]);
        }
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
    Currency,
    Unit,
}

struct NumberParts(Vec<(NumberPart, String)>, NumberPart);

impl NumberParts {
    fn push(&mut self, kind: NumberPart, text: &str) -> fmt::Result {
        let previous = std::mem::replace(&mut self.1, kind);
        let result = fmt::Write::write_str(self, text);
        self.1 = previous;
        result
    }

    fn push_owned(&mut self, kind: NumberPart, text: String) {
        if matches!(kind, NumberPart::PlusSign | NumberPart::MinusSign | NumberPart::PercentSign)
            && text.contains(['\u{061c}', '\u{200e}', '\u{200f}'])
        {
            self.push(kind, &text).ok();
            return;
        }
        if text.is_empty() {
            return;
        }
        if let Some((previous_kind, previous)) = self.0.last_mut()
            && *previous_kind == kind
        {
            previous.push_str(&text);
        } else {
            self.0.push((kind, text));
        }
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
#[derive(Clone, Copy, Debug)]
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

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct StyleOptions {
    pub style: u8,
    pub notation: u8,
    pub compact_display: u8,
    pub currency_display: u8,
    pub currency_sign: u8,
    pub unit_display: u8,
    pub currency: [u8; 3],
    pub unit_len: u8,
    pub unit: [u8; 64],
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct NumberInput {
    pub text: *const c_char,
    pub text_len: usize,
    pub numeric: f64,
    pub is_number: bool,
}

#[derive(Clone, Copy)]
struct DecimalInput<'a> {
    text: &'a str,
    numeric: f64,
    is_number: bool,
}

impl StyleOptions {
    fn unit(&self) -> Option<&str> {
        if self.unit_len == 0 || usize::from(self.unit_len) > self.unit.len() {
            return None;
        }
        str::from_utf8(&self.unit[..usize::from(self.unit_len)]).ok()
    }

    fn currency(&self) -> Option<String> {
        if self.currency.iter().all(|byte| byte.is_ascii_uppercase()) {
            String::from_utf8(self.currency.to_vec()).ok()
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Style {
    Decimal,
    Percent,
    Currency,
    Unit,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Notation {
    Standard,
    Scientific,
    Engineering,
    Compact,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CurrencyDisplay {
    Code,
    Symbol,
    Name,
    NarrowSymbol,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum UnitDisplay {
    Short,
    Narrow,
    Long,
}

impl UnitDisplay {
    fn data_index(self) -> usize {
        match self {
            Self::Long => 0,
            Self::Short => 1,
            Self::Narrow => 2,
        }
    }
}

#[derive(Clone, Copy)]
struct FormatStyle {
    style: Style,
    notation: Notation,
    compact_long: bool,
    currency_display: CurrencyDisplay,
    accounting: bool,
    unit_display: UnitDisplay,
}

impl FormatStyle {
    fn uses_plural(&self) -> bool {
        self.notation == Notation::Compact
            || self.style == Style::Unit
            || (self.style == Style::Currency && self.currency_display == CurrencyDisplay::Name)
    }

    fn parse(options: &StyleOptions) -> Option<Self> {
        Some(Self {
            style: match options.style {
                0 => Style::Decimal,
                1 => Style::Percent,
                2 => Style::Currency,
                3 => Style::Unit,
                _ => return None,
            },
            notation: match options.notation {
                0 => Notation::Standard,
                1 => Notation::Scientific,
                2 => Notation::Engineering,
                3 => Notation::Compact,
                _ => return None,
            },
            compact_long: match options.compact_display {
                0 => false,
                1 => true,
                _ => return None,
            },
            currency_display: match options.currency_display {
                0 => CurrencyDisplay::Code,
                1 => CurrencyDisplay::Symbol,
                2 => CurrencyDisplay::Name,
                3 => CurrencyDisplay::NarrowSymbol,
                _ => return None,
            },
            accounting: match options.currency_sign {
                0 => false,
                1 => true,
                _ => return None,
            },
            unit_display: match options.unit_display {
                0 => UnitDisplay::Short,
                1 => UnitDisplay::Narrow,
                2 => UnitDisplay::Long,
                _ => return None,
            },
        })
    }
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
    let mantissa = mantissa.strip_prefix('+').unwrap_or(mantissa);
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

#[derive(Clone, PartialEq)]
struct Modifier {
    prefix: Vec<(NumberPart, String)>,
    suffix: Vec<(NumberPart, String)>,
    prefix_currency: Option<char>,
    suffix_currency: Option<char>,
}

impl Modifier {
    fn empty() -> Self {
        Self {
            prefix: Vec::new(),
            suffix: Vec::new(),
            prefix_currency: None,
            suffix_currency: None,
        }
    }

    fn currency_boundaries(mut self) -> Self {
        self.prefix_currency = self.prefix.last().and_then(|(kind, text)| {
            (*kind == NumberPart::Currency).then(|| text.chars().next_back()).flatten()
        });
        self.suffix_currency = self.suffix.first().and_then(|(kind, text)| {
            (*kind == NumberPart::Currency).then(|| text.chars().next()).flatten()
        });
        self
    }

    fn codepoints(&self) -> usize {
        self.prefix.iter().chain(&self.suffix)
            .map(|(_, text)| text.chars().count()).sum()
    }
}

fn push_part(parts: &mut Vec<(NumberPart, String)>, kind: NumberPart, text: &str) {
    if text.is_empty() {
        return;
    }
    if let Some((previous_kind, previous)) = parts.last_mut()
        && *previous_kind == kind
    {
        previous.push_str(text);
    } else {
        parts.push((kind, text.to_owned()));
    }
}

fn sign_parts(kind: NumberPart, text: &str) -> Vec<(NumberPart, String)> {
    let mut parts = NumberParts(Vec::new(), NumberPart::Literal);
    parts.push(kind, text).ok();
    parts.0
}

fn append_edge_classified(parts: &mut Vec<(NumberPart, String)>, text: &str, kind: NumberPart) {
    let leading = text.len() - text.trim_start_matches(char::is_whitespace).len();
    let trailing = text.trim_end_matches(char::is_whitespace).len();
    if leading == text.len() {
        push_part(parts, NumberPart::Literal, text);
        return;
    }
    if leading != 0 {
        push_part(parts, NumberPart::Literal, &text[..leading]);
    }
    if trailing > leading {
        push_part(parts, kind, &text[leading..trailing]);
    }
    if trailing != text.len() {
        push_part(parts, NumberPart::Literal, &text[trailing..]);
    }
}

fn template_modifier(template: &str, kind: NumberPart) -> Option<Modifier> {
    let (prefix, suffix) = template.split_once("{0}")?;
    let mut result = Modifier::empty();
    append_edge_classified(&mut result.prefix, prefix, kind);
    append_edge_classified(&mut result.suffix, suffix, kind);
    Some(result)
}

fn plural_index(category: PluralCategory) -> usize {
    match category {
        PluralCategory::Zero => 0,
        PluralCategory::One => 1,
        PluralCategory::Two => 2,
        PluralCategory::Few => 3,
        PluralCategory::Many => 4,
        PluralCategory::Other => 5,
    }
}

fn plural_operands(decimal: &Decimal, exponent: i16) -> [f64; 7] {
    let mut full = decimal.clone();
    full.multiply_pow10(exponent);
    full.apply_sign_display(SignDisplay::Never);
    let n = full.to_string().parse::<f64>().unwrap_or(f64::INFINITY);
    let absolute = &decimal.absolute;
    let range = absolute.magnitude_range();
    let upper = (*range.end()).saturating_add(exponent);
    let lower = (*range.start()).saturating_add(exponent);
    let high = upper.clamp(0, 17);
    let low = lower.clamp(-18, 0);
    let mut integer = 0_u64;
    for magnitude in (0..=high).rev() {
        integer *= 10;
        integer += u64::from(absolute.digit_at(magnitude - exponent));
    }
    if upper > 17 {
        integer = integer.saturating_add(1_000_000_000_000_000_000);
    }
    let mut fraction = 0_u64;
    let mut trimmed_fraction = 0_u64;
    let mut trimmed_digits = 0_usize;
    for magnitude in (low..=-1).rev() {
        let digit = u64::from(absolute.digit_at(magnitude - exponent));
        fraction *= 10;
        fraction += digit;
        if digit != 0 {
            trimmed_fraction = fraction;
            trimmed_digits = (-magnitude) as usize;
        }
    }
    [
        n,
        integer as f64,
        (-low) as f64,
        trimmed_digits as f64,
        fraction as f64,
        trimmed_fraction as f64,
        exponent as f64,
    ]
}

fn compact_entry(table: &'static [(u8, i8, [&'static str; 6])], magnitude: i32) -> Option<&'static (u8, i8, [&'static str; 6])> {
    if magnitude < 0 || table.is_empty() {
        return None;
    }
    let magnitude = magnitude.min(i32::from(table.last()?.0)) as u8;
    table.binary_search_by_key(&magnitude, |entry| entry.0).ok().map(|index| &table[index])
}

fn compact_multiplier(table: &'static [(u8, i8, [&str; 6])], magnitude: i32) -> i16 {
    compact_entry(table, magnitude).map_or(0, |entry| i16::from(entry.1))
}

struct CompactResult {
    value: Decimal,
    exponent: i16,
    pattern: Option<&'static str>,
}

fn round_compact(
    input: &Decimal,
    digits: &DigitOptions,
    table: &'static [(u8, i8, [&str; 6])],
    plurals: &PluralRules,
) -> Option<CompactResult> {
    if input.is_zero() {
        return Some(CompactResult {
            value: digits.round(input.clone())?,
            exponent: 0,
            pattern: None,
        });
    }
    let original_magnitude = i32::from(input.nonzero_magnitude_start());
    let mut multiplier = compact_multiplier(table, original_magnitude);
    let mut value = input.clone();
    value.multiply_pow10(multiplier);
    let mut value = digits.round(value)?;
    if !value.is_zero() {
        let expected = original_magnitude + i32::from(multiplier);
        if i32::from(value.nonzero_magnitude_start()) != expected {
            let replacement = compact_multiplier(table, original_magnitude + 1);
            if replacement != multiplier {
                value.multiply_pow10(replacement - multiplier);
                value = digits.round(value)?;
                multiplier = replacement;
            }
        }
    }
    let exponent = -multiplier;
    let pattern_magnitude = if value.is_zero() {
        0
    } else {
        i32::from(value.nonzero_magnitude_start()) - i32::from(multiplier)
    };
    let operands = plural_operands(&value, 0);
    let category = plurals.category(&operands);
    let pattern = compact_entry(table, pattern_magnitude)
        .map(|entry| entry.2[plural_index(category)]);
    Some(CompactResult { value, exponent, pattern })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Signum {
    Negative,
    NegativeZero,
    PositiveZero,
    Positive,
}

fn signum_index(signum: Signum) -> usize {
    match signum {
        Signum::Negative => 0,
        Signum::NegativeZero => 1,
        Signum::PositiveZero => 2,
        Signum::Positive => 3,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SignChoice {
    Auto,
    Never,
    Always,
    ExceptZero,
    Negative,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PatternSign {
    Positive,
    Negative,
    PositiveSign,
}

fn resolve_pattern_sign(sign: SignChoice, signum: Signum) -> PatternSign {
    match sign {
        SignChoice::Auto => match signum {
            Signum::Negative | Signum::NegativeZero => PatternSign::Negative,
            Signum::PositiveZero | Signum::Positive => PatternSign::Positive,
        },
        SignChoice::Always => match signum {
            Signum::Negative | Signum::NegativeZero => PatternSign::Negative,
            Signum::PositiveZero | Signum::Positive => PatternSign::PositiveSign,
        },
        SignChoice::ExceptZero => match signum {
            Signum::Negative => PatternSign::Negative,
            Signum::NegativeZero | Signum::PositiveZero => PatternSign::Positive,
            Signum::Positive => PatternSign::PositiveSign,
        },
        SignChoice::Negative => match signum {
            Signum::Negative => PatternSign::Negative,
            Signum::NegativeZero | Signum::PositiveZero | Signum::Positive => PatternSign::Positive,
        },
        SignChoice::Never => PatternSign::Positive,
    }
}

struct PatternAffixes<'a> {
    positive_prefix: &'a str,
    positive_suffix: &'a str,
    negative: Option<(&'a str, &'a str)>,
}

fn split_number_pattern(pattern: &str) -> Option<PatternAffixes<'_>> {
    fn body(pattern: &str) -> Option<(usize, usize)> {
        let start = pattern.find(['0', '#', '@'])?;
        let end = pattern.rfind(['0', '#', '@'])? + 1;
        (end >= start).then_some((start, end))
    }
    let (positive, negative) = match pattern.split_once(';') {
        Some((positive, negative)) => (positive, Some(negative)),
        None => (pattern, None),
    };
    let (start, end) = body(positive)?;
    let negative = negative.and_then(|negative| {
        body(negative).map(|(start, end)| (&negative[..start], &negative[end..]))
    });
    Some(PatternAffixes {
        positive_prefix: &positive[..start],
        positive_suffix: &positive[end..],
        negative,
    })
}

#[derive(Clone, Copy)]
enum SignReplacement {
    Minus,
    Plus,
    Approximately,
    ApproximatelyMinus,
    ApproximatelyPlus,
}

struct AffixContext<'a> {
    plus: &'a str,
    minus: &'a str,
    approximately: &'a str,
    percent: &'a str,
    percent_kind: NumberPart,
    currency: Option<&'a str>,
    compact: bool,
}

fn append_sign(
    output: &mut Vec<(NumberPart, String)>,
    replacement: SignReplacement,
    context: &AffixContext<'_>,
) {
    let append = |output: &mut Vec<(NumberPart, String)>, kind, text| {
        for part in sign_parts(kind, text) {
            push_part(output, part.0, &part.1);
        }
    };
    match replacement {
        SignReplacement::Minus => append(output, NumberPart::MinusSign, context.minus),
        SignReplacement::Plus => append(output, NumberPart::PlusSign, context.plus),
        SignReplacement::Approximately => {
            append(output, NumberPart::ApproximatelySign, context.approximately);
        }
        SignReplacement::ApproximatelyMinus => {
            append(output, NumberPart::ApproximatelySign, context.approximately);
            append(output, NumberPart::MinusSign, context.minus);
        }
        SignReplacement::ApproximatelyPlus => {
            append(output, NumberPart::ApproximatelySign, context.approximately);
            append(output, NumberPart::PlusSign, context.plus);
        }
    }
}

fn write_pattern_half(
    output: &mut Vec<(NumberPart, String)>,
    affix: &str,
    prepend_sign: bool,
    replacement: SignReplacement,
    context: &AffixContext<'_>,
) {
    let mut ordinary = String::new();
    let flush = |output: &mut Vec<(NumberPart, String)>, ordinary: &mut String| {
        if context.compact {
            append_edge_classified(output, ordinary, NumberPart::Compact);
        } else {
            push_part(output, NumberPart::Literal, ordinary);
        }
        ordinary.clear();
    };
    if prepend_sign {
        append_sign(output, replacement, context);
    }
    let mut chars = affix.chars().peekable();
    while let Some(char) = chars.next() {
        match char {
            '-' => {
                flush(output, &mut ordinary);
                append_sign(output, replacement, context);
            }
            '+' => {
                flush(output, &mut ordinary);
                append_sign(output, SignReplacement::Plus, context);
            }
            '%' | '‰' => {
                flush(output, &mut ordinary);
                push_part(output, context.percent_kind, context.percent);
            }
            '¤' => {
                flush(output, &mut ordinary);
                while chars.next_if_eq(&'¤').is_some() {}
                if let Some(currency) = context.currency {
                    push_part(output, NumberPart::Currency, currency);
                }
            }
            char => ordinary.push(char),
        }
    }
    flush(output, &mut ordinary);
}

fn pattern_modifier(
    pattern: &str,
    sign: SignChoice,
    signum: Signum,
    approximately: bool,
    context: &AffixContext<'_>,
) -> Option<Modifier> {
    let pattern = split_number_pattern(pattern)?;
    let sign_type = resolve_pattern_sign(sign, signum);
    let positive_has_plus = pattern.positive_prefix.contains('+') || pattern.positive_suffix.contains('+');
    let plus_replaces_minus = sign_type == PatternSign::PositiveSign && !positive_has_plus;
    let negative_has_minus = pattern.negative.is_some_and(|(prefix, suffix)| {
        prefix.contains('-') || suffix.contains('-')
    });
    let use_negative = pattern.negative.is_some()
        && (sign_type == PatternSign::Negative || negative_has_minus && (plus_replaces_minus || approximately));
    let replacement = if approximately {
        if plus_replaces_minus {
            SignReplacement::ApproximatelyPlus
        } else if sign_type == PatternSign::Negative {
            SignReplacement::ApproximatelyMinus
        } else {
            SignReplacement::Approximately
        }
    } else if plus_replaces_minus {
        SignReplacement::Plus
    } else {
        SignReplacement::Minus
    };
    let (negative_prefix, negative_suffix) = pattern.negative.unwrap_or(("", ""));
    let (prefix, suffix) = if use_negative {
        (negative_prefix, negative_suffix)
    } else {
        (pattern.positive_prefix, pattern.positive_suffix)
    };
    let prepend_sign = if use_negative {
        false
    } else {
        sign_type == PatternSign::Negative || plus_replaces_minus || approximately
    };
    let mut result = Modifier::empty();
    write_pattern_half(&mut result.prefix, prefix, prepend_sign, replacement, context);
    write_pattern_half(&mut result.suffix, suffix, false, replacement, context);
    Some(result.currency_boundaries())
}

fn currency_entry(code: &str) -> Option<&'static CurrencyNames> {
    CURRENCY_NAMES.binary_search_by_key(&code, |(code, _)| *code)
        .ok().map(|index| &CURRENCY_NAMES[index].1)
}

fn currency_symbol(code: &str, display: CurrencyDisplay) -> String {
    let entry = currency_entry(code);
    match display {
        CurrencyDisplay::Code => code.to_owned(),
        CurrencyDisplay::Symbol => entry.and_then(|entry| entry.0).unwrap_or(code).to_owned(),
        CurrencyDisplay::NarrowSymbol => entry
            .and_then(|entry| entry.1.or(entry.0)).unwrap_or(code).to_owned(),
        CurrencyDisplay::Name => code.to_owned(),
    }
}

fn system_patterns(system: &str) -> &'static NumberSystemPatterns {
    let index = NUMBER_SYSTEM_PATTERNS.binary_search_by_key(&system, |(name, _)| *name)
        .or_else(|_| NUMBER_SYSTEM_PATTERNS.binary_search_by_key(&"latn", |(name, _)| *name))
        .expect("locked number data lacks latn patterns");
    &NUMBER_SYSTEM_PATTERNS[index].1
}

fn unit_entry(unit: &str) -> Option<&'static UnitPatterns> {
    UNIT_PATTERNS.binary_search_by_key(&unit, |(name, _)| *name)
        .ok().map(|index| &UNIT_PATTERNS[index].1)
}

fn unit_width<'a>(unit: &'a UnitPatterns, display: UnitDisplay) -> &'a UnitWidthPatterns {
    match display {
        UnitDisplay::Long => &unit.0,
        UnitDisplay::Short => &unit.1,
        UnitDisplay::Narrow => &unit.2,
    }
}

fn unit_pattern(
    unit: &str,
    display: UnitDisplay,
    category: PluralCategory,
    range_composition: bool,
) -> Option<String> {
    let index = plural_index(category);
    if let Some(patterns) = unit_entry(unit) {
        return Some(unit_width(patterns, display).0[index].to_owned());
    }
    let (numerator, denominator) = unit.split_once("-per-")?;
    if denominator.contains("-per-") {
        return None;
    }
    let numerator_patterns = unit_entry(numerator)?;
    let denominator_patterns = unit_entry(denominator)?;
    let numerator_width = unit_width(numerator_patterns, display);
    let denominator_width = unit_width(denominator_patterns, display);
    let lead = numerator_width.0[index].to_owned();
    if numerator == "percent" && display != UnitDisplay::Long && !range_composition {
        return Some(lead);
    }
    let trail = if let Some(pattern) = denominator_width.1 {
        pattern.replacen("{0}", &lead, 1)
    } else {
        let denominator_template = denominator_width.0[plural_index(PluralCategory::One)];
        let denominator_text = denominator_template.replace("{0}", "");
        let denominator_text = denominator_text.trim_matches(char::is_whitespace);
        UNIT_PER_PATTERNS[display.data_index()]
            .replacen("{0}", &lead, 1)
            .replacen("{1}", denominator_text, 1)
    };
    Some(trail)
}

fn outer_modifier(
    locale: &Locale,
    options: &StyleOptions,
    style: &FormatStyle,
    category: PluralCategory,
    range_composition: bool,
) -> Option<Modifier> {
    let system = numbering(locale);
    let patterns = system_patterns(system);
    match style.style {
        Style::Currency if style.currency_display == CurrencyDisplay::Name => {
            let code = options.currency()?;
            let index = plural_index(category);
            let name = currency_entry(&code).map_or(code.as_str(), |entry| entry.2[index]);
            let template = patterns.3[index].replace("{1}", name);
            template_modifier(&template, NumberPart::Currency)
        }
        Style::Unit => {
            let unit = options.unit()?;
            let percent_middle = unit == "percent"
                && style.notation != Notation::Compact
                && style.unit_display != UnitDisplay::Long;
            if percent_middle {
                return Some(Modifier::empty());
            }
            let template = unit_pattern(unit, style.unit_display, category, range_composition)?;
            template_modifier(&template, NumberPart::Unit)
        }
        Style::Percent if style.notation == Notation::Compact => {
            let template = unit_pattern("percent", UnitDisplay::Short, category, range_composition)?;
            template_modifier(&template, NumberPart::Unit)
        }
        _ => Some(Modifier::empty()),
    }
}

fn is_decimal_digit(char: char) -> bool {
    properties::general_category(char).is_some_and(|category| {
        category == icu_properties::props::GeneralCategory::DecimalNumber
    })
}

fn is_symbol_or_separator(char: char) -> bool {
    use icu_properties::props::GeneralCategory::*;
    properties::general_category(char).is_some_and(|category| {
        matches!(category, SpaceSeparator | LineSeparator | ParagraphSeparator |
            MathSymbol | CurrencySymbol | ModifierSymbol | OtherSymbol)
    })
}

fn first_digit(parts: &NumberParts) -> bool {
    parts.0.first()
        .and_then(|(_, text)| text.chars().next()).is_some_and(is_decimal_digit)
}

fn last_digit(parts: &NumberParts) -> bool {
    parts.0.last()
        .and_then(|(_, text)| text.chars().next_back()).is_some_and(is_decimal_digit)
}


#[derive(Clone, Copy, PartialEq, Eq)]
enum SpecialNumber {
    Nan,
    PositiveInfinity,
    NegativeInfinity,
}

struct FormattedNumber {
    quantity: Option<Decimal>,
    exponent: i16,
    special: Option<SpecialNumber>,
    operands: [f64; 7],
    digits: NumberParts,
    middle: Modifier,
    outer: Modifier,
}

fn flatten_number(number: FormattedNumber) -> NumberParts {
    let has_first_digit = first_digit(&number.digits);
    let has_last_digit = last_digit(&number.digits);
    let FormattedNumber { digits, middle, outer, .. } = number;
    let prefix_padding = has_first_digit
        && middle.prefix_currency.is_some_and(|char| !is_symbol_or_separator(char));
    let suffix_padding = has_last_digit
        && middle.suffix_currency.is_some_and(|char| !is_symbol_or_separator(char));
    let mut output = NumberParts(Vec::new(), NumberPart::Literal);
    for (kind, text) in outer.prefix {
        output.push_owned(kind, text);
    }
    for (kind, text) in middle.prefix {
        output.push_owned(kind, text);
    }
    if prefix_padding {
        output.push(NumberPart::Literal, "\u{a0}").ok();
    }
    for (kind, text) in digits.0 {
        output.push_owned(kind, text);
    }
    if suffix_padding {
        output.push(NumberPart::Literal, "\u{a0}").ok();
    }
    for (kind, text) in middle.suffix {
        output.push_owned(kind, text);
    }
    for (kind, text) in outer.suffix {
        output.push_owned(kind, text);
    }
    output
}

fn modifier_text_len(parts: &[(NumberPart, String)]) -> usize {
    parts.iter().map(|(_, text)| text.len()).sum()
}

fn append_flattened_text(
    output: &mut String,
    middle: &Modifier,
    has_first_digit: bool,
    has_last_digit: bool,
    write_outer_prefix: impl FnOnce(&mut String),
    write_digits: impl FnOnce(&mut String),
    write_outer_suffix: impl FnOnce(&mut String),
) {
    write_outer_prefix(output);
    for (_, text) in &middle.prefix {
        output.push_str(text);
    }
    if has_first_digit
        && middle.prefix_currency.is_some_and(|char| !is_symbol_or_separator(char))
    {
        output.push('\u{a0}');
    }
    write_digits(output);
    if has_last_digit
        && middle.suffix_currency.is_some_and(|char| !is_symbol_or_separator(char))
    {
        output.push('\u{a0}');
    }
    for (_, text) in &middle.suffix {
        output.push_str(text);
    }
    write_outer_suffix(output);
}

#[cfg(test)]
fn flatten_number_text(number: &FormattedNumber) -> String {
    let mut output = String::with_capacity(
        modifier_text_len(&number.outer.prefix)
            + modifier_text_len(&number.middle.prefix)
            + modifier_text_len(&number.digits.0)
            + modifier_text_len(&number.middle.suffix)
            + modifier_text_len(&number.outer.suffix)
            + 2,
    );
    append_flattened_text(
        &mut output,
        &number.middle,
        first_digit(&number.digits),
        last_digit(&number.digits),
        |output| {
            for (_, text) in &number.outer.prefix {
                output.push_str(text);
            }
        },
        |output| {
            for (_, text) in &number.digits.0 {
                output.push_str(text);
            }
        },
        |output| {
            for (_, text) in &number.outer.suffix {
                output.push_str(text);
            }
        },
    );
    output
}

fn semantic_identity(
    first: &FormattedNumber,
    last: &FormattedNumber,
    equal_before_rounding: bool,
) -> bool {
    if first.middle != last.middle {
        return false;
    }
    if first.exponent != last.exponent {
        return false;
    }
    if equal_before_rounding {
        return true;
    }
    match (&first.quantity, &last.quantity) {
        (Some(first_quantity), Some(last_quantity)) => first_quantity == last_quantity,
        (None, None) => first.special == last.special,
        _ => false,
    }
}

fn special_number(text: &str) -> Option<SpecialNumber> {
    match text {
        "NaN" => Some(SpecialNumber::Nan),
        "Infinity" => Some(SpecialNumber::PositiveInfinity),
        "-Infinity" => Some(SpecialNumber::NegativeInfinity),
        _ => None,
    }
}


fn parse_sign_choice(sign: u8) -> Option<SignChoice> {
    match sign {
        0 => Some(SignChoice::Auto),
        1 => Some(SignChoice::Never),
        2 => Some(SignChoice::Always),
        3 => Some(SignChoice::ExceptZero),
        4 => Some(SignChoice::Negative),
        _ => None,
    }
}

struct OuterText {
    prefix: String,
    suffix: String,
}

pub struct NumberFormatter {
    locale: Locale,
    digits: DigitOptions,
    sign_choice: SignChoice,
    style_options: StyleOptions,
    format_style: FormatStyle,
    formatter: DecimalFormatter,
    decimal_symbols: DataPayload<DecimalSymbolsV1>,
    decimal_digits: DataPayload<DecimalDigitsV1>,
    grouping: GroupingStrategy,
    exponent_formatter: Option<DecimalFormatter>,
    plurals: PluralRules,
    affixes: Affixes,
    plus: &'static str,
    minus: &'static str,
    currency: Option<String>,
    percent_kind: NumberPart,
    standard_middle_pattern: &'static str,
    standard_middle: [Modifier; 4],
    outer_text: [OuterText; 6],
}

impl NumberFormatter {
    fn new(
        locale: Locale,
        digits: DigitOptions,
        grouping: u8,
        sign: u8,
        style_options: StyleOptions,
    ) -> Option<Self> {
        let sign_choice = parse_sign_choice(sign)?;
        let format_style = FormatStyle::parse(&style_options)?;
        let grouping = match grouping {
            0 if format_style.notation == Notation::Compact => GroupingStrategy::Min2,
            0 => GroupingStrategy::Auto,
            1 => GroupingStrategy::Never,
            2 => GroupingStrategy::Always,
            3 => GroupingStrategy::Min2,
            _ => return None,
        };
        let system = numbering(&locale).to_owned();
        let affixes = affixes(&locale, &system);
        let patterns = system_patterns(&system);
        let decimal_data = DecimalCapture::default();
        let formatter = DecimalFormatter::try_new_unstable(
            &decimal_data, (&locale).into(), grouping.into(),
        ).ok()?;
        let decimal_symbols = decimal_data.symbols.into_inner()?;
        let decimal_digits = decimal_data.digits.into_inner()?;
        let exponent_formatter = if digits.exponent_interval != 0
            && format_style.notation != Notation::Compact
        {
            Some(DecimalFormatter::try_new_unstable(
                &NumberData, (&locale).into(), GroupingStrategy::Never.into(),
            ).ok()?)
        } else {
            None
        };
        let plurals = PluralRules::new(locale.clone(), false).ok()?;
        let currency = if format_style.style == Style::Currency
            && format_style.currency_display != CurrencyDisplay::Name
        {
            Some(currency_symbol(&style_options.currency()?, format_style.currency_display))
        } else {
            None
        };
        let percent_middle = match format_style.style {
            Style::Percent => format_style.notation != Notation::Compact,
            Style::Unit => style_options.unit() == Some("percent")
                && format_style.notation != Notation::Compact
                && format_style.unit_display != UnitDisplay::Long,
            _ => false,
        };
        let standard_middle_pattern = if percent_middle {
            affixes.0
        } else if format_style.style == Style::Currency
            && format_style.currency_display != CurrencyDisplay::Name
        {
            if format_style.accounting && sign_choice != SignChoice::Never {
                patterns.2
            } else {
                patterns.1
            }
        } else {
            patterns.0
        };
        let (plus, minus) = sign_symbols(&system);
        let percent_kind = if format_style.style == Style::Percent {
            NumberPart::PercentSign
        } else {
            NumberPart::Unit
        };
        let context = AffixContext {
            plus,
            minus,
            approximately: affixes.5,
            percent: affixes.1,
            percent_kind,
            currency: currency.as_deref(),
            compact: false,
        };
        let signums = [
            Signum::Negative,
            Signum::NegativeZero,
            Signum::PositiveZero,
            Signum::Positive,
        ];
        let mut standard_middle = Vec::with_capacity(signums.len());
        for signum in signums {
            standard_middle.push(pattern_modifier(
                standard_middle_pattern, sign_choice, signum, false, &context,
            )?);
        }
        let standard_middle: [Modifier; 4] = standard_middle.try_into().ok()?;
        let categories = [
            PluralCategory::Zero,
            PluralCategory::One,
            PluralCategory::Two,
            PluralCategory::Few,
            PluralCategory::Many,
            PluralCategory::Other,
        ];
        let mut outer_text = Vec::with_capacity(categories.len());
        for category in categories {
            let modifier = outer_modifier(&locale, &style_options, &format_style, category, false)?;
            outer_text.push(OuterText {
                prefix: modifier.prefix.iter().map(|(_, text)| text.as_str()).collect(),
                suffix: modifier.suffix.iter().map(|(_, text)| text.as_str()).collect(),
            });
        }
        let outer_text: [OuterText; 6] = outer_text.try_into().ok()?;
        Some(Self {
            locale,
            digits,
            sign_choice,
            style_options,
            format_style,
            formatter,
            decimal_symbols,
            decimal_digits,
            grouping,
            exponent_formatter,
            plurals,
            affixes,
            plus,
            minus,
            currency,
            percent_kind,
            standard_middle_pattern,
            standard_middle,
            outer_text,
        })
    }
}

struct PreparedNumber {
    quantity: Option<Decimal>,
    exponent: i16,
    compact_pattern: Option<&'static str>,
    scientific_exponent: i16,
    special: Option<SpecialNumber>,
    signum: Signum,
    operands: [f64; 7],
}

fn prepare_number(
    formatter: &NumberFormatter,
    text: &str,
    numeric_input: f64,
) -> Option<PreparedNumber> {
    let digits = &formatter.digits;
    let style = &formatter.format_style;
    let mut quantity = None;
    let mut exponent = 0_i16;
    let mut compact_pattern = None;
    let mut scientific_exponent = 0_i16;
    let special = special_number(text);
    let signum;
    let operands;
    if let Some(special) = special {
        signum = match special {
            SpecialNumber::Nan => Signum::PositiveZero,
            SpecialNumber::PositiveInfinity => Signum::Positive,
            SpecialNumber::NegativeInfinity => Signum::Negative,
        };
        let infinite = matches!(special, SpecialNumber::PositiveInfinity | SpecialNumber::NegativeInfinity);
        let n = if infinite { f64::INFINITY } else { f64::NAN };
        operands = [n, n, 0.0, 0.0, 0.0, 0.0, 0.0];
    } else {
        let mut input = increment_input(numeric_input, digits.increment).or_else(|| parse_decimal(text))?;
        if digits.percent {
            input.nonzero_magnitude_start().checked_add(2)?;
            input.trim_start();
            input.trim_end();
            input.multiply_pow10(2);
        }
        let rounded = if style.notation == Notation::Compact {
            let table = if style.style == Style::Currency && style.currency_display != CurrencyDisplay::Name {
                COMPACT_CURRENCY_SHORT
            } else if style.compact_long {
                COMPACT_DECIMAL_LONG
            } else {
                COMPACT_DECIMAL_SHORT
            };
            let compact = round_compact(&input, digits, table, &formatter.plurals)?;
            exponent = compact.exponent;
            compact_pattern = compact.pattern;
            compact.value
        } else {
            let interval = i16::from(digits.exponent_interval);
            if interval != 0 {
                let magnitude = input.nonzero_magnitude_start();
                scientific_exponent = magnitude.div_euclid(interval).checked_mul(interval)?;
            }
            let round = |exponent: i16| {
                let mut value = input.clone();
                value.trim_start();
                value.trim_end();
                value.multiply_pow10(exponent.checked_neg()?);
                digits.round(value)
            };
            let mut value = round(scientific_exponent)?;
            if interval != 0 && value.nonzero_magnitude_start() >= interval {
                scientific_exponent = scientific_exponent.checked_add(interval)?;
                value = round(scientific_exponent)?;
            }
            exponent = scientific_exponent;
            value
        };
        signum = if rounded.sign() == fixed_decimal::Sign::Negative {
            if rounded.is_zero() { Signum::NegativeZero } else { Signum::Negative }
        } else if rounded.is_zero() {
            Signum::PositiveZero
        } else {
            Signum::Positive
        };
        operands = if style.uses_plural() { plural_operands(&rounded, exponent) } else { [0.0; 7] };
        quantity = Some(rounded);
    }


    Some(PreparedNumber {
        quantity,
        exponent,
        compact_pattern,
        scientific_exponent,
        special,
        signum,
        operands,
    })
}

fn render_number(
    formatter: &NumberFormatter,
    text: &str,
    numeric_input: f64,
    approximately: bool,
    range_composition: bool,
    plural_override: Option<PluralCategory>,
) -> Option<FormattedNumber> {
    let digits = &formatter.digits;
    let sign_choice = formatter.sign_choice;
    let style = &formatter.format_style;
    let affixes = formatter.affixes;
    let PreparedNumber {
        quantity,
        exponent,
        compact_pattern,
        scientific_exponent,
        special,
        signum,
        operands,
    } = prepare_number(formatter, text, numeric_input)?;
    let mut number = NumberParts(Vec::new(), NumberPart::Literal);
    if let Some(special) = special {
        let mut value = Decimal::from(0);
        value.apply_sign_display(SignDisplay::Never);
        formatter.formatter.format(&value).write_to_parts(&mut number).ok()?;
        let (kind, symbol) = if special == SpecialNumber::Nan {
            (NumberPart::Nan, affixes.4)
        } else {
            (NumberPart::Infinity, affixes.3)
        };
        for (part, text) in &mut number.0 {
            if *part == NumberPart::Integer {
                *part = kind;
                *text = symbol.to_owned();
            }
        }
    } else if let Some(rounded) = &quantity {
        let mut value = rounded.clone();
        value.apply_sign_display(SignDisplay::Never);
        formatter.formatter.format(&value).write_to_parts(&mut number).ok()?;
        if i16::from(digits.exponent_interval) != 0 && style.notation != Notation::Compact {
            number.push(NumberPart::ExponentSeparator, affixes.2).ok()?;
            let ungrouped = formatter.exponent_formatter.as_ref()?;
            let mut exponent_parts = NumberParts(Vec::new(), NumberPart::Literal);
            ungrouped.format(&Decimal::from(scientific_exponent)).write_to_parts(&mut exponent_parts).ok()?;
            for (kind, text) in exponent_parts.0 {
                let kind = match kind {
                    NumberPart::Integer => NumberPart::ExponentInteger,
                    NumberPart::MinusSign => NumberPart::ExponentMinusSign,
                    kind => kind,
                };
                number.push(kind, &text).ok()?;
            }
        }
    }

    let category = if style.uses_plural() {
        plural_override.unwrap_or_else(|| formatter.plurals.category(&operands))
    } else {
        PluralCategory::Other
    };
    let outer = outer_modifier(&formatter.locale, &formatter.style_options, style, category, range_composition)?;
    let middle_pattern = compact_pattern.unwrap_or(formatter.standard_middle_pattern);
    let context = AffixContext {
        plus: formatter.plus,
        minus: formatter.minus,
        approximately: affixes.5,
        percent: affixes.1,
        percent_kind: formatter.percent_kind,
        currency: formatter.currency.as_deref(),
        compact: compact_pattern.is_some(),
    };
    let middle = pattern_modifier(middle_pattern, sign_choice, signum, approximately, &context)?;
    Some(FormattedNumber {
        quantity,
        exponent,
        special,
        operands,
        digits: number,
        middle,
        outer,
    })
}

fn render_number_text(
    formatter: &NumberFormatter,
    text: &str,
    numeric_input: f64,
) -> Option<String> {
    let digits = &formatter.digits;
    let style = &formatter.format_style;
    let affixes = formatter.affixes;
    let PreparedNumber {
        quantity,
        compact_pattern,
        scientific_exponent,
        special,
        signum,
        operands,
        ..
    } = prepare_number(formatter, text, numeric_input)?;
    let mut digit_text = String::new();
    if let Some(special) = special {
        digit_text.push_str(if special == SpecialNumber::Nan { affixes.4 } else { affixes.3 });
    } else if let Some(rounded) = &quantity {
        append_unsigned_decimal(
            &mut digit_text,
            &rounded.absolute,
            formatter.decimal_symbols.get(),
            formatter.decimal_digits.get(),
            formatter.grouping,
        );
        if i16::from(digits.exponent_interval) != 0 && style.notation != Notation::Compact {
            digit_text.push_str(affixes.2);
            formatter.exponent_formatter.as_ref()?
                .format(&Decimal::from(scientific_exponent))
                .write_to(&mut digit_text).ok()?;
        }
    }
    let category = if style.uses_plural() {
        formatter.plurals.category(&operands)
    } else {
        PluralCategory::Other
    };
    let outer = &formatter.outer_text[plural_index(category)];
    let middle_pattern = compact_pattern.unwrap_or(formatter.standard_middle_pattern);
    let context = AffixContext {
        plus: formatter.plus,
        minus: formatter.minus,
        approximately: affixes.5,
        percent: affixes.1,
        percent_kind: formatter.percent_kind,
        currency: formatter.currency.as_deref(),
        compact: compact_pattern.is_some(),
    };
    let compact_middle;
    let middle = if compact_pattern.is_some() {
        compact_middle = pattern_modifier(
            middle_pattern, formatter.sign_choice, signum, false, &context,
        )?;
        &compact_middle
    } else {
        &formatter.standard_middle[signum_index(signum)]
    };
    let has_first_digit = digit_text.chars().next().is_some_and(is_decimal_digit);
    let has_last_digit = digit_text.chars().next_back().is_some_and(is_decimal_digit);
    let mut output = String::with_capacity(
        outer.prefix.len()
            + modifier_text_len(&middle.prefix)
            + digit_text.len()
            + modifier_text_len(&middle.suffix)
            + outer.suffix.len()
            + 2,
    );
    append_flattened_text(
        &mut output,
        &middle,
        has_first_digit,
        has_last_digit,
        |output| output.push_str(&outer.prefix),
        |output| output.push_str(&digit_text),
        |output| output.push_str(&outer.suffix),
    );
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

fn append_range_part(
    result: &mut Vec<RangePart>,
    kind: NumberPart,
    source: Source,
    text: &str,
) {
    if text.is_empty() {
        return;
    }
    if let Some((NumberPart::Literal, prior_source, prior)) = result.last_mut()
        && kind == NumberPart::Literal
    {
        prior.push_str(text);
        if *prior_source != source {
            *prior_source = Source::Shared;
        }
    } else {
        result.push((kind, source, text.to_owned()));
    }
}

fn append_modifier(
    result: &mut Vec<RangePart>,
    modifier: &Modifier,
    source: Source,
    prefix: bool,
    digit_boundary: bool,
) {
    let parts = if prefix { &modifier.prefix } else { &modifier.suffix };
    if !prefix && digit_boundary {
        if modifier.suffix_currency.is_some_and(|char| !is_symbol_or_separator(char)) {
            append_range_part(result, NumberPart::Literal, source, "\u{a0}");
        }
    }
    for (kind, text) in parts {
        for (split_kind, split_text) in sign_parts(*kind, text) {
            append_range_part(result, split_kind, source, &split_text);
        }
    }
    if prefix && digit_boundary {
        if modifier.prefix_currency.is_some_and(|char| !is_symbol_or_separator(char)) {
            append_range_part(result, NumberPart::Literal, source, "\u{a0}");
        }
    }
}

fn append_digits(
    result: &mut Vec<RangePart>,
    number: &FormattedNumber,
    source: Source,
) {
    for (kind, text) in &number.digits.0 {
        append_range_part(result, *kind, source, text);
    }
}


fn apply_collapsed_currency_spacing_sources(
    result: &mut [RangePart],
    first: &FormattedNumber,
    last: &FormattedNumber,
    infix_len: usize,
) {
    let first_len: usize = first.digits.0.iter()
        .map(|(_, text)| text.chars().count()).sum();
    let last_len: usize = last.digits.0.iter()
        .map(|(_, text)| text.chars().count()).sum();
    let mut positions = Vec::with_capacity(result.len());
    let mut position = 0_usize;
    let mut first_digit_position = None;
    for (index, (_, source, text)) in result.iter().enumerate() {
        positions.push(position);
        if first_digit_position.is_none() && *source == Source::Start {
            first_digit_position = Some((index, position));
        }
        position += text.chars().count();
    }
    let Some((_, first_position)) = first_digit_position else { return };
    if first_position == 0 {
        return;
    }
    let start_start = first_position - 1;
    let start_end = start_start + first_len;
    let end_start = start_end + infix_len;
    let end_end = end_start + last_len;
    for ((part, source, text), start) in result.iter_mut().zip(positions) {
        let end = start + text.chars().count();
        *source = if start >= start_start && end <= start_end {
            Source::Start
        } else if start >= end_start && end <= end_end {
            Source::End
        } else {
            Source::Shared
        };
        let _ = part;
    }
}

fn render_number_range(
    locale: &Locale,
    first: &FormattedNumber,
    last: &FormattedNumber,
    approximately: impl FnOnce() -> Option<FormattedNumber>,
    outer_shared: Modifier,
    equal_before_rounding: bool,
) -> Option<Vec<RangePart>> {
    let Affixes(_, _, _, _, _, _, pattern) = affixes(locale, numbering(locale));
    if semantic_identity(first, last, equal_before_rounding) {
        let number = approximately()?;
        return Some(flatten_number(number).0.into_iter()
            .map(|(kind, text)| (kind, Source::Shared, text)).collect());
    }
    let collapse_middle = first.middle == last.middle && first.middle.codepoints() > 1;
    let repeated_middle = !collapse_middle && first.middle.codepoints() != 0;
    let repeated_exponent = first.digits.0.iter()
        .any(|(kind, _)| *kind == NumberPart::ExponentSeparator);
    let mut result = Vec::new();
    let (outer_prefix, rest) = pattern.split_once("{0}")?;
    let (separator, outer_suffix) = rest.split_once("{1}")?;
    append_range_part(&mut result, NumberPart::Literal, Source::Shared, outer_prefix);
    append_modifier(&mut result, &outer_shared, Source::Shared, true, false);
    if collapse_middle {
        append_modifier(&mut result, &first.middle, Source::Shared, true, first_digit(&first.digits));
    } else {
        append_modifier(&mut result, &first.middle, Source::Start, true, first_digit(&first.digits));
    }
    append_digits(&mut result, first, Source::Start);
    if !collapse_middle {
        append_modifier(&mut result, &first.middle, Source::Start, false, last_digit(&first.digits));
    }
    let mut infix = separator.to_owned();
    if repeated_middle || repeated_exponent {
        let whitespace = |c: char| matches!(c, '\u{0009}'..='\u{000d}' | ' ' | '\u{0085}' |
            '\u{200e}' | '\u{200f}' | '\u{2028}' | '\u{2029}');
        if !infix.starts_with(whitespace) {
            infix.insert(0, ' ');
        }
        if !infix.ends_with(whitespace) {
            infix.push(' ');
        }
    }
    append_range_part(&mut result, NumberPart::Literal, Source::Shared, &infix);
    if !collapse_middle {
        append_modifier(&mut result, &last.middle, Source::End, true, first_digit(&last.digits));
    }
    append_digits(&mut result, last, Source::End);
    if collapse_middle {
        append_modifier(&mut result, &first.middle, Source::Shared, false, last_digit(&last.digits));
    } else {
        append_modifier(&mut result, &last.middle, Source::End, false, last_digit(&last.digits));
    }
    append_modifier(&mut result, &outer_shared, Source::Shared, false, false);
    append_range_part(&mut result, NumberPart::Literal, Source::Shared, outer_suffix);
    if collapse_middle
        && first.middle.prefix_currency.is_some_and(|char| !is_symbol_or_separator(char))
        && first_digit(&first.digits)
    {
        apply_collapsed_currency_spacing_sources(
            &mut result, first, last, infix.chars().count(),
        );
    }
    Some(result)
}

type EmitPart = unsafe extern "C" fn(*mut c_void, u8, u8, *const c_char, usize);

fn format_number_parts(
    formatter: &NumberFormatter,
    input: DecimalInput,
    end: Option<DecimalInput>,
) -> Option<Vec<RangePart>> {
    let first = render_number(
        formatter, input.text, input.numeric, false, end.is_some(), None,
    )?;
    let Some(end) = end else {
        return Some(flatten_number(first).0.into_iter()
            .map(|(kind, text)| (kind, Source::Shared, text)).collect());
    };
    let last = render_number(formatter, end.text, end.numeric, false, true, None)?;
    let range_category = if formatter.format_style.uses_plural() {
        formatter.plurals.range_category(&first.operands, &last.operands)
    } else {
        PluralCategory::Other
    };
    let outer = outer_modifier(
        &formatter.locale, &formatter.style_options, &formatter.format_style,
        range_category, true,
    )?;
    let equal_before_rounding = input.is_number && end.is_number && input.numeric == end.numeric;
    render_number_range(
        &formatter.locale, &first, &last,
        || render_number(formatter, input.text, input.numeric, true, true, None),
        outer,
        equal_before_rounding,
    )
}

/// Creates a number formatter, returning null for unsupported or invalid input.
///
/// # Safety
/// The locale must be a nonempty readable UTF-8 buffer of its given length in one
/// allocation. Options must reference live shared-readable structs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn node_icu4x_number_new(
    locale: *const c_char, locale_len: usize, digits: *const DigitOptions,
    style: *const StyleOptions, grouping: u8, sign: u8,
) -> *mut NumberFormatter {
    if locale.is_null() || locale_len == 0 || locale_len > isize::MAX as usize
        || digits.is_null() || !digits.is_aligned() || style.is_null() || !style.is_aligned()
    {
        return ptr::null_mut();
    }
    panic::catch_unwind(|| {
        // SAFETY: the caller supplies a nonempty readable locale allocation.
        let locale = unsafe { slice::from_raw_parts(locale.cast::<u8>(), locale_len) };
        let locale: Locale = str::from_utf8(locale).ok()?.parse().ok()?;
        // SAFETY: the caller supplies a live shared-readable digit-options struct.
        let digits = unsafe { &*digits };
        // SAFETY: the caller supplies a live shared-readable style-options struct.
        let style = unsafe { &*style };
        Some(Box::into_raw(Box::new(NumberFormatter::new(
            locale, *digits, grouping, sign, *style,
        )?)))
    })
    .ok()
    .flatten()
    .unwrap_or(ptr::null_mut())
}

/// Drops a number formatter handle.
///
/// # Safety
/// A non-null pointer must come from `node_icu4x_number_new` and be dropped once,
/// after all calls using it have finished.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn node_icu4x_number_drop(formatter: *mut NumberFormatter) {
    if !formatter.is_null() {
        // SAFETY: ownership of this Box is returned exactly once.
        drop(unsafe { Box::from_raw(formatter) });
    }
}

/// Formats a decimal or decimal range without losing significant digits.
///
/// # Safety
/// The formatter and input structs must stay live and shared-readable. Their decimal
/// text must be nonempty readable UTF-8 in one allocation. A null end input requests
/// single-value formatting. The callback must not unwind or retain the borrowed bytes
/// past the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn node_icu4x_number_format(
    formatter: *const NumberFormatter, input: *const NumberInput,
    end: *const NumberInput, output: u8, emit: Option<EmitPart>, context: *mut c_void,
) -> bool {
    let Some(emit) = emit else { return false };
    let parts = match output {
        0 => false,
        1 => true,
        _ => return false,
    };
    if formatter.is_null() || !formatter.is_aligned()
        || input.is_null() || !input.is_aligned()
        || (!end.is_null() && !end.is_aligned())
    {
        return false;
    }
    panic::catch_unwind(|| {
        // SAFETY: the caller keeps the formatter live and shared-readable.
        let formatter = unsafe { &*formatter };
        // SAFETY: the caller supplies a live shared-readable input struct.
        let input = unsafe { &*input };
        if input.text.is_null() || input.text_len == 0 || input.text_len > isize::MAX as usize {
            return false;
        }
        // SAFETY: the caller supplies a nonempty readable input allocation.
        let text = unsafe { slice::from_raw_parts(input.text.cast::<u8>(), input.text_len) };
        let Ok(text) = str::from_utf8(text) else { return false };
        let input_value = DecimalInput { text, numeric: input.numeric, is_number: input.is_number };
        let end_value = if end.is_null() {
            None
        } else {
            // SAFETY: a non-null end supplies a live shared-readable input struct.
            let end = unsafe { &*end };
            if end.text.is_null() || end.text_len == 0 || end.text_len > isize::MAX as usize {
                return false;
            }
            // SAFETY: a non-null end supplies a nonempty readable allocation.
            let end_slice = unsafe { slice::from_raw_parts(end.text.cast::<u8>(), end.text_len) };
            let Ok(end_text) = str::from_utf8(end_slice) else { return false };
            Some(DecimalInput { text: end_text, numeric: end.numeric, is_number: end.is_number })
        };
        if !parts && end_value.is_none() {
            let Some(text) = render_number_text(formatter, input_value.text, input_value.numeric) else {
                return false;
            };
            // SAFETY: the callback only borrows the valid UTF-8 bytes for this call.
            unsafe { emit(context, NumberPart::Literal as u8, Source::Shared as u8, text.as_ptr().cast(), text.len()) };
            return true;
        }
        let Some(parts) = format_number_parts(formatter, input_value, end_value) else {
            return false;
        };
        for (kind, source, value) in parts {
            // SAFETY: the callback only borrows the valid UTF-8 bytes for this call.
            unsafe { emit(context, kind as u8, source as u8, value.as_ptr().cast(), value.len()) };
        }
        true
    }).unwrap_or(false)
}

#[cfg(test)]
fn decimal_style() -> StyleOptions {
    StyleOptions {
        style: 0,
        notation: 0,
        compact_display: 0,
        currency_display: 1,
        currency_sign: 0,
        unit_display: 0,
        currency: [b'U', b'S', b'D'],
        unit_len: 0,
        unit: [0; 64],
    }
}

#[cfg(test)]
fn render_decimal(
    locale: &Locale,
    digits: &DigitOptions,
    grouping: u8,
    sign: u8,
    text: &str,
    numeric_input: f64,
) -> Option<NumberParts> {
    let style = if digits.percent {
        StyleOptions { style: 1, ..decimal_style() }
    } else {
        decimal_style()
    };
    let formatter = NumberFormatter::new(locale.clone(), *digits, grouping, sign, style)?;
    render_number(&formatter, text, numeric_input, false, false, None)
        .map(|number| flatten_number(number))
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
    fn numeric_numbering_systems_render() {
        let options = DigitOptions {
            minimum_integer_digits: 1,
            minimum_fraction_digits: 0,
            maximum_fraction_digits: 3,
            minimum_significant_digits: 1,
            maximum_significant_digits: 21,
            rounding_type: 0,
            rounding_mode: 6,
            strip_if_integer: false,
            increment: 1,
            percent: false,
            exponent_interval: 0,
        };
        for (system, _) in NUMBERING_DIGITS {
            let locale: Locale = format!("en-u-nu-{system}").parse().unwrap();
            assert!(
                render_decimal(&locale, &options, 0, 0, "-1234.5", -1234.5).is_some(),
                "{system}"
            );
        }
    }


    #[test]
    fn compact_auto_grouping_uses_minimum_two_digits() {
        let options = DigitOptions {
            minimum_integer_digits: 4,
            minimum_fraction_digits: 0,
            maximum_fraction_digits: 3,
            minimum_significant_digits: 2,
            maximum_significant_digits: 2,
            rounding_type: 1,
            rounding_mode: 6,
            strip_if_integer: false,
            increment: 1,
            percent: false,
            exponent_interval: 0,
        };
        let style = StyleOptions { notation: 3, ..decimal_style() };
        let locale: Locale = "en".parse().unwrap();
        let input = "779344098.86443";
        for (grouping, expected) in [(0, "0780M"), (2, "0,780M"), (3, "0780M")] {
            let formatter = NumberFormatter::new(locale.clone(), options, grouping, 0, style).unwrap();
            assert_eq!(render_number_text(&formatter, input, 779344098.86443).as_deref(), Some(expected));
        }
    }

    #[test]
    fn text_rendering_matches_part_rendering() {
        let mut options = DigitOptions {
            minimum_integer_digits: 1,
            minimum_fraction_digits: 2,
            maximum_fraction_digits: 2,
            minimum_significant_digits: 1,
            maximum_significant_digits: 21,
            rounding_type: 0,
            rounding_mode: 6,
            strip_if_integer: false,
            increment: 1,
            percent: false,
            exponent_interval: 0,
        };
        let mut unit_style = StyleOptions { style: 3, unit_display: 2, ..decimal_style() };
        let unit = b"kilometer-per-hour";
        unit_style.unit_len = unit.len() as u8;
        unit_style.unit[..unit.len()].copy_from_slice(unit);
        let styles = [
            decimal_style(),
            StyleOptions { style: 1, ..decimal_style() },
            StyleOptions { style: 2, currency_display: 1, ..decimal_style() },
            StyleOptions { style: 2, currency_display: 2, ..decimal_style() },
            unit_style,
            StyleOptions { notation: 3, ..decimal_style() },
        ];
        let inputs = [
            "0", "-0", "1", "-1234.5", "12345.6789", "999500", "1e21",
            ".000012345", "NaN", "Infinity", "-Infinity",
        ];
        for locale_name in [
            "en", "en-u-nu-arab", "en-u-nu-thai", "ar-EG-u-nu-latn",
            "ar-EG-u-nu-thai", "th-u-nu-latn", "en-u-nu-wxyz", "hi-u-nu-deva",
        ] {
            let locale: Locale = locale_name.parse().unwrap();
            for style in styles {
                for grouping in [0, 1, 2, 3] {
                    for minimum_integer_digits in [1, 3] {
                        options.minimum_integer_digits = minimum_integer_digits;
                        options.exponent_interval = 0;
                        let formatter = NumberFormatter::new(
                            locale.clone(), options, grouping, 0, style,
                        ).unwrap();
                        for input in inputs {
                            let numeric = input.parse().unwrap_or(f64::NAN);
                            let parts = render_number(&formatter, input, numeric, false, false, None).unwrap();
                            assert_eq!(
                                render_number_text(&formatter, input, numeric).as_deref(),
                                Some(flatten_number_text(&parts).as_str()),
                                "{locale_name} {input} grouping={grouping} style={}",
                                style.style,
                            );
                        }
                        if style.notation == 0 {
                            options.exponent_interval = 1;
                            let formatter = NumberFormatter::new(
                                locale.clone(), options, grouping, 0, style,
                            ).unwrap();
                            for input in inputs {
                                let numeric = input.parse().unwrap_or(f64::NAN);
                                let parts = render_number(&formatter, input, numeric, false, false, None).unwrap();
                                assert_eq!(
                                    render_number_text(&formatter, input, numeric).as_deref(),
                                    Some(flatten_number_text(&parts).as_str()),
                                    "{locale_name} scientific {input} grouping={grouping} style={}",
                                    style.style,
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn unit_patterns_are_sorted_and_compounds_resolve() {
        assert!(UNIT_PATTERNS.windows(2).all(|pair| pair[0].0 < pair[1].0));
        assert!(unit_pattern("percent", UnitDisplay::Short, PluralCategory::Other, false).is_some());
        assert_eq!(
            unit_pattern("byte", UnitDisplay::Short, PluralCategory::Other, false)
                .and_then(|_| unit_pattern("byte-per-second", UnitDisplay::Short, PluralCategory::Other, false)),
            Some("{0} byte/s".to_owned())
        );
    }

    #[test]
    fn positive_sign_range_parts() {
        let options = DigitOptions {
            minimum_integer_digits: 1,
            minimum_fraction_digits: 0,
            maximum_fraction_digits: 1,
            minimum_significant_digits: 1,
            maximum_significant_digits: 21,
            rounding_type: 0,
            rounding_mode: 6,
            strip_if_integer: false,
            increment: 1,
            percent: false,
            exponent_interval: 0,
        };
        let locale: Locale = "en".parse().unwrap();
        let style = decimal_style();
        let formatter = NumberFormatter::new(locale.clone(), options, 0, 2, style).unwrap();
        let first = render_number(&formatter, "1", 1.0, false, true, None).unwrap();
        let last = render_number(&formatter, "2", 2.0, false, true, None).unwrap();
        let category = formatter.plurals.range_category(&first.operands, &last.operands);
        let outer = outer_modifier(&locale, &style, &FormatStyle::parse(&style).unwrap(), category, true).unwrap();
        let parts = render_number_range(&locale, &first, &last, || None, outer, false).unwrap();
        assert_eq!(parts.iter().map(|(_, _, text)| text.as_str()).collect::<String>(), "+1 – +2");
    }

    #[test]
    fn explicit_positive_decimal_strings_collapse_in_ranges() {
        let options = DigitOptions {
            minimum_integer_digits: 1,
            minimum_fraction_digits: 0,
            maximum_fraction_digits: 2,
            minimum_significant_digits: 1,
            maximum_significant_digits: 21,
            rounding_type: 0,
            rounding_mode: 6,
            strip_if_integer: false,
            increment: 1,
            percent: false,
            exponent_interval: 0,
        };
        let locale: Locale = "en".parse().unwrap();
        let formatter = NumberFormatter::new(locale, options, 0, 0, decimal_style()).unwrap();
        let input = DecimalInput { text: "+1", numeric: 1.0, is_number: false };
        let end = DecimalInput { text: "1", numeric: 1.0, is_number: false };
        let parts = format_number_parts(&formatter, input, Some(end)).unwrap();
        assert_eq!(parts.iter().map(|(_, _, text)| text.as_str()).collect::<String>(), "~1");
    }

    #[test]
    fn negative_decimal_zero_stays_distinct_in_ranges() {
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
        };
        let locale: Locale = "en".parse().unwrap();
        let formatter = NumberFormatter::new(locale, options, 0, 1, decimal_style()).unwrap();
        let text = |start, start_numeric, start_is_number, end, end_numeric, end_is_number| {
            let input = DecimalInput { text: start, numeric: start_numeric, is_number: start_is_number };
            let end = DecimalInput { text: end, numeric: end_numeric, is_number: end_is_number };
            format_number_parts(&formatter, input, Some(end)).unwrap()
                .iter().map(|(_, _, text)| text.as_str()).collect::<String>()
        };
        assert_eq!(text("-0", -0.0, false, "0", 0.0, false), "0–0");
        assert_eq!(text("-0.01", -0.01, false, "0", 0.0, false), "0–0");
        assert_eq!(text("-0.01", -0.01, false, "-0.02", -0.02, false), "~0");
        assert_eq!(text("-0", -0.0, true, "0", 0.0, true), "~0");
        assert_eq!(text("-0", -0.0, true, "0", 0.0, false), "0–0");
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
