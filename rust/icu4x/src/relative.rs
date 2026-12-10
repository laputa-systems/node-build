use std::{
    ffi::{c_char, c_void},
    fmt,
    panic, ptr, slice, str,
    sync::OnceLock,
};

use fixed_decimal::{SignedRoundingMode, UnsignedRoundingMode};
use icu_decimal::{
    DecimalFormatter, DecimalFormatterPreferences, input::Decimal,
    options::GroupingStrategy, parts, provider::DecimalSymbolsV1,
};
use icu_experimental::relativetime::provider::*;
use icu_locale_core::Locale;
use icu_locale_core::extensions::unicode::{key, value};
use icu_locale_core::subtags::{language, region, script, variant};
use icu_locale_fallback::LocaleFallbacker;
use icu_pattern::PatternItem;
use icu_provider::{marker::ErasedMarker, prelude::*};
use writeable::{Part as DecimalPart, PartsWrite, Writeable};

use crate::{SegmenterData, plurals::PluralRules};

include!("relative_markers.rs");

type Patterns = DataPayload<ErasedMarker<RelativeTimePatternData<'static>>>;
type Part = unsafe extern "C" fn(*mut c_void, u32, *const c_char, usize);

static FALLBACK: OnceLock<Result<LocaleFallbacker, DataError>> = OnceLock::new();

/// Returns the newline-separated locale inventory with static lifetime.
///
/// # Safety
/// `length` must point to a writable, aligned size slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn node_icu4x_relative_locales(length: *mut usize) -> *const c_char {
    let locales = include_str!("relative-locales.txt");
    if length.is_null() || !length.is_aligned() {
        return ptr::null();
    }
    // SAFETY: the caller supplies a writable length slot.
    unsafe { length.write(locales.len()) };
    locales.as_ptr().cast()
}

#[derive(Debug)]
pub struct RelativeTime {
    plurals: PluralRules,
    patterns: [Patterns; 8],
    decimals: DecimalFormatter,
    numbering_system: String,
    separators: Separators,
    max_fraction: i16,
}

#[derive(Debug)]
enum Separators {
    Locale,
    Arabic,
    SindhiArabic,
    SindhiExtendedArabic,
    SwissFrench,
}

impl Separators {
    fn localize<'a>(&self, kind: u32, text: &'a str) -> &'a str {
        match (self, kind) {
            (Self::Arabic, 2) => "٬",
            (Self::Arabic, 3) => "٫",
            (Self::SindhiArabic, 2) => "٬",
            (Self::SindhiExtendedArabic, 2) => "،",
            (Self::SindhiArabic | Self::SindhiExtendedArabic, 3) => ".",
            (Self::SwissFrench, 2) => "'",
            _ => text,
        }
    }
}

pub(crate) struct RelativeData;

impl<M: DataMarker> DataProvider<M> for RelativeData
where
    SegmenterData: DataProvider<M>,
{
    fn load(&self, req: DataRequest) -> Result<DataResponse<M>, DataError> {
        let fallback = FALLBACK
            .get_or_init(|| LocaleFallbacker::try_new_unstable(&SegmenterData))
            .as_ref()
            .map_err(|error| *error)?;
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

fn load<M: DataMarker<DataStruct = RelativeTimePatternData<'static>>>(
    locale: &DataLocale,
) -> Result<Patterns, DataError>
where
    SegmenterData: DataProvider<M>,
{
    <RelativeData as DataProvider<M>>::load(&RelativeData, DataRequest {
        id: DataIdentifierBorrowed::for_locale(locale),
        metadata: Default::default(),
    }).map(|response| response.payload.cast())
}

#[derive(Default)]
struct NumberParts {
    parts: Vec<(u32, String)>,
    kind: u32,
}

impl fmt::Write for NumberParts {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        if text.is_empty() {
            return Ok(());
        }
        if let Some((kind, current)) = self.parts.last_mut()
            && *kind == self.kind
        {
            current.push_str(text);
        } else {
            self.parts.push((self.kind, text.to_owned()));
        }
        Ok(())
    }
}

impl PartsWrite for NumberParts {
    type SubPartsWrite = Self;

    fn with_part(&mut self, part: DecimalPart, mut write: impl FnMut(&mut Self) -> fmt::Result) -> fmt::Result {
        let kind = match part {
            parts::INTEGER => 1,
            parts::GROUP => 2,
            parts::DECIMAL => 3,
            parts::FRACTION => 4,
            _ => return Err(fmt::Error),
        };
        let previous = std::mem::replace(&mut self.kind, kind);
        let result = write(self);
        self.kind = previous;
        result
    }
}

macro_rules! load_style {
    ($($long:ident, $short:ident, $narrow:ident;)+) => {
        fn load_style(locale: &DataLocale, style: u32) -> Result<[Patterns; 8], DataError> {
            Ok(match style {
                0 => [$(load::<$long>(locale)?,)+],
                1 => [$(load::<$short>(locale)?,)+],
                2 => [$(load::<$narrow>(locale)?,)+],
                _ => return Err(DataError::custom("unknown relative time style")),
            })
        }
    };
}

relative_markers!(load_style);

impl RelativeTime {
    fn new(mut locale: Locale, style: u32) -> Result<Self, DataError> {
        if locale.id.language == language!("ars") {
            locale.id.language = language!("ar");
            locale.id.region.get_or_insert(region!("SA"));
        }
        if matches!(
            (locale.id.language, locale.id.script),
            (l, Some(s)) if (l, s) == (language!("shi"), script!("Tfng"))
                || (l, s) == (language!("vai"), script!("Vaii"))
        ) {
            locale.id.script = None;
        }
        let prefs = DecimalFormatterPreferences::from(&locale);
        let numbering_system = if let Some(nu) = &prefs.numbering_system {
            nu.as_str().to_owned()
        } else {
            let data_locale = DecimalSymbolsV1::make_locale(prefs.locale_preferences);
            <RelativeData as DataProvider<DecimalSymbolsV1>>::load(
                &RelativeData,
                DataRequest {
                    id: DataIdentifierBorrowed::for_locale(&data_locale),
                    metadata: Default::default(),
                },
            )?.payload.get().numsys().to_owned()
        };
        let sindhi_arabic = locale.id.language == language!("sd")
            && locale.id.script.is_none_or(|script| script == script!("Arab"));
        let separators = match numbering_system.as_str() {
            "arab" if sindhi_arabic => Separators::SindhiArabic,
            "arabext" if sindhi_arabic => Separators::SindhiExtendedArabic,
            "arab" | "arabext" => Separators::Arabic,
            _ if locale.id.language == language!("fr") && locale.id.region == Some(region!("CH")) => {
                Separators::SwissFrench
            }
            _ => Separators::Locale,
        };
        let posix = locale.id.language == language!("en") && locale.id.region == Some(region!("US"))
            && (locale.id.variants.contains(&variant!("posix"))
                || locale.extensions.unicode.keywords.get(&key!("va")) == Some(&value!("posix")));
        let options = if posix { GroupingStrategy::Never.into() } else { Default::default() };
        let patterns = load_style(&(&locale).into(), style)?;
        let decimals = DecimalFormatter::try_new_unstable(&RelativeData, prefs, options)?;
        let plurals = PluralRules::new(locale, false)?;
        Ok(Self { plurals, patterns, decimals, numbering_system, separators,
                  max_fraction: if posix { 6 } else { 3 } })
    }

    fn format(&self, unit: usize, offset: f64, auto: bool,
              mut emit: impl FnMut(u32, &str)) -> Option<()> {
        let patterns = self.patterns.get(unit)?.get();
        if auto && offset.abs() < 2.1 {
            let index = (offset * 100.0).round() as i16;
            if index % 100 == 0
                && (unit != 0 || index == 0)
                && let Some(special) = patterns.relatives.get(&((index / 100) as i8))
                && !special.is_empty()
            {
                emit(0, special);
                return Some(());
            }
        }
        let variants = if offset.is_sign_negative() { &patterns.past } else { &patterns.future };
        let (decimal, operands) = rounded_offset(offset, self.max_fraction)?;
        let category = self.plurals.category(&operands);
        let (_, pattern) = variants.elements.get_by_category(category);
        let mut number = None;
        for part in pattern.iter() {
            match part {
                PatternItem::Literal(text) => emit(0, text),
                PatternItem::Placeholder(_) => {
                    if number.is_none() {
                        let mut output = NumberParts::default();
                        self.decimals.format(&decimal).write_to_parts(&mut output).ok()?;
                        number = Some(output.parts);
                    }
                    for (kind, text) in number.as_ref()? {
                        emit(*kind, self.separators.localize(*kind, text));
                    }
                }
            }
        }
        Some(())
    }
}

fn rounded_offset(offset: f64, max_fraction: i16) -> Option<(Decimal, [f64; 7])> {
    let mut decimal: Decimal = offset.abs().to_string().parse().ok()?;
    decimal.round_with_mode(
        -max_fraction, SignedRoundingMode::Unsigned(UnsignedRoundingMode::HalfEven),
    );
    decimal.trim_end();
    let integer = (0..=decimal.nonzero_magnitude_start().min(17))
        .rev()
        .fold(0_u64, |acc, pos| 10 * acc + u64::from(decimal.digit_at(pos)));
    let width = -decimal.nonzero_magnitude_end().min(0);
    let fraction = (1..=width)
        .fold(0_u64, |acc, pos| 10 * acc + u64::from(decimal.digit_at(-pos)));
    let n = decimal.to_string().parse().ok()?;
    Some((decimal, [n, integer as f64, f64::from(width), f64::from(width),
                    fraction as f64, fraction as f64, 0.0]))
}

#[cfg(test)]
mod tests {
    use super::rounded_offset;

    #[test]
    fn relative_offsets_round_half_even_before_plural_selection() {
        let (decimal, operands) = rounded_offset(-1.0025, 3).unwrap();
        assert_eq!(decimal.to_string(), "1.002");
        assert_eq!(operands, [1.002, 1.0, 3.0, 3.0, 2.0, 2.0, 0.0]);
        let (decimal, operands) = rounded_offset(1.0035, 3).unwrap();
        assert_eq!(decimal.to_string(), "1.004");
        assert_eq!(operands[4], 4.0);
        let (decimal, operands) = rounded_offset(1.0005, 3).unwrap();
        assert_eq!(decimal.to_string(), "1");
        assert_eq!(operands, [1.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0]);
        let (decimal, operands) = rounded_offset(1.0005, 6).unwrap();
        assert_eq!(decimal.to_string(), "1.0005");
        assert_eq!(operands, [1.0005, 1.0, 4.0, 4.0, 5.0, 5.0, 0.0]);
    }
}

/// Returns an owned formatter, or null for invalid input.
///
/// # Safety
/// The non-null input must point to `length` readable bytes in one allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn node_icu4x_relative_new(
    locale: *const c_char, length: usize, style: u32,
) -> *mut RelativeTime {
    if locale.is_null() || length == 0 || length > isize::MAX as usize {
        return ptr::null_mut();
    }
    panic::catch_unwind(|| {
        // SAFETY: the caller keeps the source bytes live and shared-readable.
        let bytes = unsafe { slice::from_raw_parts(locale.cast::<u8>(), length) };
        let locale = str::from_utf8(bytes).ok()?.parse().ok()?;
        Some(Box::into_raw(Box::new(RelativeTime::new(locale, style).ok()?)))
    }).ok().flatten().unwrap_or(ptr::null_mut())
}

/// # Safety
/// The caller returns a live owned handle exactly once, after its last use.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn node_icu4x_relative_drop(format: *mut RelativeTime) {
    if !format.is_null() && format.is_aligned() {
        // SAFETY: this consumes the unique ownership returned by the constructor.
        drop(unsafe { Box::from_raw(format) });
    }
}

/// Copies the numbering system as a NUL-terminated ASCII string.
///
/// # Safety
/// The formatter must remain live and shared-readable. The output must
/// point to writable storage for at least nine bytes, disjoint from the formatter.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn node_icu4x_relative_numbering_system(
    format: *const RelativeTime, output: *mut [c_char; 9],
) -> bool {
    if format.is_null() || !format.is_aligned() || output.is_null() {
        return false;
    }
    // SAFETY: the caller keeps the formatter live and shared-readable.
    let format = unsafe { &*format };
    let mut name = [0; 9];
    if format.numbering_system.len() >= name.len() {
        return false;
    }
    for (dest, byte) in name.iter_mut().zip(format.numbering_system.bytes()) {
        *dest = byte as c_char;
    }
    // SAFETY: the caller supplies nine writable bytes disjoint from the handle.
    unsafe { output.write(name) };
    true
}

/// Emits literal and localized number parts.
///
/// # Safety
/// Non-null aligned inputs must remain live and shared-readable for the call.
/// The callback may not unwind or retain the borrowed bytes past the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn node_icu4x_relative_format(
    format: *const RelativeTime, unit: u32, offset: f64, auto: bool,
    part: Option<Part>, context: *mut c_void,
) -> bool {
    let Some(part) = part else { return false };
    if format.is_null() || !format.is_aligned() || !offset.is_finite() {
        return false;
    }
    panic::catch_unwind(|| {
        // SAFETY: the caller keeps the formatter live and shared-readable.
        let format = unsafe { &*format };
        format.format(unit as usize, offset, auto, |kind, text| {
            // SAFETY: the caller supplies a callback that only borrows the bytes.
            unsafe { part(context, kind, text.as_ptr().cast::<c_char>(), text.len()) }
        }).is_some()
    }).unwrap_or(false)
}
