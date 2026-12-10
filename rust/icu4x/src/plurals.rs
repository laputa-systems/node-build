use std::ffi::c_char;
use std::{panic, ptr, slice, str};

use icu_locale_core::{DataLocale, LanguageIdentifier, Locale};
use icu_plurals::PluralCategory;
use icu_plurals::provider::{
    PluralRulesData, PluralsCardinalV1, PluralsOrdinalV1, PluralsRangesV1, UnvalidatedPluralRange,
    rules::runtime::{ast::Rule, test_rule_icu4c},
};
use icu_provider::{marker::ErasedMarker, prelude::*};

use crate::{SegmenterData, number::{DigitOptions, plural_decimal}};
use fixed_decimal::Decimal;

const CATEGORIES: [PluralCategory; 6] = [
    PluralCategory::Zero,
    PluralCategory::One,
    PluralCategory::Two,
    PluralCategory::Few,
    PluralCategory::Many,
    PluralCategory::Other,
];
const OTHER: u32 = 5;

#[derive(Debug)]
pub struct PluralRules {
    locale: Locale,
    rules: DataPayload<ErasedMarker<PluralRulesData<'static>>>,
    ranges: DataPayload<PluralsRangesV1>,
}

fn request(locale: &DataLocale) -> DataRequest<'_> {
    DataRequest {
        id: DataIdentifierBorrowed::for_locale(locale),
        metadata: Default::default(),
    }
}

fn load_rules<M: DataMarker<DataStruct = PluralRulesData<'static>>>(
    mut id: LanguageIdentifier,
) -> Result<DataPayload<ErasedMarker<PluralRulesData<'static>>>, DataError>
where
    SegmenterData: DataProvider<M>,
{
    loop {
        let result =
            <SegmenterData as DataProvider<M>>::load(&SegmenterData, request(&(&id).into()));
        match result {
            Ok(response) => return Ok(response.payload.cast()),
            Err(error) if error.kind == DataErrorKind::IdentifierNotFound => {}
            Err(error) => return Err(error),
        }
        if !id.variants.is_empty() {
            id.variants = Default::default();
        } else if id.region.take().is_none() && id.script.take().is_none() {
            return Ok(DataPayload::from_owned(PluralRulesData::default()));
        }
    }
}

impl PluralRules {
    pub(crate) fn new(locale: Locale, ordinal: bool) -> Result<Self, DataError> {
        let language: DataLocale = (locale.id.language, None, None).into();
        let ranges = match <SegmenterData as DataProvider<PluralsRangesV1>>::load(
            &SegmenterData,
            request(&language),
        ) {
            Ok(response) => response.payload,
            Err(error) if error.kind == DataErrorKind::IdentifierNotFound => {
                <SegmenterData as DataProvider<PluralsRangesV1>>::load(
                    &SegmenterData,
                    request(&DataLocale::default()),
                )?
                .payload
            }
            Err(error) => return Err(error),
        };
        let rules = if ordinal {
            load_rules::<PluralsOrdinalV1>(locale.id.clone())?
        } else {
            load_rules::<PluralsCardinalV1>(locale.id.clone())?
        };
        Ok(Self { locale, rules, ranges })
    }

    fn rule(&self, category: PluralCategory) -> Option<&Rule<'_>> {
        let rules = self.rules.get();
        match category {
            PluralCategory::Zero => rules.zero.as_ref(),
            PluralCategory::One => rules.one.as_ref(),
            PluralCategory::Two => rules.two.as_ref(),
            PluralCategory::Few => rules.few.as_ref(),
            PluralCategory::Many => rules.many.as_ref(),
            _ => None,
        }
    }

    fn select(&self, operands: &[f64; 7]) -> u32 {
        // The adapter sends NaN for nonfinite inputs; a finite input can still
        // produce an infinite n operand after rounding.
        if operands[0].is_nan() {
            return OTHER;
        }
        // ICU4C resource keys are read in alphabetic order.
        for index in [3, 4, 1, 2, 0] {
            if self
                .rule(CATEGORIES[index])
                .is_some_and(|rule| test_rule_icu4c(rule, operands))
            {
                return index as u32;
            }
        }
        OTHER
    }

    pub(crate) fn category(&self, operands: &[f64; 7]) -> PluralCategory {
        CATEGORIES[self.select(operands) as usize]
    }
}

pub(crate) fn decimal_operands(decimal: &Decimal, exponent: i16) -> Option<[f64; 7]> {
    let digit = |position: i16| u64::from(decimal.digit_at(position - exponent));
    let integer = (0..=(decimal.nonzero_magnitude_start() + exponent).min(17))
        .rev()
        .fold(0_u64, |acc, position| 10 * acc + digit(position));
    let width = (-*decimal.magnitude_range().start() - exponent).max(0);
    let significant_width = (-decimal.nonzero_magnitude_end() - exponent).max(0);
    let fraction = |width| {
        let mut value = 0_u64;
        for position in 1..=width {
            if value > 1_000_000_000_000_000_000 {
                break;
            }
            value = 10 * value + digit(-position);
        }
        value
    };
    let mut trimmed_fraction = fraction(significant_width);
    while trimmed_fraction != 0 && trimmed_fraction % 10 == 0 {
        trimmed_fraction /= 10;
    }
    let n = format!("{decimal}e{exponent}").parse::<f64>().ok()?.abs();
    Some([n, integer as f64, f64::from(width), f64::from(significant_width),
          fraction(width) as f64, trimmed_fraction as f64, f64::from(exponent)])
}

/// Returns a new rule set, or null if the input or baked data is invalid.
///
/// # Safety
/// A nonempty locale must point to `length` readable bytes in one allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn node_icu4x_plural_new(
    locale: *const c_char,
    length: usize,
    ordinal: bool,
) -> *mut PluralRules {
    if locale.is_null() || length == 0 || length > isize::MAX as usize {
        return ptr::null_mut();
    }
    panic::catch_unwind(|| {
        // SAFETY: the caller keeps the source bytes live and shared-readable.
        let bytes = unsafe { slice::from_raw_parts(locale.cast::<u8>(), length) };
        let locale: Locale = str::from_utf8(bytes).ok()?.parse().ok()?;
        Some(Box::into_raw(Box::new(
            PluralRules::new(locale, ordinal).ok()?,
        )))
    })
    .ok()
    .flatten()
    .unwrap_or(ptr::null_mut())
}

/// # Safety
/// The caller returns a live owned handle exactly once, after its last use.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn node_icu4x_plural_drop(rules: *mut PluralRules) {
    if !rules.is_null() {
        // SAFETY: this consumes the unique ownership returned by the constructor.
        drop(unsafe { Box::from_raw(rules) });
    }
}

/// Returns a bit mask in ECMA-402 category order, or zero for an invalid handle.
///
/// # Safety
/// A non-null handle must be live and shared-readable for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn node_icu4x_plural_categories(rules: *const PluralRules) -> u32 {
    if rules.is_null() || !rules.is_aligned() {
        return 0;
    }
    panic::catch_unwind(|| {
        // SAFETY: the caller keeps the handle live and shared-readable.
        let rules = unsafe { &*rules };
        CATEGORIES
            .iter()
            .enumerate()
            .fold(1 << OTHER, |mask, (i, &category)| {
                mask | (u32::from(rules.rule(category).is_some()) << i)
            })
    })
    .unwrap_or(0)
}

/// Selects a category index, using a range when the second input is non-null.
///
/// # Safety
/// Non-null aligned pointers must remain live and shared-readable for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn node_icu4x_plural_select(
    rules: *const PluralRules,
    digits: *const DigitOptions,
    first: f64,
    second: *const f64,
) -> u32 {
    if rules.is_null()
        || digits.is_null()
        || !rules.is_aligned()
        || !digits.is_aligned()
        || !second.is_aligned()
    {
        return u32::MAX;
    }
    panic::catch_unwind(|| {
        // SAFETY: the caller keeps the rule set live and shared-readable.
        let rules = unsafe { &*rules };
        // SAFETY: the caller keeps the options live and shared-readable.
        let digits = unsafe { &*digits };
        let select = |number: f64| {
            if !number.is_finite() {
                return Some(OTHER);
            }
            let (decimal, exponent) = plural_decimal(&rules.locale, digits, number)?;
            Some(rules.select(&decimal_operands(&decimal, exponent)?))
        };
        let Some(start) = select(first) else { return u32::MAX };
        if second.is_null() {
            return start;
        }
        // SAFETY: the caller keeps the optional non-null second value readable.
        let Some(end) = select(unsafe { *second }) else { return u32::MAX };
        let pair = UnvalidatedPluralRange::from_range(
            CATEGORIES[start as usize].into(),
            CATEGORIES[end as usize].into(),
        );
        let Some(category) = rules.ranges.get().ranges.get_copied(&pair) else {
            return OTHER;
        };
        CATEGORIES
            .iter()
            .position(|&item| item == category.into())
            .map_or(OTHER, |i| i as u32)
    })
    .unwrap_or(u32::MAX)
}
