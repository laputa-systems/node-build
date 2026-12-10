use std::env;
use std::error::Error;
use std::path::PathBuf;

use icu_calendar::provider::CalendarJapaneseModernV1;
use icu_casemap::provider::CaseMapV1;
use icu_collator::provider::MARKERS as COLLATION_MARKERS;
use icu_datetime::provider::{names::*, time_zones::*};
use icu_decimal::provider::{DecimalCompactLongV1, DecimalCompactShortV1, DecimalDigitsV1, DecimalSymbolsV1};
use icu_experimental::relativetime::provider::*;
use icu_list::provider::MARKERS as LIST_MARKERS;
use icu_locale::provider::{LocaleAliasesV1, LocaleLikelySubtagsExtendedV1, LocaleLikelySubtagsScriptRegionV1};
use icu_locale_fallback::LocaleFallbacker;
use icu_locale_fallback::provider::MARKERS as FALLBACK_MARKERS;
use icu_normalizer::provider::{
    NormalizerNfcV1, NormalizerNfdDataV1, NormalizerNfdTablesV1, NormalizerNfkdDataV1,
    NormalizerNfkdTablesV1,
};
use icu_plurals::provider::MARKERS as PLURAL_MARKERS;
use icu_properties::provider::{
    PropertyBinaryCaseIgnorableV1, PropertyBinaryCasedV1, PropertyBinaryEmojiModifierV1,
    PropertyBinaryEmojiPresentationV1, PropertyBinaryIdContinueV1, PropertyBinaryIdStartV1,
    PropertyEnumEastAsianWidthV1, PropertyEnumGeneralCategoryV1, PropertyEnumWordBreakV1,
};
use icu_provider::DataMarker;
use icu_provider_export::baked_exporter::{BakedExporter, Options};
use icu_provider_export::prelude::{DataLocaleFamily, DeduplicationStrategy, ExportDriver};
use icu_provider_source::{CollationRootHan, SourceDataProvider};
use icu_segmenter::provider::{
    SegmenterBreakGraphemeClusterV1, SegmenterBreakLineV1, SegmenterBreakSentenceOverrideV1, SegmenterBreakSentenceV1,
    SegmenterBreakWordOverrideV1, SegmenterBreakWordV1, SegmenterDictionaryAutoV1,
    SegmenterDictionaryExtendedV1,
};
use icu_time::provider::{TimezonePeriodsV1, iana::TimezoneIdentifiersIanaCoreV1};

mod regexp_case;

include!("../../src/relative_markers.rs");

macro_rules! marker_infos {
    ($($long:ident, $short:ident, $narrow:ident;)+) => {
        [$( $long::INFO, $short::INFO, $narrow::INFO, )+]
    };
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<PathBuf> = env::args_os().skip(1).map(PathBuf::from).collect();
    let [rscd, icu_export, cldr, tzdb, output] = args.as_slice() else {
        return Err("usage: node-icu4x-generator UNICODE_RSCD ICU_EXPORT CLDR TZDB OUTPUT_DIR".into());
    };
    let provider = SourceDataProvider::new_custom()
        .with_unicode_rscd(rscd)?
        .with_icuexport(icu_export)?
        .with_cldr(cldr)?
        .with_tzdb(tzdb)?
        .with_collation_root_han(CollationRootHan::Unihan);
    let mut options = Options::default();
    options.use_internal_fallback = false;
    options.use_separate_crates = true;
    ExportDriver::new(
        [DataLocaleFamily::FULL],
        DeduplicationStrategy::None.into(),
        LocaleFallbacker::new_without_data(),
    )
    .with_additional_collations(["search*".to_owned()])
    .with_markers(
        [
            CaseMapV1::INFO,
            DecimalDigitsV1::INFO,
            DecimalSymbolsV1::INFO,
            DecimalCompactLongV1::INFO,
            DecimalCompactShortV1::INFO,
            DatetimeNamesWeekdayV1::INFO,
            DatetimeNamesDayperiodV1::INFO,
            DatetimeNamesYearGregorianV1::INFO,
            DatetimeNamesMonthGregorianV1::INFO,
            DatetimeNamesYearBuddhistV1::INFO,
            DatetimeNamesMonthBuddhistV1::INFO,
            DatetimeNamesYearChineseV1::INFO,
            DatetimeNamesMonthChineseV1::INFO,
            DatetimeNamesYearCopticV1::INFO,
            DatetimeNamesMonthCopticV1::INFO,
            DatetimeNamesYearDangiV1::INFO,
            DatetimeNamesMonthDangiV1::INFO,
            DatetimeNamesYearEthiopianV1::INFO,
            DatetimeNamesMonthEthiopianV1::INFO,
            DatetimeNamesYearHebrewV1::INFO,
            DatetimeNamesMonthHebrewV1::INFO,
            DatetimeNamesYearHijriV1::INFO,
            DatetimeNamesMonthHijriV1::INFO,
            DatetimeNamesYearIndianV1::INFO,
            DatetimeNamesMonthIndianV1::INFO,
            DatetimeNamesYearJapaneseV1::INFO,
            DatetimeNamesMonthJapaneseV1::INFO,
            CalendarJapaneseModernV1::INFO,
            DatetimeNamesYearPersianV1::INFO,
            DatetimeNamesMonthPersianV1::INFO,
            DatetimeNamesYearRocV1::INFO,
            DatetimeNamesMonthRocV1::INFO,
            TimezoneNamesLocationsOverrideV1::INFO,
            TimezoneNamesLocationsRootV1::INFO,
            TimezoneNamesCitiesOverrideV1::INFO,
            TimezoneNamesCitiesRootV1::INFO,
            TimezoneNamesGenericLongV1::INFO,
            TimezoneNamesGenericShortV1::INFO,
            TimezoneNamesStandardLongV1::INFO,
            TimezoneNamesSpecificLongV1::INFO,
            TimezoneNamesSpecificShortV1::INFO,
            TimezoneNamesEssentialsV1::INFO,
            TimezonePeriodsV1::INFO,
            TimezoneIdentifiersIanaCoreV1::INFO,
            NormalizerNfcV1::INFO,
            NormalizerNfdDataV1::INFO,
            NormalizerNfdTablesV1::INFO,
            NormalizerNfkdDataV1::INFO,
            NormalizerNfkdTablesV1::INFO,
            PropertyBinaryCaseIgnorableV1::INFO,
            PropertyBinaryCasedV1::INFO,
            PropertyBinaryEmojiModifierV1::INFO,
            PropertyBinaryEmojiPresentationV1::INFO,
            PropertyBinaryIdContinueV1::INFO,
            PropertyBinaryIdStartV1::INFO,
            PropertyEnumEastAsianWidthV1::INFO,
            PropertyEnumGeneralCategoryV1::INFO,
            PropertyEnumWordBreakV1::INFO,
            SegmenterBreakGraphemeClusterV1::INFO,
            SegmenterBreakLineV1::INFO,
            SegmenterBreakSentenceOverrideV1::INFO,
            SegmenterBreakSentenceV1::INFO,
            SegmenterBreakWordOverrideV1::INFO,
            SegmenterBreakWordV1::INFO,
            SegmenterDictionaryAutoV1::INFO,
            SegmenterDictionaryExtendedV1::INFO,
            LocaleAliasesV1::INFO,
            LocaleLikelySubtagsExtendedV1::INFO,
            LocaleLikelySubtagsScriptRegionV1::INFO,
        ]
        .into_iter()
        .chain(COLLATION_MARKERS.iter().copied())
        .chain(LIST_MARKERS.iter().copied())
        .chain(PLURAL_MARKERS.iter().copied())
        .chain(relative_markers!(marker_infos))
        .chain(FALLBACK_MARKERS.iter().copied()),
    )
    .export(&provider, BakedExporter::new(output.clone(), options)?)?;
    regexp_case::generate(&rscd.join("ucd"), output)?;
    Ok(())
}
