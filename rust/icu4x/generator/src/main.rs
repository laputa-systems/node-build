use std::env;
use std::error::Error;
use std::path::PathBuf;

use icu_locale_fallback::LocaleFallbacker;
use icu_provider::DataMarker;
use icu_provider_export::baked_exporter::{BakedExporter, Options};
use icu_provider_export::prelude::{DeduplicationStrategy, ExportDriver};
use icu_provider_source::SourceDataProvider;
use icu_segmenter::provider::SegmenterBreakGraphemeClusterV1;

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<PathBuf> = env::args_os().skip(1).map(PathBuf::from).collect();
    let [rscd, output] = args.as_slice() else {
        return Err("usage: node-icu4x-generator UNICODE_RSCD OUTPUT_DIR".into());
    };
    let provider = SourceDataProvider::new_custom().with_unicode_rscd(rscd)?;
    let mut options = Options::default();
    options.use_internal_fallback = false;
    options.use_separate_crates = true;
    ExportDriver::new(
        [],
        DeduplicationStrategy::None.into(),
        LocaleFallbacker::new_without_data(),
    )
    .with_markers([SegmenterBreakGraphemeClusterV1::INFO])
    .export(&provider, BakedExporter::new(output.clone(), options)?)?;
    Ok(())
}
