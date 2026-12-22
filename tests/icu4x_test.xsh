##! ICU4X generators, producer preconditions and Temporal data staging.

use common
use compression
use hashing
use icu4x_lib
use locks
use support
use targets_lib
use toolchain_lib

## One ICU data package fixture.
export type TemporalFixture = {package: Bytes, resource: Bytes}

proc ensure_fixture(root: Path) -> Result[Unit, Error] {
  let files = [
    {path: "cldr-core/supplemental/parentLocales.json", text: "{\"supplemental\":{\"parentLocales\":{\"parentLocale\":{\"en-GB\":\"en-001\"}}}}"},
    {path: "cldr-core/supplemental/likelySubtags.json", text: "{\"supplemental\":{\"likelySubtags\":{\"de\":\"de-Latn-DE\"}}}"},
    {path: "cldr-core/supplemental/calendarPreferenceData.json", text: "{\"supplemental\":{\"calendarPreferenceData\":{\"001\":[\"gregorian\"]}}}"},
    {path: "cldr-core/supplemental/weekData.json", text: "{\"supplemental\":{\"weekData\":{\"firstDay\":{\"001\":\"mon\",\"US\":\"sun\"},\"weekendStart\":{\"001\":\"sat\"},\"weekendEnd\":{\"001\":\"sun\"}}}}"},
    {path: "cldr-core/supplemental/territoryInfo.json", text: "{\"supplemental\":{\"territoryInfo\":{\"US\":{}}}}"},
    {path: "cldr-core/supplemental/plurals.json", text: "{\"supplemental\":{\"plurals-type-cardinal\":{\"en\":{},\"pt-PT\":{},\"und\":{}}}}"},
    {path: "cldr-core/supplemental/currencyData.json", text: "{\"supplemental\":{\"currencyData\":{\"fractions\":{\"DEFAULT\":{\"_digits\":\"2\"},\"JPY\":{\"_digits\":\"0\"},\"RSD\":{\"_digits\":\"0\"},\"CHF\":{\"_digits\":\"2\",\"_cashRounding\":\"5\"}}}}}"},
    {path: "cldr-core/supplemental/numberingSystems.json", text: "{\"supplemental\":{\"numberingSystems\":{\"fullwide\":{\"_type\":\"numeric\",\"_digits\":\"０１２３４５６７８９\"},\"roman\":{\"_type\":\"algorithmic\"}}}}"},
    {path: "cldr-core/defaultContent.json", text: "{\"defaultContent\":[]}"},
    {path: "cldr-bcp47/bcp47/calendar.json", text: "{\"keyword\":{\"u\":{\"ca\":{\"islamicc\":{\"_preferred\":\"islamic-civil\"},\"gregory\":{\"_alias\":\"gregorian\"}}}}}}"},
    {path: "cldr-bcp47/bcp47/transform.json", text: "{\"keyword\":{\"t\":{\"m0\":{\"prprname\":{\"_alias\":\"names\"}}}}}}"},
    {path: "cldr-localenames-full/main/en-001/territories.json", text: "{\"main\":{\"en-001\":{\"localeDisplayNames\":{\"territories\":{\"MM\":\"Myanmar\",\"MM-alt-short\":\"MM\"}}}}}"},
    {path: "cldr-localenames-full/main/en/localeDisplayNames.json", text: "{\"main\":{\"en\":{\"localeDisplayNames\":{\"types\":{\"calendar\":{\"roc\":\"Minguo\",\"core\":\"not a calendar\"}}}}}}"},
    {path: "cldr-localenames-full/main/fr/languages.json", text: "{\"main\":{\"fr\":{\"localeDisplayNames\":{\"languages\":{\"de\":\"allemand\",\"es\":\"espagnol\",\"fr\":\"français\"}}}}}"},
    {path: "cldr-localenames-full/main/en/scripts.json", text: "{\"main\":{\"en\":{\"localeDisplayNames\":{\"scripts\":{\"Saur\":\"Saurashtra\"}}}}}"},
    {path: "cldr-localenames-full/main/de/scripts.json", text: "{\"main\":{\"de\":{\"localeDisplayNames\":{\"scripts\":{\"Saur\":\"Saurashtra\"}}}}}"},
    {path: "cldr-numbers-full/main/en/currencies.json", text: "{\"main\":{\"en\":{\"numbers\":{\"currencies\":{\"USD\":{\"displayName\":\"US Dollar\",\"displayName-count-one\":\"US dollar\",\"displayName-count-other\":\"US dollars\",\"symbol\":\"$\",\"symbol-alt-narrow\":\"$\"}}}}}}"},
    {path: "cldr-units-full/main/en/units.json", text: "{\"main\":{\"en\":{\"units\":{\"long\":{\"per\":{\"compoundUnitPattern\":\"{0} per {1}\"},\"length-meter\":{\"unitPattern-count-one\":\"{0} meter\",\"unitPattern-count-other\":\"{0} meters\",\"perUnitPattern\":\"{0} per meter\"}},\"short\":{\"per\":{\"compoundUnitPattern\":\"{0}/{1}\"},\"length-meter\":{\"unitPattern-count-one\":\"{0} m\",\"unitPattern-count-other\":\"{0} m\"}},\"narrow\":{\"per\":{\"compoundUnitPattern\":\"{0}/{1}\"},\"length-meter\":{\"unitPattern-count-one\":\"{0}m\",\"unitPattern-count-other\":\"{0}m\"}}}}}}}"},
    {path: "cldr-numbers-full/main/fr/numbers.json", text: "{\"main\":{\"fr\":{\"numbers\":{\"symbols-numberSystem-latn\":{\"percentSign\":\"%\",\"exponential\":\"E\",\"infinity\":\"∞\",\"nan\":\"NaN\"},\"percentFormats-numberSystem-latn\":{\"standard\":\"#,##0 %\"}}}}}"},
    {path: "cldr-dates-full/main/fr/ca-gregorian.json", text: "{\"main\":{\"fr\":{\"dates\":{\"calendars\":{\"gregorian\":{\"dateTimeFormats\":{\"intervalFormats\":{\"intervalFormatFallback\":\"{0} au {1}\"}}}}}}}}"},
    {path: "cldr-dates-full/main/und/dateFields.json", text: "{\"main\":{\"und\":{\"dates\":{\"fields\":{\"era\":{\"displayName\":\"era\"},\"year\":{\"displayName\":\"year\"},\"quarter\":{\"displayName\":\"quarter\"},\"month\":{\"displayName\":\"month\"},\"week\":{\"displayName\":\"week\"},\"weekday\":{\"displayName\":\"weekday\"},\"day\":{\"displayName\":\"day\"},\"dayperiod\":{\"displayName\":\"dayperiod\"},\"hour\":{\"displayName\":\"hour\"},\"minute\":{\"displayName\":\"minute\"},\"second\":{\"displayName\":\"second\"},\"zone\":{\"displayName\":\"zone\"}}}}}}}"},
    {path: "cldr-dates-full/main/en-001/dateFields.json", text: "{\"main\":{\"en-001\":{\"dates\":{\"fields\":{\"week-short\":{\"displayName\":\"wk.\"}}}}}}"},
    {path: "cldr-dates-full/main/en-GB/dateFields.json", text: "{\"main\":{\"en-GB\":{\"dates\":{\"fields\":{\"week\":{\"displayName\":\"week (GB)\"}}}}}}"},
  ]
  for item in files {
    support.write_text(root / item.path, item.text)?
  }
  support.write_text(root / "cldr-numbers-full/main/en/numbers.json", r"""{"main":{"en":{"numbers":{"decimalFormats-numberSystem-latn":{"standard":"#,##0.###","short":{"decimalFormat":{"1000-count-one":"0K","1000-count-other":"0K"}},"long":{"decimalFormat":{"1000-count-one":"0 thousand","1000-count-other":"0 thousand"}}},"currencyFormats-numberSystem-latn":{"standard":"¤#,##0.00","accounting":"¤#,##0.00;(¤#,##0.00)","short":{"standard":{"1000-count-one":"¤0K","1000-count-other":"¤0K"}},"unitPattern-count-one":"{0} {1}","unitPattern-count-other":"{0} {1}"}}}}}""")?
  support.write_text(root / "cldr-units-full/main/en/units.json", r"""{"main":{"en":{"units":{"long":{"per":{"compoundUnitPattern":"{0} per {1}"},"length-meter":{"unitPattern-count-one":"{0} meter","unitPattern-count-other":"{0} meters","perUnitPattern":"{0} per meter"}},"short":{"per":{"compoundUnitPattern":"{0}/{1}"},"length-meter":{"unitPattern-count-one":"{0} m","unitPattern-count-other":"{0} m"}},"narrow":{"per":{"compoundUnitPattern":"{0}/{1}"},"length-meter":{"unitPattern-count-one":"{0}m","unitPattern-count-other":"{0}m"}}}}}}""")?
  support.write_text(root / "cldr-bcp47/bcp47/calendar.json", r"""{"keyword":{"u":{"ca":{"islamicc":{"_preferred":"islamic-civil"},"gregory":{"_alias":"gregorian"}}}}}}""")?
  support.write_text(root / "cldr-bcp47/bcp47/transform.json", r"""{"keyword":{"t":{"m0":{"prprname":{"_alias":"names"}}}}}""")?
  support.write_text(root / "cldr-dates-full/main/und/dateFields.json", r"""{"main":{"und":{"dates":{"fields":{"era":{"displayName":"era"},"year":{"displayName":"year"},"quarter":{"displayName":"quarter"},"month":{"displayName":"month"},"week":{"displayName":"week"},"weekday":{"displayName":"weekday"},"day":{"displayName":"day"},"dayperiod":{"displayName":"dayperiod"},"hour":{"displayName":"hour"},"minute":{"displayName":"minute"},"second":{"displayName":"second"},"zone":{"displayName":"zone"}}}}}}""")?
  support.write_text(root / "cldr-bcp47/bcp47/calendar.json", (support.repo_root()? / "tests/fixtures/icu4x/calendar.json").read_text()?)?
  for name in ["root_emoji", "root_eor", "root_search", "ar_compat", "de_phonebook"] {
    support.write_text(root / "export" / "collation" / "unihan" / f"{name}_meta.toml", "")?
  }
  Ok(())
}

test icu4x_data_generators_match_expected_outputs { |ctx|
  let root = support.scratch(ctx, "icu4x-data")?
  let cldr = root / "cldr"
  ensure_fixture(cldr)?
  let output = root / "out"
  output.mkdir(parents: true)?
  icu4x_lib.generate_currency_digits(cldr, output / "currency_digits.rs")?
  let digits = (output / "currency_digits.rs").read_text()?
  assert "(*b\"JPY\", 0)" in digits, digits
  assert !("b\"RSD\"" in digits), digits
  assert !("b\"CHF\"" in digits), digits
  icu4x_lib.generate_numbering_digits(cldr, output / "numbering_digits.rs")?
  let numbering = (output / "numbering_digits.rs").read_text()?
  assert "(\"fullwide\", ['\\u{ff10}'" in numbering, numbering
  assert !("roman" in numbering), numbering
  icu4x_lib.generate_number_affixes(cldr, output / "number_affixes.rs")?
  let affixes = (output / "number_affixes.rs").read_text()?
  assert "((" in affixes and "Affixes(" in affixes, affixes
  assert "\"fr\", \"latn\"" in affixes, affixes
  icu4x_lib.generate_number_format_data(cldr, output / "number_format_data.rs")?
  let format_data = (output / "number_format_data.rs").read_text()?
  assert "(\"latn\", NumberSystemPatterns(\"#,##0.###\", \"¤#,##0.00\"" in format_data, format_data
  assert "(\"USD\", CurrencyNames(Some(\"$\"), Some(\"$\"" in format_data, format_data
  assert "(3, -3, [\"0K\"" in format_data, format_data
  assert "(\"meter\", UnitPatterns(" in format_data, format_data
  assert "Some(\"{0} per meter\")" in format_data, format_data
  icu4x_lib.generate_date_range_patterns(cldr, output / "date_range_patterns.rs")?
  let ranges = (output / "date_range_patterns.rs").read_text()?
  assert "(\"fr\", \"{0} au {1}\")" in ranges, ranges
  icu4x_lib.generate_locale_aliases(cldr, output / "locale_aliases.rs")?
  let aliases = (output / "locale_aliases.rs").read_text()?
  assert "\"islamicc\"), \"islamic-civil\"" in aliases, aliases
  assert "(\"t\", \"m0\", \"names\"), \"prprname\"" in aliases, aliases
  assert !("\"gregorian\"" in aliases), aliases
  icu4x_lib.generate_display_fields(cldr, output / "display_fields.rs")?
  let fields = (output / "display_fields.rs").read_text()?
  assert "(\"en-GB\", 1)" in fields, fields
  assert "\"wk.\"" in fields and "\"week (GB)\"" in fields, fields
  icu4x_lib.generate_display_locale_names(cldr, output / "display_locale_names.rs")?
  let names = (output / "display_locale_names.rs").read_text()?
  assert "\"Myanmar\"" in names and "\"Minguo\"" in names, names
  assert "\"Sourashtra\"" in names and "\"Saurashtra\"" in names, names
  assert "\"US Dollar\"" in names, names
  assert !("\"not a calendar\"" in names), names
  assert "\"français\"" in names, names
  assert "LABEL_OFFSETS: &[u32] = &[\n    0," in names, names
  icu4x_lib.generate_collation_keywords(cldr / "export", cldr, output / "node-collation-keywords.h")?
  let keywords = (output / "node-collation-keywords.h").read_text()?
  assert "kAllCollations = \"compat emoji eor phonebk\"" in keywords, keywords
  assert "kRootCollations = \"emoji eor\"" in keywords, keywords
  assert "{\"de\", \"Latn\", \"phonebk\"}" in keywords, keywords
  assert !("search" in keywords), keywords
  icu4x_lib.generate_locale_metadata(cldr, output / "node-locale-metadata.h")?
  let metadata = (output / "node-locale-metadata.h").read_text()?
  assert "kCalendarInventory = \"gregory islamic-civil\"" in metadata, metadata
  assert "kPluralLocales[] = {\n  \"en\",\n  \"pt-PT\",\n};" in metadata, metadata
  assert "{\"001\", \"gregory\"}" in metadata, metadata
  assert "{\"US\", \"767\"}" in metadata, metadata
}

test icu4x_regexp_property_tables_generate_from_ucd_and_export { |ctx|
  let root = support.scratch(ctx, "regexp-data")?
  let ucd = root / "ucd"
  let export_dir = root / "export"
  (export_dir / "uprops" / "small").mkdir(parents: true)?
  for prop in icu4x_lib.BINARY_PROPERTIES {
    let text = f"[[binary_property]]\nlong_name = \"{prop}\"\nshort_name = \"{prop}\"\nranges = [ [65, 90] ]\n"
    support.write_text(export_dir / "uprops" / "small" / f"{prop}.toml", text)?
  }
  for prop in icu4x_lib.STRING_PROPERTIES {
    let text = f"[[binary_property]]\nlong_name = \"{prop}\"\nshort_name = \"{prop}\"\nranges = [ [97, 122] ]\nstrings = [ \"ab\" ]\n"
    support.write_text(export_dir / "uprops" / "small" / f"{prop}.toml", text)?
  }
  let gc_text = "[[enum_property]]\nranges = [ { name = \"Lu\", a = 65, b = 90 }, { name = \"Ll\", a = 97, b = 122 } ]\n"
  support.write_text(export_dir / "uprops" / "small" / "gc.toml", gc_text)?
  let sc_text = "[[enum_property]]\nranges = [ { name = \"Latn\", a = 65, b = 90 } ]\nvalues = [ { short = \"Latn\", long = \"Latin\" }, { short = \"Zyyy\", long = \"Common\" } ]\n"
  support.write_text(export_dir / "uprops" / "small" / "sc.toml", sc_text)?
  support.write_text(ucd / "PropertyValueAliases.txt", "gc ; Lu ; Uppercase_Letter\ngc ; Ll ; Lowercase_Letter\n")?
  support.write_text(ucd / "ScriptExtensions.txt", "0041..005A Latn Zyyy\n")?
  let dest = root / "properties.h"
  icu4x_lib.generate_regexp_data(ucd, export_dir, dest)?
  let text = dest.read_text()?
  assert "// Generated from the locked ICU property export and Unicode Character Database." in text, text
  assert "constexpr PropertyRange kPropertyRanges[] = {" in text, text
  assert "constexpr PropertyEntry kBinaryProperties[] = {" in text, text
  assert "constexpr PropertyEntry kCategoryProperties[] = {" in text, text
  assert "constexpr PropertyEntry kScriptProperties[] = {" in text, text
  assert "constexpr PropertyEntry kScriptExtensionsProperties[] = {" in text, text
  assert "\"Latn\", " in text and "\"Latin\"" in text, text
}

proc temporal_fixture() -> Result[TemporalFixture, Error] {
  let da27 = bytes.from_ints([218, 39])?
  let zero8 = bytes.zero(8)?
  let zero16 = bytes.zero(16)?
  let resb = bytes.from_text("ResB")
  let cmnd = bytes.from_text("CmnD")
  var resource = bytes.concat([
    bytes.pack_le(24, 2)?, da27, zero8, resb, zero8,
    bytes.pack_le(0, 4)?, bytes.pack_le(4, 4)?, bytes.pack_le(0, 4)?,
    bytes.pack_le(0, 4)?, bytes.pack_le(6, 4)?, bytes.pack_le(0, 4)?,
  ])
  let name = bytes.concat([bytes.from_text("icudt78l/zoneinfo64.res"), bytes.from_ints([0])?])?
  let header = bytes.concat([
    bytes.pack_le(24, 2)?, da27, zero8, cmnd, zero8,
  ])
  let toc = bytes.concat([
    bytes.pack_le(1, 4)?, bytes.pack_le(12, 4)?, bytes.pack_le(12 + name.len(), 4)?,
  ])
  var padding = bytes.from_text("")
  for _ in range(12) {
    padding = bytes.concat([padding, bytes.from_ints([170])?])
  }
  let package = bytes.concat([header, toc, name, resource, padding])
  let _ = zero16
  Ok(TemporalFixture(package:, resource:))
}

test temporal_zoneinfo_extracts_and_stages_replacing_symlink { |ctx|
  let fixture = temporal_fixture()?
  let resource = icu4x_lib.zoneinfo64(fixture.package)?
  assert resource == fixture.resource, "resource bytes"
  let truncated = fixture.package.slice(0, fixture.package.len() - 13)
  match icu4x_lib.zoneinfo64(truncated) {
    Ok(_) => test.fail("truncated package accepted")
    Err(failure) => assert "invalid ICU zoneinfo64 resource size" in failure.message, failure.message
  }
  let renamed = bytes.concat([
    bytes.from_text("icudt78l/"), bytes.from_text("notzoneinf.res"), bytes.from_ints([0])?,
  ])
  let package = fixture.package
  let name_start = 24 + 12
  let name_len = 24
  let replaced = bytes.concat([package.slice(0, name_start), renamed, package.slice(name_start + name_len)])
  match icu4x_lib.zoneinfo64(replaced) {
    Ok(_) => test.fail("missing zoneinfo accepted")
    Err(failure) => assert "does not contain zoneinfo64" in failure.message, failure.message
  }
  let root = support.scratch(ctx, "temporal-stage")?
  let source = root / "source"
  let data_dir = source / "deps" / "icu-small" / "source" / "data" / "in"
  data_dir.mkdir(parents: true)?
  let raw = data_dir / "package.bin"
  raw.write(fixture.package)?
  let bz2_path = data_dir / "icudt78l.dat.bz2"
  compression.transform(source: raw, destination: bz2_path, format: "bzip2", level: 9)?
  raw.remove(missing_ok: true)?
  let original = source / "original.res"
  original.write("unchanged")?
  let dest = source / "node-build-icu4x" / "zoneinfo64.res"
  dest.parent().mkdir(parents: true)?
  fs.symlink(original, dest)?
  icu4x_lib.stage_temporal_data(source)?
  assert !common.is_symlink(dest), "symlink replaced"
  assert dest.read_bytes()? == fixture.resource, "staged bytes"
  assert original.read_text()? == "unchanged", "symlink target unchanged"
}

test icu4x_build_rejects_missing_and_corrupt_inputs { |ctx|
  let root = support.scratch(ctx, "icu4x-build")?
  let repo = support.repo_root()?
  let _ = fs.copy_tree(repo / "rust" / "icu4x", root / "rust" / "icu4x", overwrite: true, follow_symlinks: true)?
  let _ = fs.copy_file(repo / "bootstrap.lock.json", root / "bootstrap.lock.json", overwrite: true)?
  let sources = common.read_json(repo / "sources.lock.json")?.require(Map[Any])?
  let inputs = [item for item in common.field_list(sources, "inputs") if common.field_text(item.require(Map[Any])?, "role") in ["icu4x", "source"]]
  let _ = common.write_json_sorted(root / "sources.lock.json", sources.set("inputs", inputs))?
  let triple = "x86_64-unknown-linux-musl"
  match icu4x_lib.build(root, triple, 2) {
    Ok(_) => test.fail("missing inputs built")
    Err(failure) => assert "run fetch --icu4x first" in failure.message, failure.message
  }
  let cache = root / "build" / "cache" / "icu4x"
  cache.mkdir(parents: true)?
  let ucd = locks.find_input(locks.load_sources(root / "sources.lock.json")?, icu4x_lib.UCD)?
  let path = cache / f"ucd-{ucd.sha256}.zip"
  path.write("corrupt")?
  match icu4x_lib.build(root, triple, 2) {
    Ok(_) => test.fail("corrupt input built")
    Err(failure) => assert "pinned" in failure.message, failure.message
  }
  let _ = hashing.is_sha256(ucd.sha256)
}

test target_baselines_for_icu4x_inputs { |ctx|
  let _ = ctx
  let target = targets_lib.target_for_triple("x86_64-unknown-linux-musl")?
  assert target.is_linux, "linux target"
  assert icu4x_lib.WORKSPACE == "rust/icu4x", "workspace"
  assert icu4x_lib.PROPERTY_HEADER == "node-regexp-property-data.h", "property header"
  let _ = toolchain_lib.python3_version()?
}
