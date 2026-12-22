##! ICU4X data generators, producer workspace and Temporal time-zone staging.

use archive
use common
use hashing
use locks
use process
use targets_lib
use toolchain_lib

## The crates.io registry source string in Cargo.lock.
export const CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
## The ICU4X workspaces relative to the repository root.
export const WORKSPACE = "rust/icu4x"
## The vendored crate directory name.
export const VENDOR = "icu4x-vendor"
## The UCD input name.
export const UCD = "unicode-ucd"
## The ICU export input name.
export const ICU_EXPORT = "icu4x-icuexport"
## The CLDR input name.
export const CLDR = "icu4x-cldr"
## The tzdata input name.
export const TZDB = "icu4x-tzdb"
## The generated RegExp case-data header name.
export const REGEXP_CASE_DATA = "node-regexp-case-data.h"
## The generated RegExp property-data header name.
export const PROPERTY_HEADER = "node-regexp-property-data.h"

## The generator output paths inside the build directory.
export type LockedInput = {entry: locks.Input, path: Path}

## Every locked ICU4X input.
export type IcuInputs = {
  ucd: LockedInput,
  export: LockedInput,
  cldr: LockedInput,
  tzdb: LockedInput,
  crates: List[LockedInput],
}

## One code-point range.
export type Range = {a: Int, b: Int}

## One compact property table descriptor.
export type Descriptor = {
  range_start: Int,
  range_count: Int,
  string_start: Int,
  string_count: Int,
  strings_only_in_v: Bool,
}

## Property table state.
export type PropertyTables = {
  ranges: List[Range],
  range_offsets: Map[Int],
  string_offsets: Map[Int],
  strings: List[Int],
  string_indices: List[Int],
  descriptors: Map[Descriptor],
}

## The code points of one calendar week.
export const WEEKDAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]

## Date field display names.
export const DATE_FIELDS = [
  "era", "year", "quarter", "month", "week", "weekday",
  "day", "dayperiod", "hour", "minute", "second", "zone",
]

## Width suffixes for display names.
export const WIDTHS = ["", "-short", "-narrow"]

## Region aliases used by display names.
export const REGION_ALIASES: Map[Str] = {
  AN: "CW", BU: "MM", CS: "RS", DD: "DE",
  DY: "BJ", FX: "FR", HV: "BF", NH: "VU",
  RH: "ZW", SU: "RU", TP: "TL", UK: "GB",
  VD: "VN", YD: "YE", YU: "RS", ZR: "CD",
}

## Locale display-name aliases.
export const LOCALE_ALIASES: Map[Str] = {ars: "ar-SA"}

const KEYWORDS: Map[Str] = {dictionary: "dict", phonebook: "phonebk", traditional: "trad"}

## The binary Unicode properties exported as property tables.
export const BINARY_PROPERTIES = [
  "Alpha", "AHex", "Bidi_C", "Bidi_M", "CI", "Cased", "CWCF", "CWCM", "CWL",
  "CWKCF", "CWT", "CWU", "Dash", "DI", "Dep", "Dia", "Emoji", "EComp", "EBase",
  "EMod", "EPres", "ExtPict", "Ext", "Gr_Base", "Gr_Ext", "Hex", "IDC", "IDS",
  "Ideo", "IDSB", "IDST", "Join_C", "LOE", "Lower", "Math", "NChar", "Pat_Syn",
  "Pat_WS", "QMark", "Radical", "RI", "STerm", "SD", "Term", "UIdeo", "Upper",
  "VS", "WSpace", "XIDC", "XIDS",
]

## The string-valued Unicode properties exported as property tables.
export const STRING_PROPERTIES = [
  "Basic_Emoji", "Emoji_Keycap_Sequence", "RGI_Emoji_Modifier_Sequence",
  "RGI_Emoji_Flag_Sequence", "RGI_Emoji_Tag_Sequence", "RGI_Emoji_ZWJ_Sequence", "RGI_Emoji",
]

proc hex_lower(value: Int) -> Str {
  let digits = "0123456789abcdef"
  var text = digits[value % 16..value % 16 + 1]
  var rest = value / 16
  while rest > 0 {
    text = digits[rest % 16..rest % 16 + 1] + text
    rest = rest / 16
  }
  text
}

proc pad_decimal(value: Int, width: Int) -> Str {
  var text = f"{value}"
  while text.byte_len() < width {
    text = "0" + text
  }
  text
}

proc parse_hex(text: Str) -> Result[Int, Error] {
  var value = 0
  for index in range(text.byte_len()) {
    let byte = text.byte_at(index) ?? 0
    let digit = if byte >= 48 and byte <= 57 {
      byte - 48
    } else if byte >= 97 and byte <= 102 {
      byte - 87
    } else if byte >= 65 and byte <= 70 {
      byte - 55
    } else {
      fail f"invalid hexadecimal value: {text}"
    }
    value = value * 16 + digit
  }
  Ok(value)
}

proc read_map(path: Path) -> Result[Map[Any], Error] {
  let raw = common.read_json(path)?
  Ok(raw.require(Map[Any])?)
}

proc read_text(path: Path) -> Result[Str, Error] {
  match path.read_text() {
    Ok(value) => Ok(value)
    Err(failure) => { fail f"cannot read {path}: {failure.message}" }
  }
}

proc json_quote(value: Str) -> Result[Str, Error] {
  json.encode(value, ensure_ascii: true)
}

proc json_quote_utf8(value: Str) -> Result[Str, Error] {
  json.encode(value, ensure_ascii: false)
}

proc walk_files(directory: Path) -> Result[List[Path], Error] {
  if !common.is_dir(directory) {
    return Ok([])
  }
  let entries = fs.walk(directory, gitignore: false, hidden: true)?.collect()
  var files: List[Path] = []
  for entry in entries {
    if entry.kind == "file" {
      files += [entry.path]
    }
  }
  Ok(files |> sort-by { |item| item.display() } |> collect())
}

proc extract_zip(archive_path: Path, destination: Path) -> Result[Unit, Error] {
  destination.parent().mkdir(parents: true)?
  if common.exists(destination) {
    destination.remove(missing_ok: true)?
  }
  match archive.extract(archive_path, destination, .Zip) {
    Ok(_) => Ok(())
    Err(failure) => { fail f"cannot extract {archive_path}: {failure.message}" }
  }
}

proc rpartition_prefix(value: Str, separator: Str) -> Str {
  let parts = value.split(separator: separator)
  if parts.len() < 2 {
    return ""
  }
  let last = parts.len() - 1
  parts[0..last].join(separator: separator)
}

proc list_contains_threshold(parts: List[Str], values: List[Str]) -> Bool {
  for value in values {
    if value in parts {
      return true
    }
  }
  false
}

# ---- Collation keywords ----

## Generate the collation keyword header.
export proc generate_collation_keywords(export_dir: Path, cldr_dir: Path, output: Path) -> Result[Unit, Error] {
  var by_locale: Map[List[Str]] = {}
  let pattern = regex.compile("^(.+)_([^_]+)_meta[.]toml$")?
  let root_dir = export_dir / "collation" / "unihan"
  for path in walk_files(root_dir)? {
    let capture = pattern.captures(path.name())
    if capture.len() < 3 {
      continue
    }
    let locale_text = capture[1].replace("_", with: "-")
    let keyword = capture[2]
    if keyword == "search" or keyword == "standard" {
      continue
    }
    let mapped = if keyword in KEYWORDS { KEYWORDS.get(keyword) ?? keyword } else { keyword }
    var keywords: List[Str] = if locale_text in by_locale { by_locale.get(locale_text) ?? [] } else { [] }
    keywords += [mapped]
    by_locale = by_locale.set(locale_text, keywords)
  }
  let root = by_locale.get("root") ?? []
  if !("root" in by_locale) {
    fail "missing root collation metadata"
  }
  if "ar" in by_locale {
    by_locale = by_locale.set("ars", by_locale.get("ar") ?? [])
  }
  if "zh" in by_locale {
    by_locale = by_locale.set("yue", by_locale.get("zh") ?? [])
  }
  var all_keywords: List[Str] = []
  for entry in by_locale {
    all_keywords += entry.value
  }
  all_keywords = common.sorted_strings(common.dedupe(all_keywords))
  let likely_doc = read_map(cldr_dir / "cldr-core" / "supplemental" / "likelySubtags.json")?
  let likely = common.field_map(common.field_map(likely_doc, "supplemental"), "likelySubtags")
  var text = "// Generated by buildsys/collation_keywords.py\n"
  let all_text = json_quote(all_keywords.join(separator: " "))?
  text += f"constexpr std::string_view kAllCollations = {all_text};\n"
  let root_text = json_quote(common.sorted_strings(common.dedupe(root)).join(separator: " "))?
  text += f"constexpr std::string_view kRootCollations = {root_text};\n"
  text += "constexpr std::string_view kLocaleCollations[][3] = {\n"
  for locale in common.sorted_strings(by_locale.keys()) {
    if locale == "root" {
      continue
    }
    let language = locale.split(separator: "-")[0]
    let expanded = common.field_text(likely, language, "und-Zzzz")
    let expanded_parts = expanded.split(separator: "-")
    var script = if expanded_parts.len() > 1 { expanded_parts[1] } else { "Zzzz" }
    if language == "zh" or language == "yue" {
      script = "Hans Hant"
    }
    let keywords = by_locale.get(locale) ?? []
    let locale_q = json_quote(locale)?
    let script_q = json_quote(script)?
    let keys_q = json_quote(common.sorted_strings(common.dedupe(keywords)).join(separator: " "))?
    text += f"  {{{locale_q}, {script_q}, {keys_q}}},\n"
  }
  text += "};\n"
  output.parent().mkdir(parents: true)?
  output.write(text)?
  Ok(())
}

# ---- Display fields ----

proc display_field_source(locale: Str, fields: Map[Any], likely: Map[Any], defaults: Set[Str]) -> Str {
  if locale in fields {
    return locale
  }
  let parts = locale.split(separator: "-")
  var expanded: Str? = if locale in likely { common.field_text(likely, locale) } else { null }
  if expanded == null and parts.len() == 2 and parts[1].count_chars() in [2, 3] {
    let base_text = common.field_text(likely, parts[0])
    let base = base_text.split(separator: "-")
    if base.len() == 3 {
      expanded = f"{base[0]}-{base[1]}-{parts[1]}"
    }
  }
  if let found = expanded {
    if found in fields {
      return found
    }
    if found in defaults {
      return rpartition_prefix(found, "-")
    }
  }
  locale
}

proc display_field_row(locale: Str, fields: Map[Any], parents: Map[Any]) -> Result[List[Str], Error] {
  var chain: List[Str] = [locale]
  var current = locale
  while current != "und" {
    let next = if current in parents {
      common.field_text(parents, current)
    } else {
      let parent = rpartition_prefix(current, "-")
      if parent == "" { "und" } else { parent }
    }
    current = if next == "root" { "und" } else { next }
    chain += [current]
  }
  var merged: Map[Any] = {}
  var index = chain.len()
  while index > 0 {
    index -= 1
    let part = chain[index]
    if part in fields {
      let entries = common.field_map(fields, part)
      for entry in entries {
        let value = match entry.value {
          object is Map[Any] => object
          else => {
            var empty: Map[Any] = {}
            empty
          }
        }
        let label = common.field_text(value, "displayName")
        if label != "" {
          merged = merged.set(entry.key, label)
        }
      }
    }
  }
  var row: List[Str] = []
  for width in range(WIDTHS.len()) {
    for field in DATE_FIELDS {
      var found = ""
      var width_index = width + 1
      while width_index > 0 {
        width_index -= 1
        let key = field + WIDTHS[width_index]
        if key in merged {
          found = common.field_text(merged, key)
          break
        }
      }
      row += [found]
    }
  }
  Ok(row)
}

## Generate the date-time field display-name tables.
export proc generate_display_fields(cldr_dir: Path, output: Path) -> Result[Unit, Error] {
  let parent_doc = read_map(cldr_dir / "cldr-core" / "supplemental" / "parentLocales.json")?
  let parents = common.field_map(
    common.field_map(common.field_map(parent_doc, "supplemental"), "parentLocales"), "parentLocale",
  )
  let likely_doc = read_map(cldr_dir / "cldr-core" / "supplemental" / "likelySubtags.json")?
  let likely = common.field_map(common.field_map(likely_doc, "supplemental"), "likelySubtags")
  let default_doc = read_map(cldr_dir / "cldr-core" / "defaultContent.json")?
  let default_list = common.field_list(default_doc, "defaultContent")
  var defaults: Set[Str] = set.empty()
  for item in default_list {
    if item is Str {
      defaults = defaults.add(item)
    }
  }
  var fields: Map[Any] = {}
  for path in walk_files(cldr_dir / "cldr-dates-full" / "main")? {
    if !path.name().ends_with("dateFields.json") {
      continue
    }
    let parts = path.display().split(separator: "/")
    if parts.len() < 4 {
      continue
    }
    let locale = parts[parts.len() - 2]
    let doc = read_map(path)?
    let values = common.field_map(
      common.field_map(common.field_map(common.field_map(doc, "main"), locale), "dates"), "fields",
    )
    fields = fields.set(locale, values)
  }
  var candidates: List[Str] = []
  for key in fields.keys() {
    candidates += [key]
  }
  for key in likely.keys() {
    if "-" in key {
      candidates += [key]
    }
  }
  for locale in fields.keys() {
    let parts = locale.split(separator: "-")
    if parts.len() == 3 and parts[1].count_chars() == 4 {
      candidates += [f"{parts[0]}-{parts[2]}"]
    }
  }
  candidates = common.sorted_strings(common.dedupe(candidates))
  var labels: List[Str] = []
  var label_ids: Map[Int] = {}
  var rows: List[List[Int]] = []
  var row_ids: Map[Int] = {}
  var locale_lines: List[Str] = []
  for locale in candidates {
    let source = display_field_source(locale, fields, likely, defaults)
    let names = display_field_row(source, fields, parents)?
    var row: List[Int] = []
    for label in names {
      if label in label_ids {
        row += [label_ids.get(label) ?? 0]
      } else {
        let id = labels.len()
        labels += [label]
        label_ids = label_ids.set(label, id)
        row += [id]
      }
    }
    let key = [f"{cell}" for cell in row].join(separator: ",")
    var row_id = 0
    if key in row_ids {
      row_id = row_ids.get(key) ?? 0
    } else {
      row_id = rows.len()
      rows += [row]
      row_ids = row_ids.set(key, row_id)
    }
    locale_lines += [f"    ({json_quote(locale)?}, {row_id}),\n"]
  }
  var text = "static LABELS: &[&str] = &[\n"
  for label in labels {
    text += f"    {json_quote_utf8(label)?},\n"
  }
  text += f"];\nstatic ROWS: &[[u16; {DATE_FIELDS.len() * WIDTHS.len()}]] = &[\n"
  for row in rows {
    let cells = [f"{cell}" for cell in row].join(separator: ", ")
    text += f"    [{cells}],\n"
  }
  text += "];\nstatic LOCALES: &[(&str, usize)] = &[\n"
  for line in locale_lines {
    text += line
  }
  text += "];\n"
  output.parent().mkdir(parents: true)?
  output.write(text)?
  Ok(())
}

# ---- Display locale names ----

type TablesResult = {
  codes: List[Str],
  labels: List[Str],
  rows: List[List[Int]],
  locales: List[Str],
  index: Map[PairRot],
}

type PairRot = {full: Int, short: Int}

proc locale_table_source(locale: Str, bundles: Map[Any], likely: Map[Any], defaults: Set[Str]) -> Str {
  if locale in bundles {
    return locale
  }
  let parts = locale.split(separator: "-")
  var expanded: Str? = if locale in likely { common.field_text(likely, locale) } else { null }
  if expanded == null and parts.len() == 2 and parts[1].count_chars() in [2, 3] {
    let base_text = common.field_text(likely, parts[0])
    let base = base_text.split(separator: "-")
    if base.len() == 3 {
      expanded = f"{base[0]}-{base[1]}-{parts[1]}"
    }
  }
  if let found = expanded {
    if found in bundles {
      return found
    }
    if found in defaults {
      return rpartition_prefix(found, "-")
    }
  }
  locale
}

proc build_locale_tables(
  bundles: Map[Any],
  parents: Map[Any],
  likely: Map[Any],
  defaults: Set[Str],
  aliases: Map[Str],
) -> Result[TablesResult, Error] {
  var codes_set: Set[Str] = set.empty()
  for entry in bundles {
    let bundle = match entry.value {
      object is Map[Any] => object
      else => {
        var empty: Map[Any] = {}
        empty
      }
    }
    for key in bundle.keys() {
      if !("-alt-" in key) {
        codes_set = codes_set.add(key)
      }
    }
  }
  for key in aliases.keys() {
    codes_set = codes_set.add(key)
  }
  let codes = common.sorted_strings(codes_set.to_list())
  var locales_set: Set[Str] = set.empty()
  for key in bundles.keys() {
    locales_set = locales_set.add(key)
    let parts = key.split(separator: "-")
    if parts.len() == 3 and parts[1].count_chars() == 4 {
      locales_set = locales_set.add(f"{parts[0]}-{parts[2]}")
    }
  }
  for key in likely.keys() {
    if "-" in key {
      locales_set = locales_set.add(key)
    }
  }
  locales_set = locales_set.add("und")
  for key in LOCALE_ALIASES.keys() {
    locales_set = locales_set.add(key)
  }
  let locale_order = common.sorted_strings(locales_set.to_list())
  var labels: List[Str] = [""]
  var label_ids: Map[Int] = {"" : 0}
  var rows: List[List[Int]] = []
  var row_ids: Map[Int] = {}
  var index: Map[PairRot] = {}
  for locale in locale_order {
    let source = locale_table_source(locale, bundles, likely, defaults)
    var merged: Map[Any] = {}
    var current = source
    while current != "root" {
      if current in bundles {
        let bundle = common.field_map(bundles, current)
        for entry in bundle {
          if !(entry.key in merged) {
            merged = merged.set(entry.key, entry.value)
          }
        }
      }
      let next_default = if current == "und" {
        "root"
      } else {
        let parent = rpartition_prefix(current, "-")
        if parent == "" { "und" } else { parent }
      }
      current = if current in parents { common.field_text(parents, current) } else { next_default }
    }
    var full: List[Str] = []
    for code in codes {
      if code in merged {
        full += [common.field_text(merged, code)]
      } else {
        let alias = if code in aliases { aliases.get(code) ?? "" } else { "" }
        if alias in merged {
          full += [common.field_text(merged, alias)]
        } else {
          full += [""]
        }
      }
    }
    var short: List[Str] = []
    for index in range(codes.len()) {
      let code = codes[index]
      let label = full[index]
      let alternate = code + "-alt-short"
      if alternate in merged {
        short += [common.field_text(merged, alternate)]
      } else {
        short += [label]
      }
    }
    var full_ids: List[Int] = []
    for label in full {
      if label in label_ids {
        full_ids += [label_ids.get(label) ?? 0]
      } else {
        let id = labels.len()
        labels += [label]
        label_ids = label_ids.set(label, id)
        full_ids += [id]
      }
    }
    var short_ids: List[Int] = []
    for label in short {
      if label in label_ids {
        short_ids += [label_ids.get(label) ?? 0]
      } else {
        let id = labels.len()
        labels += [label]
        label_ids = label_ids.set(label, id)
        short_ids += [id]
      }
    }
    let full_key = [f"{cell}" for cell in full_ids].join(separator: ",")
    var full_id = 0
    if full_key in row_ids {
      full_id = row_ids.get(full_key) ?? 0
    } else {
      full_id = rows.len()
      rows += [full_ids]
      row_ids = row_ids.set(full_key, full_id)
    }
    let short_key = [f"{cell}" for cell in short_ids].join(separator: ",")
    var short_id = 0
    if short_key in row_ids {
      short_id = row_ids.get(short_key) ?? 0
    } else {
      short_id = rows.len()
      rows += [short_ids]
      row_ids = row_ids.set(short_key, short_id)
    }
    index = index.set(locale, PairRot(full: full_id, short: short_id))
  }
  for entry in LOCALE_ALIASES {
    let replacement = entry.value
    if replacement in index {
      index = index.set(entry.key, index.get(replacement) ?? PairRot(full: 0, short: 0))
    }
  }
  Ok(TablesResult(codes:, labels:, rows:, locales: locale_order, index:))
}

## Generate the display locale-name tables.
export proc generate_display_locale_names(cldr_dir: Path, output: Path) -> Result[Unit, Error] {
  let parent_doc = read_map(cldr_dir / "cldr-core" / "supplemental" / "parentLocales.json")?
  let parents = common.field_map(
    common.field_map(common.field_map(parent_doc, "supplemental"), "parentLocales"), "parentLocale",
  )
  let likely_doc = read_map(cldr_dir / "cldr-core" / "supplemental" / "likelySubtags.json")?
  let likely = common.field_map(common.field_map(likely_doc, "supplemental"), "likelySubtags")
  let default_doc = read_map(cldr_dir / "cldr-core" / "defaultContent.json")?
  var defaults: Set[Str] = set.empty()
  for item in common.field_list(default_doc, "defaultContent") {
    if item is Str {
      defaults = defaults.add(item)
    }
  }
  var regions: Map[Any] = {}
  var calendars: Map[Any] = {}
  var scripts: Map[Any] = {}
  var currencies: Map[Any] = {}
  var languages: Map[Any] = {}
  var variants: Map[Any] = {}
  var patterns: Map[Any] = {}
  for path in walk_files(cldr_dir)? {
    let display = path.display()
    if "/cldr-numbers-full/main/" in display and path.name() == "currencies.json" {
      let parts = display.split(separator: "/")
      let locale = parts[parts.len() - 2]
      let doc = read_map(path)?
      let entries = common.field_map(
        common.field_map(common.field_map(common.field_map(doc, "main"), locale), "numbers"), "currencies",
      )
      var labels: Map[Any] = {}
      for entry in entries {
        let value = match entry.value {
          object is Map[Any] => object
          else => {
            var empty: Map[Any] = {}
            empty
          }
        }
        if "displayName" in value {
          labels = labels.set(entry.key, value.get("displayName") ?? "")
        }
      }
      currencies = currencies.set(locale, labels)
    }
    if !("/cldr-localenames-full/main/" in display) {
      continue
    }
    let parts = display.split(separator: "/")
    let locale = parts[parts.len() - 2]
    let filename = path.name()
    let doc = read_map(path)?
    if filename == "territories.json" {
      regions = regions.set(locale, common.field_map(common.field_map(common.field_map(doc, "main"), locale), "localeDisplayNames").get("territories") ?? {})
    } else if filename == "scripts.json" {
      let found = common.field_map(common.field_map(common.field_map(doc, "main"), locale), "localeDisplayNames")
      let table = common.field_map(found, "scripts")
      let stock_spelling = locale.split(separator: "-")[0] == "en" or locale == "hi-Latn"
      if stock_spelling and common.field_text(table, "Saur") == "Saurashtra" {
        scripts = scripts.set(locale, table.set("Saur", "Sourashtra"))
      } else {
        scripts = scripts.set(locale, table)
      }
    } else if filename == "languages.json" {
      let found = common.field_map(common.field_map(common.field_map(doc, "main"), locale), "localeDisplayNames")
      languages = languages.set(locale, common.field_map(found, "languages"))
    } else if filename == "variants.json" {
      let found = common.field_map(common.field_map(common.field_map(doc, "main"), locale), "localeDisplayNames")
      variants = variants.set(locale, common.field_map(found, "variants"))
    } else if filename == "localeDisplayNames.json" {
      let names = common.field_map(common.field_map(common.field_map(doc, "main"), locale), "localeDisplayNames")
      let types = common.field_map(names, "types")
      var calendar_names: Map[Any] = {}
      if "calendar" in types {
        for entry in common.field_map(types, "calendar") {
          if entry.key != "core" {
            calendar_names = calendar_names.set(entry.key, entry.value)
          }
        }
      }
      calendars = calendars.set(locale, calendar_names)
      patterns = patterns.set(locale, common.field_map(names, "localeDisplayPattern"))
    }
  }
  var rust = ""
  var no_aliases: Map[Str] = {}
  let kinds = [
    {name: "region", bundles: regions, aliases: REGION_ALIASES},
    {name: "calendar", bundles: calendars, aliases: no_aliases},
    {name: "script", bundles: scripts, aliases: no_aliases},
    {name: "currency", bundles: currencies, aliases: no_aliases},
    {name: "language", bundles: languages, aliases: no_aliases},
    {name: "variant", bundles: variants, aliases: no_aliases},
    {name: "pattern", bundles: patterns, aliases: no_aliases},
  ]
  for kind in kinds {
    let tables = build_locale_tables(kind.bundles, parents, likely, defaults, kind.aliases)?
    rust += f"mod {kind.name} {{\n"
    let codes_json = json.encode(tables.codes, spaced: true, ensure_ascii: true)?
    rust += f"pub const CODES: &[&str] = &{codes_json};\n"
    rust += "pub const LABELS: &str = concat!(\n"
    for label in tables.labels {
      rust += f"    {json_quote_utf8(label)?},\n"
    }
    var offsets: List[Int] = [0]
    for label in tables.labels {
      offsets += [offsets[offsets.len() - 1] + label.byte_len()]
    }
    rust += ");\npub const LABEL_OFFSETS: &[u32] = &[\n"
    var start = 0
    while start < offsets.len() {
      let end = if start + 12 < offsets.len() { start + 12 } else { offsets.len() }
      let chunk = [f"{value}" for value in offsets[start..end]].join(separator: ", ")
      rust += f"    {chunk},\n"
      start += 12
    }
    rust += f"];\npub const ROWS: &[[u16; {tables.codes.len()}]] = &[\n"
    for row in tables.rows {
      let cells = [f"{cell}" for cell in row].join(separator: ", ")
      rust += f"    [{cells}],\n"
    }
    rust += "];\npub const LOCALES: &[(&str, (usize, usize))] = &[\n"
    for locale in tables.locales {
      let ids = tables.index.get(locale) ?? PairRot(full: 0, short: 0)
      rust += f"    (\"{locale}\", ({ids.full}, {ids.short})),\n"
    }
    rust += "];\n}\n"
  }
  output.parent().mkdir(parents: true)?
  output.write(rust)?
  Ok(())
}

# ---- Locale metadata ----

## Generate the calendar, week, territory and plural metadata header.
export proc generate_locale_metadata(cldr_dir: Path, output: Path) -> Result[Unit, Error] {
  let preferences_doc = read_map(cldr_dir / "cldr-core" / "supplemental" / "calendarPreferenceData.json")?
  let preferences = common.field_map(common.field_map(preferences_doc, "supplemental"), "calendarPreferenceData")
  let week_doc = read_map(cldr_dir / "cldr-core" / "supplemental" / "weekData.json")?
  let week = common.field_map(common.field_map(week_doc, "supplemental"), "weekData")
  let territories_doc = read_map(cldr_dir / "cldr-core" / "supplemental" / "territoryInfo.json")?
  let territories = common.field_map(common.field_map(territories_doc, "supplemental"), "territoryInfo")
  let plurals_doc = read_map(cldr_dir / "cldr-core" / "supplemental" / "plurals.json")?
  let plurals = common.field_map(common.field_map(plurals_doc, "supplemental"), "plurals-type-cardinal")
  let calendar_doc = read_map(cldr_dir / "cldr-bcp47" / "bcp47" / "calendar.json")?
  let calendars = common.field_map(common.field_map(common.field_map(calendar_doc, "keyword"), "u"), "ca")
  var aliases: Map[Str] = {}
  for entry in calendars {
    if entry.key.starts_with("_") {
      continue
    }
    let info = match entry.value {
      object is Map[Any] => object
      else => {
        var empty: Map[Any] = {}
        empty
      }
    }
    aliases = aliases.set(entry.key, common.field_text(info, "_preferred", entry.key))
  }
  let initial = aliases
  var updates: Map[Str] = {}
  for entry in initial {
    let name = entry.key
    let info = common.field_map(calendars, name)
    let alias_text = common.field_text(info, "_alias").lower()
    for alias in alias_text.fields() {
      if alias != "" {
        updates = updates.set(alias, initial.get(name) ?? name)
      }
    }
  }
  for entry in updates {
    aliases = aliases.set(entry.key, entry.value)
  }
  var text = "// Generated by buildsys/locale_metadata.py\n"
  let inventory_values = common.sorted_strings(common.dedupe(aliases.values()))
  let inventory = json_quote(inventory_values.join(separator: " "))?
  text += f"constexpr std::string_view kCalendarInventory = {inventory};\n"
  text += "constexpr std::string_view kCalendarAliases[][2] = {\n"
  for entry in aliases {
    if entry.key != entry.value {
      text += f"  {{\"{entry.key}\", \"{entry.value}\"}},\n"
    }
  }
  text += "};\nconstexpr std::string_view kCalendarPreferences[][2] = {\n"
  for entry in preferences {
    let values = common.field_strings(preferences, entry.key)
    let canonical = [aliases.get(value) ?? value for value in values].join(separator: " ")
    text += f"  {{\"{entry.key}\", \"{canonical}\"}},\n"
  }
  text += "};\nconstexpr std::string_view kWeekData[][2] = {\n"
  let first_day = common.field_map(week, "firstDay")
  let weekend_start = common.field_map(week, "weekendStart")
  let weekend_end = common.field_map(week, "weekendEnd")
  var regions_set: Set[Str] = set.empty()
  for key in first_day.keys() { regions_set = regions_set.add(key) }
  for key in weekend_start.keys() { regions_set = regions_set.add(key) }
  for key in weekend_end.keys() { regions_set = regions_set.add(key) }
  for region in common.sorted_strings(regions_set.to_list()) {
    let fields = [first_day, weekend_start, weekend_end]
    var values: List[Int] = []
    for field in fields {
      let day = common.field_text(field, region, common.field_text(field, "001"))
      let index = common.sorted_strings([])
      let _ = index
      var position = -1
      var cursor = 0
      for weekday in WEEKDAYS {
        if weekday == day {
          position = cursor
        }
        cursor += 1
      }
      values += [position]
    }
    let first = values[0]
    let start_day = values[1]
    let end_day = values[2]
    let span = (end_day - start_day) % 7 + 1
    var weekend: List[Int] = []
    for offset in range(span) {
      weekend += [(start_day + offset) % 7]
    }
    weekend = weekend |> sort |> collect()
    var ordered: List[Int] = [first]
    ordered += weekend
    let data = [f"{day + 1}" for day in ordered].join(separator: "")
    text += f"  {{\"{region}\", \"{data}\"}},\n"
  }
  text += "};\nconstexpr std::string_view kTerritories = "
  let territory_codes = common.sorted_strings([code for code in territories.keys() if code.count_chars() == 2])
  let territory_text = json_quote(territory_codes.join(separator: " "))?
  text += territory_text + ";\n"
  text += "constexpr const char* kPluralLocales[] = {\n"
  for locale in common.sorted_strings(plurals.keys()) {
    if locale != "und" {
      text += f"  {json_quote(locale)?},\n"
    }
  }
  text += "};\n"
  output.parent().mkdir(parents: true)?
  output.write(text)?
  Ok(())
}

# ---- RegExp property tables ----

proc toml_records(content: Str) -> List[List[Str]] {
  var result: List[List[Str]] = []
  for line in content.lines() {
    let hash = line.find("#")
    let raw = if hash == null { line } else { line.byte_slice(0, hash ?? 0) }
    let stripped = raw.trim()
    if stripped == "" {
      continue
    }
    result += [[field.trim() for field in stripped.split(separator: ";")]]
  }
  result
}

proc hex_bounds(field: Str) -> Result[Range, Error] {
  let parts = field.split(separator: "..", maxsplit: 1)
  let first = parse_hex(parts[0])?
  let last = if parts.len() == 2 { parse_hex(parts[1])? } else { first }
  Ok(Range(a: first, b: last))
}

proc range_key(value: Range) -> Str {
  pad_decimal(value.a, 9) + ":" + pad_decimal(value.b, 9)
}

proc merge_ranges(values: List[Range]) -> List[Range] {
  let sorted = values |> sort-by { |value| range_key(value) } |> collect()
  var merged: List[Range] = []
  for value in sorted {
    if merged.len() > 0 and value.a <= merged[merged.len() - 1].b + 1 {
      let last = merged[merged.len() - 1]
      let end = if value.b > last.b { value.b } else { last.b }
      merged[merged.len() - 1] = Range(a: last.a, b: end)
    } else {
      merged += [value]
    }
  }
  merged
}

proc enum_ranges(prop: Map[Any]) -> Result[Map[List[Range]], Error] {
  var ranges: Map[List[Range]] = {}
  for item in common.field_list(prop, "ranges") {
    let entry = match item {
      object is Map[Any] => object
      else => { fail "invalid enum property range" }
    }
    let name = common.field_text(entry, "name")
    let a = match common.field(entry, "a") {
      value is Int => value
      else => { fail "invalid enum property range start" }
    }
    let b = match common.field(entry, "b") {
      value is Int => value
      else => { fail "invalid enum property range end" }
    }
    var current: List[Range] = if name in ranges { ranges.get(name) ?? [] } else { [] }
    current += [Range(a:, b:)]
    ranges = ranges.set(name, current)
  }
  Ok(ranges)
}

proc script_extensions(
  scripts: Map[List[Range]], records: List[List[Str]],
) -> Result[Map[List[Range]], Error] {
  var extensions: Map[List[Range]] = {}
  var override: List[Range] = []
  for record in records {
    if record.len() < 2 {
      continue
    }
    let bounds = hex_bounds(record[0])?
    override += [bounds]
    for script in record[1].fields() {
      var current: List[Range] = if script in extensions { extensions.get(script) ?? [] } else { [] }
      current += [bounds]
      extensions = extensions.set(script, current)
    }
  }
  let sorted_override = override |> sort-by { |value| range_key(value) } |> collect()
  var covering_index = 0
  var covering: Range? = if sorted_override.len() > 0 { sorted_override[0] } else { null }
  var entries: List[RecordTriple] = []
  for entry in scripts {
    for value in entry.value {
      entries += [RecordTriple(start: value.a, end: value.b, script: entry.key, key: pad_decimal(value.a, 9) + ":" + pad_decimal(value.b, 9) + ":" + entry.key)]
    }
  }
  entries = entries |> sort-by { |entry| entry.key } |> collect()
  for entry in entries {
    var start = entry.start
    let end = entry.end
    let script = entry.script
    while covering != null and (covering ?? Range(a: 0, b: 0)).a <= end {
      let cover = covering ?? Range(a: 0, b: 0)
      if start < cover.a {
        var current: List[Range] = if script in extensions { extensions.get(script) ?? [] } else { [] }
        current += [Range(a: start, b: cover.a - 1)]
        extensions = extensions.set(script, current)
      }
      start = if cover.b + 1 > start { cover.b + 1 } else { start }
      if cover.b > end {
        break
      }
      covering_index += 1
      covering = if covering_index < sorted_override.len() { sorted_override[covering_index] } else { null }
    }
    if start <= end {
      var current: List[Range] = if script in extensions { extensions.get(script) ?? [] } else { [] }
      current += [Range(a: start, b: end)]
      extensions = extensions.set(script, current)
    }
  }
  Ok(extensions)
}

type RecordTriple = {start: Int, end: Int, script: Str, key: Str}

proc property_entry(export_dir: Path, prop: Str, kind: Str) -> Result[Map[Any], Error] {
  let path = export_dir / "uprops" / "small" / f"{prop}.toml"
  let text = read_text(path)?
  let decoded = match toml.decode(text) {
    Ok(value) => value
    Err(failure) => { fail f"cannot decode {path}: {failure.message}" }
  }
  let document = decoded.require(Map[Any])?
  let entries = common.field_list(document, kind)
  if entries.len() == 0 {
    fail f"missing {kind} in {path}"
  }
  let first = entries[0]
  first.require(Map[Any])
}

proc ranges_key(values: List[Range]) -> Str {
  [f"{value.a}:{value.b}" for value in values].join(separator: ";")
}

proc tables_add(
  tables: PropertyTables,
  mode: Str,
  aliases: List[Str],
  ranges: List[Range],
  strings: List[Str],
  strings_only_in_v: Bool,
) -> Result[PropertyTables, Error] {
  let key = ranges_key(ranges)
  var range_start = 0
  var all_ranges = tables.ranges
  var offsets = tables.range_offsets
  if key in offsets {
    range_start = offsets.get(key) ?? 0
  } else {
    range_start = all_ranges.len()
    offsets = offsets.set(key, range_start)
    all_ranges += ranges
  }
  let string_start = tables.string_indices.len()
  var string_offsets = tables.string_offsets
  var all_strings = tables.strings
  var string_indices = tables.string_indices
  for text in strings {
    var offset = 0
    if text in string_offsets {
      offset = string_offsets.get(text) ?? 0
    } else {
      offset = all_strings.len()
      string_offsets = string_offsets.set(text, offset)
      var values: List[Int] = [text.count_chars()]
      for index in range(text.count_chars()) {
        values += [text[index..index + 1].ord() ?? 0]
      }
      all_strings += values
    }
    string_indices += [offset]
  }
  let entry = Descriptor(
    range_start:, range_count: ranges.len(), string_start:,
    string_count: string_indices.len() - string_start, strings_only_in_v:,
  )
  var descriptors = tables.descriptors
  for alias in aliases {
    let descriptor_key = f"{mode}\u{1}{alias}"
    if alias == "" or descriptor_key in descriptors {
      fail f"duplicate property alias: {alias}"
    }
    descriptors = descriptors.set(descriptor_key, entry)
  }
  Ok(PropertyTables(
    ranges: all_ranges, range_offsets: offsets, string_offsets:, strings: all_strings,
    string_indices:, descriptors:,
  ))
}

proc emit_property_tables(tables: PropertyTables, dest: Path) -> Result[Unit, Error] {
  var lines: List[Str] = [
    "// Generated from the locked ICU property export and Unicode Character Database.",
    "constexpr PropertyRange kPropertyRanges[] = {",
  ]
  for value in tables.ranges {
    lines += [f"    {{0x{hex_upper(value.a)}, 0x{hex_upper(value.b)}}},"]
  }
  lines += ["};"]
  let tables_to_write = [
    {name: "PropertyStrings", values: tables.strings},
    {name: "PropertyStringIndices", values: tables.string_indices},
  ]
  for table in tables_to_write {
    lines += [f"constexpr uint32_t k{table.name}[] = {{"]
    var start = 0
    while start < table.values.len() {
      let end = if start + 12 < table.values.len() { start + 12 } else { table.values.len() }
      let cells = [f"0x{hex_upper(value)}" for value in table.values[start..end]].join(separator: ", ")
      lines += [f"    {cells},"]
      start += 12
    }
    lines += ["};"]
  }
  for mode in ["Binary", "Category", "Script", "ScriptExtensions"] {
    lines += [f"constexpr PropertyEntry k{mode}Properties[] = {{"]
    let prefix = f"{mode}\u{1}"
    for entry in tables.descriptors {
      if !entry.key.starts_with(prefix) {
        continue
      }
      let alias = entry.key.byte_slice(prefix.byte_len())
      let descriptor = entry.value
      let flag = if descriptor.strings_only_in_v { "true" } else { "false" }
      lines += [f"    {{\"{alias}\", {descriptor.range_start}, {descriptor.range_count}, {descriptor.string_start}, {descriptor.string_count}, {flag}}},"]
    }
    lines += ["};"]
  }
  dest.parent().mkdir(parents: true)?
  dest.write(lines.join(separator: "\n") + "\n")?
  Ok(())
}

proc hex_upper(value: Int) -> Str {
  let digits = "0123456789ABCDEF"
  var text = digits[value % 16..value % 16 + 1]
  var rest = value / 16
  while rest > 0 {
    text = digits[rest % 16..rest % 16 + 1] + text
    rest = rest / 16
  }
  text
}

proc binary_ranges(items: List[Any]) -> Result[List[Range], Error] {
  var ranges: List[Range] = []
  for item in items {
    match item {
      pair is List[Any] if pair.len() >= 2 => {
        let first = pair[0]
        let second = pair[1]
        let a = match first {
          value is Int => value
          else => { fail "invalid binary property range" }
        }
        let b = match second {
          value is Int => value
          else => { fail "invalid binary property range" }
        }
        ranges += [Range(a:, b:)]
      }
      object is Map[Any] => {
        let raw_a = common.field(object, "a")
        let raw_b = common.field(object, "b")
        let a = match raw_a {
          value is Int => value
          else => { fail "invalid binary property range" }
        }
        let b = match raw_b {
          value is Int => value
          else => { fail "invalid binary property range" }
        }
        ranges += [Range(a:, b:)]
      }
      else => { fail "invalid binary property range" }
    }
  }
  Ok(ranges)
}

## Generate RegExp Unicode property tables from the locked export and UCD.
export proc generate_regexp_data(ucd_dir: Path, export_dir: Path, dest: Path) -> Result[Unit, Error] {
  var tables = PropertyTables(
    ranges: [], range_offsets: {}, string_offsets: {}, strings: [], string_indices: [], descriptors: {},
  )
  for prop in BINARY_PROPERTIES + STRING_PROPERTIES {
    let binary = property_entry(export_dir, prop, "binary_property")?
    let long_name = common.field_text(binary, "long_name")
    let short_name = common.field_text(binary, "short_name", long_name)
    var aliases: List[Str] = [long_name, short_name]
    aliases += common.field_strings(binary, "aliases")
    aliases = common.dedupe(aliases)
    let ranges = merge_ranges(binary_ranges(common.field_list(binary, "ranges"))?)
    let strings = common.field_strings(binary, "strings")
    tables = tables_add(tables, "Binary", aliases, ranges, strings, prop in STRING_PROPERTIES)?
  }
  let category_property = property_entry(export_dir, "gc", "enum_property")?
  let category = enum_ranges(category_property)?
  let alias_text = read_text(ucd_dir / "PropertyValueAliases.txt")?
  for record in toml_records(alias_text) {
    if record.len() < 2 or record[0] != "gc" {
      continue
    }
    let short = record[1]
    let extra = if record.len() > 2 { record[2..record.len()] } else { [] }
    var aliases: List[Str] = [short]
    aliases += extra
    var keys: List[Str] = []
    if short == "LC" {
      keys = ["Lu", "Ll", "Lt"]
    } else if short.count_chars() == 1 {
      for key in category.keys() {
        if key.starts_with(short) {
          keys += [key]
        }
      }
    } else {
      keys = [short]
    }
    var bounds: List[Range] = []
    for key in keys {
      if !(key in category) {
        fail f"missing category range: {key}"
      }
      bounds += category.get(key) ?? []
    }
    tables = tables_add(tables, "Category", aliases, merge_ranges(bounds), [], false)?
  }
  let script_property = property_entry(export_dir, "sc", "enum_property")?
  let scripts = enum_ranges(script_property)?
  let extensions = script_extensions(scripts, toml_records(read_text(ucd_dir / "ScriptExtensions.txt")?))?
  let values = common.field_list(script_property, "values")
  for item in values {
    let value = match item {
      object is Map[Any] => object
      else => { fail "invalid script property value" }
    }
    let name = common.field_text(value, "short")
    var aliases: List[Str] = [name, common.field_text(value, "long", name)]
    aliases += common.field_strings(value, "aliases")
    aliases = common.dedupe(aliases)
    if name in scripts {
      tables = tables_add(tables, "Script", aliases, merge_ranges(scripts.get(name) ?? []), [], false)?
    }
    if name in extensions {
      tables = tables_add(tables, "ScriptExtensions", aliases, merge_ranges(extensions.get(name) ?? []), [], false)?
    }
  }
  emit_property_tables(tables, dest)
}

# ---- Temporal data ----

proc byte_is_zoneinfo_second(data: Bytes, offset: Int) -> Bool {
  data.byte_at(offset) != null and data.byte_at(offset) == 218 and data.byte_at(offset + 1) == 39
}

proc bytes_equal(data: Bytes, offset: Int, expected: Bytes) -> Bool {
  if offset < 0 or offset + expected.len() > data.len() {
    return false
  }
  data.slice(offset, expected.len()) == expected
}

## Extract the ICU zoneinfo64 resource from a common data package.
export proc zoneinfo64(package: Bytes) -> Result[Bytes, Error] {
  if package.len() < 28 or !byte_is_zoneinfo_second(package, 2)
    or (package.byte_at(8) ?? 1) != 0 or !bytes_equal(package, 12, bytes.from_text("CmnD")) {
    fail "expected little-endian ICU common data"
  }
  let table = bytes.unpack_le(package, 2, offset: 0)?
  if !(table >= 24 and table <= package.len() - 4) {
    fail "invalid ICU common data header size"
  }
  let count = bytes.unpack_le(package, 4, offset: table)?
  let toc_end = table + 4 + count * 8
  if toc_end > package.len() {
    fail "invalid ICU common data table size"
  }
  let nul = bytes.from_ints([0])?
  var position = table + 4
  while position < toc_end {
    let name_offset = bytes.unpack_le(package, 4, offset: position)?
    let data_offset = bytes.unpack_le(package, 4, offset: position + 4)?
    let name = table + name_offset
    let start = table + data_offset
    if !(toc_end <= name and name < start and start <= package.len()) {
      fail "invalid ICU common data entry"
    }
    let end = package.find(nul, start: name)
    if end == null or (end ?? 0) >= start {
      fail "unterminated ICU common data entry name"
    }
    let name_end = end ?? 0
    let suffix = bytes.from_text("/zoneinfo64.res")
    let matches_suffix = name_end >= suffix.len() and bytes_equal(package, name_end - suffix.len(), suffix)
    if !matches_suffix {
      position += 8
      continue
    }
    if !byte_is_zoneinfo_second(package, start + 2) or !bytes_equal(package, start + 12, bytes.from_text("ResB")) {
      fail "expected ICU zoneinfo64 resource"
    }
    let header = bytes.unpack_le(package, 2, offset: start)?
    let body = start + header
    if header < 24 or header % 4 != 0 or body + 20 > package.len() {
      fail "invalid ICU zoneinfo64 header size"
    }
    let indexes = bytes.unpack_le(package, 4, offset: body + 4)? % 256
    let words = bytes.unpack_le(package, 4, offset: body + 16)?
    let limit = body + words * 4
    if indexes < 4 or words <= indexes or limit > package.len() {
      fail "invalid ICU zoneinfo64 resource size"
    }
    return Ok(package.slice(start, limit - start))
  }
  fail "ICU common data does not contain zoneinfo64.res"
}

## Stage zoneinfo64.res into the source tree from Node's ICU data package.
export proc stage_temporal_data(source: Path) -> Result[Unit, Error] {
  let data_dir = source / "deps" / "icu-small" / "source" / "data" / "in"
  var bundles: List[Path] = []
  if common.is_dir(data_dir) {
    for entry in fs.children(data_dir)?.collect() {
      if entry.kind == "file" and entry.name.starts_with("icudt") and entry.name.ends_with("l.dat.bz2") {
        bundles += [entry.path]
      }
    }
  }
  bundles = bundles |> sort-by { |item| item.display() } |> collect()
  if bundles.len() != 1 {
    fail f"expected one compressed ICU data package in {data_dir}"
  }
  let compressed = bundles[0].read_bytes()?
  let package = match archive.decompress_bytes(bundles[0], format: .Bzip2, max_bytes: compressed.len() * 64 + 1024) {
    Ok(value) => value
    Err(failure) => { fail f"cannot decompress {bundles[0]}: {failure.message}" }
  }
  let _ = compressed
  let data = zoneinfo64(package)?
  let dest = source / "node-build-icu4x" / "zoneinfo64.res"
  if !common.is_symlink(dest) and common.is_file(dest) and dest.read_bytes()? == data {
    return Ok(())
  }
  dest.parent().mkdir(parents: true)?
  let staged = fs.temp_sibling(dest)?
  defer staged.remove(missing_ok: true)
  staged.write(data)?
  staged.rename(to: dest, overwrite: true)?
  Ok(())
}

# ---- CLDR data generators ----

proc plural_array(values: Map[Any], prefix: Str) -> Result[Str, Error] {
  let other_key = prefix + "other"
  if !(other_key in values) {
    let shown = json.encode(values) ?? "?"
    fail f"missing plural fallback in {shown}"
  }
  let other = common.field_text(values, other_key)
  var parts: List[Str] = []
  for category in ["zero", "one", "two", "few", "many", "other"] {
    let key = prefix + category
    let value = if key in values { common.field_text(values, key) } else { other }
    parts += [json_quote_utf8(value)?]
  }
  Ok("[" + parts.join(separator: ", ") + "]")
}

type CompactRow = {magnitude: Int, multiplier: Int, patterns: Map[Any]}

proc compact_rows(values: Map[Any]) -> Result[List[CompactRow], Error] {
  var entries: Map[Map[Any]] = {}
  var multipliers: Map[Int] = {}
  for entry in values {
    let key = entry.key
    if "alt" in key {
      continue
    }
    let parts = key.split(separator: "-count-", maxsplit: 1)
    if parts.len() < 2 {
      fail f"invalid compact pattern key: {key}"
    }
    let power = parts[0]
    let plural = parts[1]
    let magnitude = power.count_chars() - 1
    let magnitude_key = f"{magnitude}"
    var patterns: Map[Any] = if magnitude_key in entries { entries.get(magnitude_key) ?? {} } else { {} }
    patterns = patterns.set(plural, common.field_text(values, key))
    entries = entries.set(magnitude_key, patterns)
    let pattern = common.field_text(values, key)
    var zeros = 0
    for index in range(pattern.count_chars()) {
      let character = pattern[index..index + 1]
      if character == "0" {
        zeros += 1
      } else if zeros > 0 {
        break
      }
    }
    let multiplier = if zeros > 0 { zeros - magnitude - 1 } else { 0 }
    if magnitude_key in multipliers and (multipliers.get(magnitude_key) ?? 0) != multiplier {
      fail f"inconsistent compact multiplier for {power}"
    }
    multipliers = multipliers.set(magnitude_key, multiplier)
  }
  var result: List[CompactRow] = []
  for entry in entries {
    let magnitude = entry.key.parse_int() ?? 0
    result += [CompactRow(
      magnitude:,
      multiplier: multipliers.get(entry.key) ?? 0,
      patterns: entry.value,
    )]
  }
  Ok(result |> sort-by { |row| pad_decimal(row.magnitude, 9) } |> collect())
}

proc compact_table(name: Str, values: Map[Any]) -> Result[Str, Error] {
  var rows = ""
  for row in compact_rows(values)? {
    let array = plural_array(row.patterns, "")?
    rows += f"    ({row.magnitude}, {row.multiplier}, {array}),\n"
  }
  Ok(f"const {name}: &[(u8, i8, [&str; 6])] = &[\n" + rows + "];\n")
}

## Generate the currency digit table.
export proc generate_currency_digits(cldr_dir: Path, output: Path) -> Result[Unit, Error] {
  let doc = read_map(cldr_dir / "cldr-core" / "supplemental" / "currencyData.json")?
  let fractions = common.field_map(
    common.field_map(common.field_map(doc, "supplemental"), "currencyData"), "fractions",
  )
  let default_text = common.field_text(common.field_map(fractions, "DEFAULT"), "_digits")
  let default_digits = match default_text.parse_int() {
    Ok(value) => value
    Err(_) => { fail f"invalid default currency digits: {default_text}" }
  }
  var digits: Map[Int] = {}
  for entry in fractions {
    if entry.key == "DEFAULT" {
      continue
    }
    let value = match entry.value {
      object is Map[Any] => object
      else => {
        var empty: Map[Any] = {}
        empty
      }
    }
    let text = common.field_text(value, "_digits")
    let count = match text.parse_int() {
      Ok(number) => number
      Err(_) => { fail f"invalid currency digits for {entry.key}: {text}" }
    }
    digits = digits.set(entry.key, count)
  }
  digits = digits.set("RSD", 2)
  var entries = ""
  for code in common.sorted_strings(digits.keys()) {
    let count = digits.get(code) ?? 0
    if count != default_digits {
      entries += f"    (*b\"{code}\", {count}),\n"
    }
  }
  let text = f"const DEFAULT_DIGITS: u8 = {default_digits};\nconst CURRENCY_DIGITS: &[([u8; 3], u8)] = &[\n{entries}];\n"
  output.parent().mkdir(parents: true)?
  output.write(text)?
  Ok(())
}

## Generate the numbering-system digit table.
export proc generate_numbering_digits(cldr_dir: Path, output: Path) -> Result[Unit, Error] {
  let doc = read_map(cldr_dir / "cldr-core" / "supplemental" / "numberingSystems.json")?
  let systems = common.field_map(common.field_map(doc, "supplemental"), "numberingSystems")
  var rows = ""
  for name in common.sorted_strings(systems.keys()) {
    let data = common.field_map(systems, name)
    if common.field_text(data, "_type") != "numeric" {
      continue
    }
    let digits = common.field_text(data, "_digits")
    if digits.count_chars() != 10 {
      fail f"invalid digits for numbering system {name}"
    }
    var chars: List[Str] = []
    for index in range(10) {
      let scalar = digits[index..index + 1].ord() ?? 0
      chars += ["'\\u{" + hex_lower(scalar) + "}'"]
    }
    rows += "    (\"" + name + "\", [" + chars.join(separator: ", ") + "]),\n"
  }
  let text = "const NUMBERING_DIGITS: &[(&str, [char; 10])] = &[\n" + rows + "];\n"
  output.parent().mkdir(parents: true)?
  output.write(text)?
  Ok(())
}

type AffixRow = {key: Str, locale: Str, system: Str, values: List[Str]}

## Generate the locale number affix table.
export proc generate_number_affixes(cldr_dir: Path, output: Path) -> Result[Unit, Error] {
  var rows: Map[AffixRow] = {}
  for path in walk_files(cldr_dir / "cldr-numbers-full" / "main")? {
    if path.name() != "numbers.json" {
      continue
    }
    let doc = read_map(path)?
    let main = common.field_map(doc, "main")
    for locale_entry in main {
      let locale = locale_entry.key
      let data = match locale_entry.value {
        object is Map[Any] => object
        else => {
          var empty: Map[Any] = {}
          empty
        }
      }
      let numbers = common.field_map(data, "numbers")
      for entry in numbers {
        if !entry.key.starts_with("symbols-numberSystem-") {
          continue
        }
        let symbols = match entry.value {
          object is Map[Any] => object
          else => { continue }
        }
        let system = entry.key.byte_slice("symbols-numberSystem-".byte_len())
        let percent_formats = common.field_map(numbers, f"percentFormats-numberSystem-{system}")
        let pattern = common.field_text(percent_formats, "standard")
        let misc = common.field_map(numbers, f"miscPatterns-numberSystem-{system}")
        let range_pattern = common.field_text(misc, "range", "{0}–{1}")
        let values = [
          pattern,
          common.field_text(symbols, "percentSign"),
          common.field_text(symbols, "exponential"),
          common.field_text(symbols, "infinity"),
          common.field_text(symbols, "nan"),
          common.field_text(symbols, "approximatelySign", "~"),
          range_pattern,
        ]
        let key = f"{locale}\u{1}{system}"
        rows = rows.set(key, AffixRow(key:, locale:, system:, values:))
      }
    }
  }
  let ordered = rows.values() |> sort-by { |row| row.key } |> collect()
  var text = "const NUMBER_AFFIXES: &[((&str, &str), Affixes)] = &[\n"
  for row in ordered {
    let values = [json_quote_utf8(value)? for value in row.values]
    text += "    ((" + json_quote(row.locale)? + ", " + json_quote(row.system)? + "), Affixes(" + values.join(separator: ", ") + ")),\n"
  }
  text += "];\n"
  output.parent().mkdir(parents: true)?
  output.write(text)?
  Ok(())
}

type UnitRow = {subtype: Str, width0: Str, width1: Str, width2: Str, key: Str}

## Generate the number-formatting tables.
export proc generate_number_format_data(cldr_dir: Path, output: Path) -> Result[Unit, Error] {
  let numbers_doc = read_map(cldr_dir / "cldr-numbers-full" / "main" / "en" / "numbers.json")?
  let numbers = common.field_map(common.field_map(common.field_map(numbers_doc, "main"), "en"), "numbers")
  let currencies_doc = read_map(cldr_dir / "cldr-numbers-full" / "main" / "en" / "currencies.json")?
  let currencies = common.field_map(
    common.field_map(common.field_map(common.field_map(currencies_doc, "main"), "en"), "numbers"), "currencies",
  )
  let units_doc = read_map(cldr_dir / "cldr-units-full" / "main" / "en" / "units.json")?
  let units = common.field_map(common.field_map(common.field_map(units_doc, "main"), "en"), "units")
  let latn_decimal = common.field_map(numbers, "decimalFormats-numberSystem-latn")
  let latn_currency = common.field_map(numbers, "currencyFormats-numberSystem-latn")
  var unit_pattern_values: Map[Any] = {}
  for entry in latn_currency {
    if entry.key.starts_with("unitPattern-count-") {
      unit_pattern_values = unit_pattern_values.set(entry.key, entry.value)
    }
  }
  let unit_patterns = plural_array(unit_pattern_values, "unitPattern-count-")?
  var systems: List[Str] = ["arab", "arabext", "latn"]
  var system_rows = ""
  let arab_currency = "#,##0.00\u{a0}¤"
  let arabext_currency = "¤#,##0.00"
  let arabext_accounting = "¤#,##0.00;(¤#,##0.00)"
  for name in systems {
    let decimal = if name == "latn" { common.field_text(latn_decimal, "standard") } else { "#,##0.###" }
    let currency = if name == "latn" {
      common.field_text(latn_currency, "standard")
    } else if name == "arab" {
      arab_currency
    } else {
      arabext_currency
    }
    let accounting = if name == "latn" {
      common.field_text(latn_currency, "accounting")
    } else if name == "arab" {
      arab_currency
    } else {
      arabext_accounting
    }
    system_rows += "    (" + json_quote_utf8(name)? + ", NumberSystemPatterns("
      + json_quote_utf8(decimal)? + ", " + json_quote_utf8(currency)? + ", "
      + json_quote_utf8(accounting)? + ", " + unit_patterns + ")),\n"
  }
  var currency_rows = ""
  for code in common.sorted_strings(currencies.keys()) {
    let values = common.field_map(currencies, code)
    var name_values: Map[Any] = {}
    for entry in values {
      if entry.key.starts_with("displayName-count-") {
        name_values = name_values.set(entry.key.byte_slice("displayName-count-".byte_len()), entry.value)
      }
    }
    let names = plural_array(name_values, "")?
    let symbol = if "symbol" in values {
      "Some(" + json_quote_utf8(common.field_text(values, "symbol"))? + ")"
    } else {
      "None"
    }
    let narrow = if "symbol-alt-narrow" in values {
      "Some(" + json_quote_utf8(common.field_text(values, "symbol-alt-narrow"))? + ")"
    } else {
      "None"
    }
    currency_rows += "    (" + json_quote_utf8(code)? + ", CurrencyNames(" + symbol + ", " + narrow + ", " + names + ")),\n"
  }
  var per_patterns: List[Str] = []
  for width in ["long", "short", "narrow"] {
    let width_map = common.field_map(units, width)
    let per_map = common.field_map(width_map, "per")
    per_patterns += [json_quote_utf8(common.field_text(per_map, "compoundUnitPattern"))?]
  }
  let width_names = ["long", "short", "narrow"]
  var identifier_candidates: List[Str] = []
  for key in common.field_map(units, "long").keys() {
    if key == "per" or key == "times" {
      continue
    }
    var valid = true
    for width in width_names {
      let width_map = common.field_map(units, width)
      if !(key in width_map) {
        valid = false
        continue
      }
      let entry_map = common.field_map(width_map, key)
      let has_pattern = entry_map.keys() |> any { |candidate| candidate.starts_with("unitPattern-count-") }
      if !has_pattern {
        valid = false
      }
    }
    if valid {
      identifier_candidates += [key]
    }
  }
  var unit_rows: List[UnitRow] = []
  for identifier in common.sorted_strings(identifier_candidates) {
    if identifier.starts_with("durationUnit-type-") {
      continue
    }
    var widths: List[Str] = []
    for width in width_names {
      let values = common.field_map(common.field_map(units, width), identifier)
      var name_values: Map[Any] = {}
      for entry in values {
        if entry.key.starts_with("unitPattern-count-") {
          name_values = name_values.set(entry.key.byte_slice("unitPattern-count-".byte_len()), entry.value)
        }
      }
      let plural = plural_array(name_values, "")?
      let per = if "perUnitPattern" in values {
        "Some(" + json_quote_utf8(common.field_text(values, "perUnitPattern"))? + ")"
      } else {
        "None"
      }
      widths += ["UnitWidthPatterns(" + plural + ", " + per + ")"]
    }
    let subtype = if "-" in identifier { identifier.split(separator: "-", maxsplit: 1)[1] } else { identifier }
    unit_rows += [UnitRow(subtype:, width0: widths[0], width1: widths[1], width2: widths[2], key: subtype)]
  }
  let ordered_units = unit_rows |> sort-by { |row| row.key } |> collect()
  var unit_text = ""
  for row in ordered_units {
    unit_text += "    (" + json_quote_utf8(row.subtype)? + ", UnitPatterns(" + row.width0 + ", " + row.width1 + ", " + row.width2 + ")),\n"
  }
  let short_decimal = common.field_map(common.field_map(latn_decimal, "short"), "decimalFormat")
  let long_decimal = common.field_map(common.field_map(latn_decimal, "long"), "decimalFormat")
  let short_currency = common.field_map(common.field_map(latn_currency, "short"), "standard")
  var text = "#[derive(Clone, Copy)]\n"
  text += "struct NumberSystemPatterns(&'static str, &'static str, &'static str, [&'static str; 6]);\n"
  text += "const NUMBER_SYSTEM_PATTERNS: &[(&str, NumberSystemPatterns)] = &[\n" + system_rows + "];\n"
  text += "#[derive(Clone, Copy)]\n"
  text += "struct CurrencyNames(Option<&'static str>, Option<&'static str>, [&'static str; 6]);\n"
  text += "const CURRENCY_NAMES: &[(&str, CurrencyNames)] = &[\n" + currency_rows + "];\n"
  text += compact_table("COMPACT_DECIMAL_SHORT", short_decimal)? + "\n"
  text += compact_table("COMPACT_DECIMAL_LONG", long_decimal)? + "\n"
  text += compact_table("COMPACT_CURRENCY_SHORT", short_currency)? + "\n"
  text += "#[derive(Clone, Copy)]\n"
  text += "struct UnitWidthPatterns([&'static str; 6], Option<&'static str>);\n"
  text += "#[derive(Clone, Copy)]\n"
  text += "struct UnitPatterns(UnitWidthPatterns, UnitWidthPatterns, UnitWidthPatterns);\n"
  text += "const UNIT_PATTERNS: &[(&str, UnitPatterns)] = &[\n" + unit_text + "];\n"
  text += "const UNIT_PER_PATTERNS: [&str; 3] = [" + per_patterns.join(separator: ", ") + "];\n"
  output.parent().mkdir(parents: true)?
  output.write(text)?
  Ok(())
}

proc count_text(text: Str, needle: Str) -> Int {
  if needle == "" { return text.count_chars() + 1 }
  var count = 0
  var remaining = text
  loop {
    let found = remaining.find(needle)
    if found == null { break }
    let index = found ?? 0
    count += 1
    remaining = remaining.byte_slice(index + needle.byte_len())
  }
  count
}

## Generate the date-range fallback pattern table.
export proc generate_date_range_patterns(cldr_dir: Path, output: Path) -> Result[Unit, Error] {
  var rows: Map[Str] = {}
  for path in walk_files(cldr_dir / "cldr-dates-full" / "main")? {
    if path.name() != "ca-gregorian.json" {
      continue
    }
    let doc = read_map(path)?
    let main = common.field_map(doc, "main")
    for locale_entry in main {
      let locale = locale_entry.key
      let data = match locale_entry.value {
        object is Map[Any] => object
        else => {
          var empty: Map[Any] = {}
          empty
        }
      }
      let calendars = common.field_map(common.field_map(data, "dates"), "calendars")
      let gregorian = common.field_map(calendars, "gregorian")
      let formats = common.field_map(gregorian, "dateTimeFormats")
      let interval = common.field_map(formats, "intervalFormats")
      if "intervalFormatFallback" in interval {
        let pattern = common.field_text(interval, "intervalFormatFallback")
        if count_text(pattern, "{0}") != 1 or count_text(pattern, "{1}") != 1 {
          fail f"invalid date range pattern for {locale}"
        }
        rows = rows.set(locale, pattern)
      }
    }
  }
  var text = "const DATE_RANGE_PATTERNS: &[(&str, &str)] = &[\n"
  for locale in common.sorted_strings(rows.keys()) {
    text += "    (" + json_quote(locale)? + ", " + json_quote_utf8(rows.get(locale) ?? "")? + "),\n"
  }
  text += "];\n"
  output.parent().mkdir(parents: true)?
  output.write(text)?
  Ok(())
}

## Generate the BCP 47 keyword alias table.
export proc generate_locale_aliases(cldr_dir: Path, output: Path) -> Result[Unit, Error] {
  var aliases: Map[Str] = {}
  for path in walk_files(cldr_dir / "cldr-bcp47" / "bcp47")? {
    if !path.name().ends_with(".json") {
      continue
    }
    let doc = read_map(path)?
    let keyword = common.field_map(doc, "keyword")
    for extension_entry in keyword {
      let extension = extension_entry.key
      let keys = match extension_entry.value {
        object is Map[Any] => object
        else => { continue }
      }
      for key_entry in keys {
        let key = key_entry.key
        if key.starts_with("_") {
          continue
        }
        let values = match key_entry.value {
          object is Map[Any] => object
          else => { continue }
        }
        for value_entry in values {
          let value = value_entry.key
          if value.starts_with("_") {
            continue
          }
          let data = match value_entry.value {
            object is Map[Any] => object
            else => { continue }
          }
          let preferred = common.field_text(data, "_preferred", value)
          var candidates: List[Str] = [value]
          candidates += common.field_text(data, "_alias").lower().fields()
          for alias in candidates {
            if alias != preferred and rx"^[a-z0-9]{3,8}(-[a-z0-9]{3,8})*$".matches(alias) {
              let full_key = f"{extension}\u{1}{key}\u{1}{alias}"
              aliases = aliases.set(full_key, f"{extension}\u{1}{key}\u{1}{alias}\u{1}{preferred}")
            }
          }
        }
      }
    }
  }
  var text = "const KEYWORD_ALIASES: &[((&str, &str, &str), &str)] = &[\n"
  for full_key in common.sorted_strings(aliases.keys()) {
    let parts = (aliases.get(full_key) ?? "").split(separator: "\u{1}")
    if parts.len() < 4 { continue }
    text += "    ((\"" + parts[0] + "\", \"" + parts[1] + "\", \"" + parts[2] + "\"), \"" + parts[3] + "\"),\n"
  }
  text += "];\n"
  output.parent().mkdir(parents: true)?
  output.write(text)?
  Ok(())
}

# ---- Producer workspace ----

proc crate_inputs(lockfile: Path) -> Result[List[locks.Input], Error] {
  let text = read_text(lockfile)?
  let decoded = match toml.decode(text) {
    Ok(value) => value
    Err(failure) => { fail f"cannot decode {lockfile}: {failure.message}" }
  }
  let cargo_lock = decoded.require(Map[Any])?
  let packages = common.field_list(cargo_lock, "package")
  if packages.len() == 0 {
    fail f"missing packages in {lockfile}"
  }
  var crates: List[locks.Input] = []
  for item in packages {
    let package = match item {
      object is Map[Any] => object
      else => { fail f"invalid package in {lockfile}" }
    }
    if !("source" in package) {
      continue
    }
    let source = common.field_text(package, "source")
    let name_value = common.field(package, "name")
    let version_value = common.field(package, "version")
    let checksum_value = common.field(package, "checksum")
    var valid = source == CRATES_IO
    var name = ""
    var version = ""
    var checksum = ""
    if name_value is Str {
      name = name_value
      if !rx"^[A-Za-z0-9_-]+$".matches(name) { valid = false }
    } else {
      valid = false
    }
    if version_value is Str {
      version = version_value
      if !rx"^[0-9][A-Za-z0-9.+-]*$".matches(version) { valid = false }
    } else {
      valid = false
    }
    if checksum_value is Str {
      checksum = checksum_value
      if !hashing.is_sha256(checksum) { valid = false }
    } else {
      valid = false
    }
    if !valid {
      fail f"unsupported registry package in {lockfile}: {json.encode(package) ?? "?"}"
    }
    var extra: Map[Any] = {}
    crates += [locks.Input(
      name:, version:, sha256: checksum,
      urls: [f"https://static.crates.io/crates/{name}/{name}-{version}.crate"],
      size: null, role: null, target: null, license: null, purpose: null, extra:,
    )]
  }
  Ok(crates)
}

proc locked_files(root: Path) -> Result[IcuInputs, Error] {
  let cache = root / "build" / "cache" / "icu4x"
  let sources = locks.load_sources(root / "sources.lock.json")?
  let ucd = locks.find_input(sources, UCD)?
  let export_entry = locks.find_input(sources, ICU_EXPORT)?
  let cldr = locks.find_input(sources, CLDR)?
  let tzdb = locks.find_input(sources, TZDB)?
  let crates = crate_inputs(root / WORKSPACE / "Cargo.lock")?
  var crate_files: List[LockedInput] = []
  for crate in crates {
    crate_files += [LockedInput(entry: crate, path: cache / f"{crate.sha256}.crate")]
  }
  Ok(IcuInputs(
    ucd: LockedInput(entry: ucd, path: cache / f"ucd-{ucd.sha256}.zip"),
    export: LockedInput(entry: export_entry, path: cache / f"icuexport-{export_entry.sha256}.zip"),
    cldr: LockedInput(entry: cldr, path: cache / f"cldr-{cldr.sha256}.zip"),
    tzdb: LockedInput(entry: tzdb, path: cache / f"tzdb-{tzdb.sha256}.tar.gz"),
    crates: crate_files,
  ))
}

## Fetch every locked ICU4X input into the cache.
export proc fetch(root: Path) -> Result[List[Path], Error] {
  let locked = locked_files(root)?
  var entries: List[LockedInput] = [locked.ucd, locked.export, locked.cldr, locked.tzdb]
  entries += locked.crates
  var paths: List[Path] = []
  for item in entries {
    let cached = locks.fetch_input(item.entry, item.path)?
    paths += [cached]
  }
  Ok(paths)
}

proc vendor_crates(root: Path, crates: List[LockedInput], vendor: Path) -> Result[Unit, Error] {
  for crate in crates {
    common.safe_extract_archive(crate.path, vendor)?
    let crate_root = vendor / f"{crate.entry.name}-{crate.entry.version}"
    var patches: List[Str] = []
    if crate.entry.name == "icu_collator" {
      patches = ["icu4x-collator-wtf16.patch"]
    } else if crate.entry.name == "icu_plurals" {
      patches = ["icu4x-plural-operands.patch", "icu4x-relative-category.patch"]
    } else if crate.entry.name == "icu_provider_source" {
      patches = ["icu4x-list-stock-patterns.patch", "icu4x-plural-ranges.patch"]
    }
    for patch in patches {
      let environment = common.current_environment()?
      let vendor_resolved = vendor.resolve()?
      let with_ceiling = common.environment_set(environment, "GIT_CEILING_DIRECTORIES", vendor_resolved.display())
      let argv = ["git", "apply", "--whitespace=nowarn", (root / "patches" / "node" / patch).display()]
      let result = match common.run_capture(argv, cwd: crate_root, env_map: with_ceiling, timeout_ms: 60000) {
        Ok(value) => value
        Err(_) => { fail f"applying {patch} timed out" }
      }
      if result.code != 0 {
        fail f"{patch} failed: {result.stderr}"
      }
    }
    var files: Map[Any] = {}
    for file in walk_files(crate_root)? {
      let relative = file.relative_to(crate_root).display()
      files = files.set(relative, hashing.sha256_file(file)?)
    }
    var checksum: Map[Any] = {}
    checksum = checksum.set("package", crate.entry.sha256)
    checksum = checksum.set("files", files)
    common.write_json_sorted(crate_root / ".cargo-checksum.json", checksum)?
  }
  Ok(())
}

proc cargo_command(
  root: Path, work: Path, package: Str, jobs: Int, channel: Str, triple: Str?,
) -> Result[List[Str], Error] {
  let vendor_setting = json.encode((work / VENDOR).display(), ensure_ascii: false)?
  var command = [
    "rustup", "run", channel, "cargo", "build", "--frozen", "--release", "--jobs", f"{jobs}",
    "--manifest-path", (root / WORKSPACE / "Cargo.toml").display(),
    "--target-dir", (work / "target").display(),
    "--config", "source.crates-io.replace-with=\"icu4x-vendor\"",
    "--config", f"source.icu4x-vendor.directory={vendor_setting}",
  ]
  if let target = triple {
    command += ["--target", target]
  }
  command += ["-p", package]
  Ok(command)
}

proc run_cargo(
  root: Path, work: Path, package: Str, jobs: Int, channel: Str, triple: Str?,
  environment: Map[Bytes],
) -> Result[Unit, Error] {
  let command = cargo_command(root, work, package, jobs, channel, triple)?
  let code = match common.run_inherited(command, env_map: environment) {
    Ok(value) => value
    Err(failure) => { fail f"cargo build failed for {package}: {failure.message}" }
  }
  if code != 0 {
    fail f"cargo build failed for {package}"
  }
  Ok(())
}

## Build and publish the ICU4X producer outputs for one target.
export proc build(root: Path, triple: Str, jobs: Int) -> Result[Path, Error] {
  if jobs < 1 {
    fail "jobs must be positive"
  }
  let target = targets_lib.target_for_triple(triple)?
  let resolved = root.resolve()?
  let locked = locked_files(resolved)?
  var inputs: List[LockedInput] = [locked.ucd, locked.export, locked.cldr, locked.tzdb]
  inputs += locked.crates
  for item in inputs {
    match locks.verify_file(item.path, item.entry) {
      Ok(_) => {}
      Err(failure) => { fail f"{failure.message}; run fetch --icu4x first" }
    }
  }
  let channel = toolchain_lib.rust_channel(toolchain_lib.load_bootstrap_lock(resolved / "bootstrap.lock.json")?)?
  let dest = resolved / "build" / triple / "icu4x"
  dest.mkdir(parents: true)?
  let work = common.mkdtemp("build-", dest)?
  defer work.remove(missing_ok: true)
  vendor_crates(resolved, locked.crates, work / VENDOR)?
  let rscd = work / "rscd"
  let data = work / "data"
  let zones = work / "tzdb"
  let export_tree = work / "export"
  let cldr_tree = work / "cldr"
  common.safe_extract_archive(locked.tzdb.path, zones)?
  extract_zip(locked.ucd.path, rscd / "ucd")?
  extract_zip(locked.export.path, export_tree)?
  extract_zip(locked.cldr.path, cldr_tree)?
  var environment = common.current_environment()?
  environment = common.environment_set(environment, "CARGO_HOME", (work / "cargo-home").display())
  environment = common.environment_set(environment, "CARGO_NET_OFFLINE", "true")
  environment = common.environment_set(environment, "RUSTC_WRAPPER", "kache")
  environment = common.environment_set(environment, "RUSTC_WORKSPACE_WRAPPER", "")
  let rustflags = f"--remap-path-prefix={resolved.display()}=/node-build\u{1f}--remap-path-prefix={work.display()}=/icu4x-build"
  environment = common.environment_set(environment, "CARGO_ENCODED_RUSTFLAGS", rustflags)
  environment = common.environment_set(environment, "NODE_ICU4X_DATA", data.display())
  run_cargo(resolved, work, "node-icu4x-generator", jobs, channel, null, environment)?
  let generator = work / "target" / "release" / "node-icu4x-generator"
  let generator_argv = [
    generator.display(), rscd.display(), locked.export.path.display(),
    locked.cldr.path.display(), zones.display(), data.display(),
  ]
  let code = match common.run_inherited(generator_argv, env_map: environment) {
    Ok(value) => value
    Err(failure) => { fail f"node-icu4x-generator failed: {failure.message}" }
  }
  if code != 0 {
    fail "node-icu4x-generator failed"
  }
  data.mkdir(parents: true)?
  generate_regexp_data(rscd / "ucd", export_tree, data / PROPERTY_HEADER)?
  generate_currency_digits(cldr_tree, data / "currency_digits.rs")?
  generate_numbering_digits(cldr_tree, data / "numbering_digits.rs")?
  generate_number_affixes(cldr_tree, data / "number_affixes.rs")?
  generate_number_format_data(cldr_tree, data / "number_format_data.rs")?
  generate_date_range_patterns(cldr_tree, data / "date_range_patterns.rs")?
  generate_locale_aliases(cldr_tree, data / "locale_aliases.rs")?
  generate_display_fields(cldr_tree, data / "display_fields.rs")?
  generate_display_locale_names(cldr_tree, data / "display_locale_names.rs")?
  generate_collation_keywords(export_tree, cldr_tree, data / "node-collation-keywords.h")?
  generate_locale_metadata(cldr_tree, data / "node-locale-metadata.h")?
  if target.is_linux {
    let updated = common.environment_text(environment, "CARGO_ENCODED_RUSTFLAGS") + "\u{1f}-Clink-arg=-fuse-ld=mold"
    environment = common.environment_set(environment, "CARGO_ENCODED_RUSTFLAGS", updated)
  } else {
    environment = common.environment_set(environment, "MACOSX_DEPLOYMENT_TARGET", target.deployment_target)
  }
  run_cargo(resolved, work, "node-icu4x", jobs, channel, triple, environment)?
  let library = dest / "libnode_icu4x.a"
  for child in fs.children(data)?.collect() {
    if child.kind == "file" {
      child.path.rename(to: dest / child.name, overwrite: true)?
    }
  }
  let built = work / "target" / triple / "release" / "libnode_icu4x.a"
  built.rename(to: library, overwrite: true)?
  Ok(library)
}


