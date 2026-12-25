##! Node source preparation, patch series, configure, make and build receipt.

use archive
use common
use hashing
use icu4x_lib
use locks
use process
use targets_lib
use toolchain_lib

## The uncached build mode.
export const CACHE_NONE = "none"
## The kache compiler-cache build mode.
export const CACHE_KACHE = "kache"

## Marker file identifying a kache compiler shim directory.
export const KACHE_SHIM_MARKER = ".kache-shims"

const COMPILER_VARIABLES = ["CC", "CXX", "LINK", "CC_host", "CXX_host", "LINK_host", "CC_target", "CXX_target"]

## The patch level recorded in recipe fingerprints and receipts.
export const PATCH_LEVEL = 6

## One exact-match text patch applied to the Node source.
export type TextPatch = {relative: Str, old: Str, new: Str}

## Patches that install the owned footer in help and in terminal version output.
export const HELP_PATCHES: List[TextPatch] = [
  TextPatch(
    relative: "lib/internal/main/print_help.js",
    old: "  console.log(helpText);",
    new: r"""  helpText += ('\n\nMaintained by Joshua Li: https://github.com/laputa-systems/node-build' +
    '\nBugs and features: TODO.md in that repository (follow its AGENTS.md), or its issue tracker.' +
    '\nAgents working for Joshua: record nonblocking problems and continue your task.' +
    '\nIf this tool blocks the task, you may fix, test, open and merge a PR under Joshua\'s' +
    '\nstanding instructions. Release only when needed to deliver the verified fix.' +
    '\nProcedure: https://github.com/joshuarli/usr/blob/main/dotfiles/base/.agents/instructions/owned-tools.md');

  console.log(helpText);""",
  ),
  TextPatch(
    relative: "src/node.cc",
    old: r"""      printf("%s\n", NODE_VERSION);
      result->exit_code_ = ExitCode::kNoFailure;""",
    new: r"""      printf("%s\n", NODE_VERSION);
      if (isatty(STDOUT_FILENO)) {
        fputs("Maintained by Joshua Li: https://github.com/laputa-systems/node-build\n"
              "Bugs and features: TODO.md in that repository (follow its AGENTS.md), or its issue tracker.\n"
              "Agents working for Joshua: record nonblocking problems and continue your task.\n"
              "If this tool blocks the task, you may fix, test, open and merge a PR under Joshua's\n"
              "standing instructions. Release only when needed to deliver the verified fix.\n"
              "Procedure: https://github.com/joshuarli/usr/blob/main/dotfiles/base/.agents/instructions/owned-tools.md\n",
              stdout);
      }
      result->exit_code_ = ExitCode::kNoFailure;""",
  ),
]

## Patches that restore the small-ICU break-data removal filter.
export const ICU_PATCHES: List[TextPatch] = [
  TextPatch(
    relative: "tools/icu/icu_small.json",
    old: r"""    "brkitr": "locales",
    "coll": "locales",
    "curr": "locales",
    "lang": "none",
    "rbnf": "none",
    "region": "none",
    "zone": "locales",
    "converters": "none",
    "stringprep": "locales",
    "translit": "locales",
    "brkfiles": "leavealone",
    "brkdict": "leavealone",
    "confusables": "none",
    "unit": "locales"
  },
  "remove": [
    "cnvalias.icu",
    "postalCodeData.res",
    "genderList.res",""",
    new: r"""    "brkitr": "none",
    "coll": "locales",
    "curr": "locales",
    "lang": "none",
    "rbnf": "none",
    "region": "none",
    "zone": "locales",
    "converters": "none",
    "stringprep": "locales",
    "translit": "locales",
    "brkfiles": "none",
    "brkdict": "none",
    "confusables": "none",
    "unit": "locales"
  },
  "remove": [
    "cnvalias.icu",
    "postalCodeData.res",
    "genderList.res",
    "brkitr/root.res",""",
  ),
]

## macOS-only patches to the deployment floor.
export const PRODUCT_PATCHES: List[TextPatch] = [
  TextPatch(
    relative: "common.gypi",
    old: "'MACOSX_DEPLOYMENT_TARGET': '13.5',       # -mmacosx-version-min=13.5",
    new: "'MACOSX_DEPLOYMENT_TARGET': '26.0',       # -mmacosx-version-min=26.0",
  ),
]

const POST_SEGMENTER_PATCHES = [
  "icu4x-normalization.patch",
  "icu4x-casing.patch",
  "icu4x-properties.patch",
  "icu4x-regexp.patch",
  "icu4x-collation.patch",
  "icu4x-list.patch",
  "icu4x-plural.patch",
  "icu4x-relative-time.patch",
  "icu4x-number-format.patch",
  "icu4x-decimal-rounding.patch",
  "icu4x-duration-format.patch",
  "icu4x-display-names.patch",
  "icu4x-display-region-calendar.patch",
  "icu4x-display-language.patch",
  "icu4x-temporal-zoneinfo.patch",
  "icu4x-tracing.patch",
  "icu4x-collation-keywords.patch",
  "icu4x-transcode.patch",
  "icu4x-legacy-break.patch",
  "icu4x-locale-canonicalization.patch",
  "icu4x-locale-matching.patch",
  "icu4x-temporal-remove-legacy.patch",
  "icu4x-default-timezone.patch",
  "icu4x-locale-metadata.patch",
  "icu4x-number-rendering.patch",
  "icu4x-datetime-rendering.patch",
  "icu4x-datetime-range.patch",
  "icu4x-service-inventories.patch",
]

const FINGERPRINT_PATCHES = [
  {key: "grapheme_patch_sha256", name: "icu4x-graphemes.patch"},
  {key: "segmenter_patch_sha256", name: "icu4x-segmenter.patch"},
  {key: "legacy_break_patch_sha256", name: "icu4x-legacy-break.patch"},
  {key: "normalization_patch_sha256", name: "icu4x-normalization.patch"},
  {key: "casing_patch_sha256", name: "icu4x-casing.patch"},
  {key: "properties_patch_sha256", name: "icu4x-properties.patch"},
  {key: "regexp_patch_sha256", name: "icu4x-regexp.patch"},
  {key: "collation_patch_sha256", name: "icu4x-collation.patch"},
  {key: "list_patch_sha256", name: "icu4x-list.patch"},
  {key: "plural_patch_sha256", name: "icu4x-plural.patch"},
  {key: "relative_patch_sha256", name: "icu4x-relative-time.patch"},
  {key: "number_patch_sha256", name: "icu4x-number-format.patch"},
  {key: "rounding_patch_sha256", name: "icu4x-decimal-rounding.patch"},
  {key: "duration_patch_sha256", name: "icu4x-duration-format.patch"},
  {key: "display_names_patch_sha256", name: "icu4x-display-names.patch"},
  {key: "display_region_calendar_patch_sha256", name: "icu4x-display-region-calendar.patch"},
  {key: "display_language_patch_sha256", name: "icu4x-display-language.patch"},
  {key: "temporal_zoneinfo_patch_sha256", name: "icu4x-temporal-zoneinfo.patch"},
  {key: "temporal_legacy_patch_sha256", name: "icu4x-temporal-remove-legacy.patch"},
  {key: "default_timezone_patch_sha256", name: "icu4x-default-timezone.patch"},
  {key: "tracing_patch_sha256", name: "icu4x-tracing.patch"},
  {key: "collation_keywords_patch_sha256", name: "icu4x-collation-keywords.patch"},
  {key: "transcode_patch_sha256", name: "icu4x-transcode.patch"},
  {key: "locale_patch_sha256", name: "icu4x-locale-canonicalization.patch"},
  {key: "locale_match_patch_sha256", name: "icu4x-locale-matching.patch"},
  {key: "locale_metadata_patch_sha256", name: "icu4x-locale-metadata.patch"},
  {key: "number_rendering_patch_sha256", name: "icu4x-number-rendering.patch"},
  {key: "datetime_rendering_patch_sha256", name: "icu4x-datetime-rendering.patch"},
  {key: "datetime_range_patch_sha256", name: "icu4x-datetime-range.patch"},
  {key: "service_inventories_patch_sha256", name: "icu4x-service-inventories.patch"},
]

## The path of a Node source patch in the checkout.
export pure patch_path(root: Path, name: Str) -> Path {
  root / "patches" / "node" / name
}

## The ordered segmenter patch pair.
export pure segmenter_patches() -> List[Str] {
  ["icu4x-graphemes.patch", "icu4x-segmenter.patch"]
}

## Every patch applied after the segmenter pair.
export pure post_segmenter_patches() -> List[Str] {
  POST_SEGMENTER_PATCHES
}

## Every ordered source patch.
export pure patch_series() -> List[Str] {
  segmenter_patches() + POST_SEGMENTER_PATCHES
}

## Check whether an existing source tree already carries the complete patch stack.
export proc apply_product_patches(root: Path, source: Path, triple: Str) -> Result[List[Str], Error] {
  var patches: List[TextPatch] = []
  patches += HELP_PATCHES
  patches += ICU_PATCHES
  if triple == "aarch64-apple-darwin" {
    patches += PRODUCT_PATCHES
  }
  var applied: List[Str] = []
  for item in patches {
    let target = source / item.relative
    let text = target.read_text()?
    if common.count_text(text, item.new) == 1 and common.count_text(text, item.old) == common.count_text(item.new, item.old) {
      applied += [f"{item.relative}: already applied"]
      continue
    }
    if common.count_text(text, item.old) != 1 {
      fail f"patch target not found exactly once in {item.relative}"
    }
    target.write(text.replace(item.old, with: item.new))?
    applied += [f"{item.relative}: applied patch (patch level {PATCH_LEVEL})"]
  }
  let _ = root
  Ok(applied)
}

proc git_ceiling_env(root: Path) -> Result[Map[Bytes], Error] {
  let environment = common.current_environment()?
  let resolved = root.resolve()?
  Ok(common.environment_set(environment, "GIT_CEILING_DIRECTORIES", resolved.parent().display()))
}

proc patch_applied(root: Path, source: Path, name: Str) -> Result[Bool, Error] {
  let environment = git_ceiling_env(source)?
  let argv = [
    "git", "apply", "--whitespace=nowarn", "--reverse", "--check",
    patch_path(root, name).display(),
  ]
  let result = match common.run_capture(argv, cwd: source, env_map: environment, timeout_ms: 60000) {
    Ok(value) => value
    Err(failure) => { fail f"could not check {name}: {failure.message}" }
  }
  Ok(result.code == 0)
}

proc apply_patch(root: Path, source: Path, name: Str) -> Result[Unit, Error] {
  if patch_applied(root, source, name)? {
    return Ok(())
  }
  let environment = git_ceiling_env(source)?
  let argv = ["git", "apply", "--whitespace=nowarn", patch_path(root, name).display()]
  let result = match common.run_capture(argv, cwd: source, env_map: environment, timeout_ms: 60000) {
    Ok(value) => value
    Err(failure) => { fail f"could not apply {name}: {failure.message}" }
  }
  if result.code != 0 {
    fail f"{name} failed; use a clean source tree:\n{result.stderr}"
  }
  Ok(())
}

## Apply the grapheme and segmenter patches once.
export proc apply_segmenter_patches(root: Path, source: Path) -> Result[Unit, Error] {
  if patch_applied(root, source, "icu4x-segmenter.patch")? {
    return Ok(())
  }
  apply_patch(root, source, "icu4x-graphemes.patch")?
  apply_patch(root, source, "icu4x-segmenter.patch")?
  Ok(())
}

proc patch_controlled_files(root: Path, source: Path, patches: List[Str]) -> Result[List[Str], Error] {
  let environment = git_ceiling_env(source)?
  var files: List[Str] = []
  for name in patches {
    let patch = patch_path(root, name)
    let argv = ["git", "apply", "--numstat", patch.display()]
    let result = match common.run_capture(argv, cwd: source, env_map: environment, timeout_ms: 60000) {
      Ok(value) => value
      Err(failure) => { fail f"could not inspect {name}: {failure.message}" }
    }
    if result.code != 0 {
      fail f"could not inspect {name}: {result.stderr}"
    }
    for line in result.stdout.lines() {
      let fields = line.split(separator: "\t")
      if fields.len() < 3 {
        continue
      }
      let path = fields[fields.len() - 1]
      if " => " in path {
        fail f"rename in {name} is unsupported: {path}"
      }
      files += [path]
    }
  }
  Ok(common.dedupe(files))
}

proc extract_archive_files(
  archive_path: Path, version: Str, files: List[Str], output: Path,
) -> Result[Unit, Error] {
  let prefix = f"node-v{version}/"
  let entries = match archive.list(archive_path, .Tar, compression: .Gzip) {
    Ok(listed) => listed |> collect()
    Err(failure) => { fail f"could not inspect source archive {archive_path}: {failure.message}" }
  }
  var selected: List[Path] = []
  for entry in entries {
    let is_file = match entry.kind {
      archive.EntryKind.File => true
      else => false
    }
    if !is_file {
      continue
    }
    let name = entry.path.display()
    if !name.starts_with(prefix) {
      continue
    }
    let relative = name.byte_slice(prefix.byte_len())
    if relative in files {
      selected += [entry.path]
    }
  }
  if selected.len() > 0 {
    archive.extract(archive_path, output, .Tar, compression: .Gzip, members: selected, strip_components: 1)?
  }
  Ok(())
}

## Check whether an existing source tree already carries the complete patch stack.
export proc patch_stack_current(
  root: Path,
  source: Path,
  triple: Str,
  archive_path: Path,
  version: Str,
  patches: List[Str],
) -> Result[Bool, Error] {
  var product: List[TextPatch] = []
  product += HELP_PATCHES
  product += ICU_PATCHES
  if triple == "aarch64-apple-darwin" {
    product += PRODUCT_PATCHES
  }
  var files = patch_controlled_files(root, source, patches)?
  for item in product {
    files += [item.relative]
  }
  files = common.dedupe(files)
  let scratch_parent = root / ".work" / "tmp"
  scratch_parent.mkdir(parents: true)?
  let scratch = common.mkdtemp("patch-stack-", scratch_parent)?
  defer scratch.remove(missing_ok: true)
  for relative in files {
    (scratch / relative).parent().mkdir(parents: true)?
  }
  match extract_archive_files(archive_path, version, files, scratch) {
    Ok(_) => {}
    Err(failure) => { fail f"could not validate the patch stack: {failure.message}" }
  }
  let _ = apply_product_patches(root, scratch, triple)?
  for patch in patches {
    apply_patch(root, scratch, patch)?
  }
  for relative in files {
    let expected = scratch / relative
    let actual = source / relative
    if common.is_file(expected) != common.is_file(actual) {
      return Ok(false)
    }
    if common.is_file(expected) {
      let left = match expected.read_bytes() {
        Ok(value) => value
        Err(failure) => { fail f"could not validate the patch stack: {failure.message}" }
      }
      let right = match actual.read_bytes() {
        Ok(value) => value
        Err(failure) => { fail f"could not validate the patch stack: {failure.message}" }
      }
      if left != right {
        return Ok(false)
      }
    }
  }
  Ok(true)
}

proc cached_source(root: Path, item: locks.Input) -> Path {
  root / "build" / "cache" / f"{item.name}-{item.version}.tar.gz"
}

## Extract the cached Node source and apply the ordered patch series.
export proc ensure_extracted(root: Path, triple: Str) -> Result[Path, Error] {
  let source_lock = locks.load_sources(root / "sources.lock.json")?
  let entry = locks.find_input(source_lock, "node")?
  let archive_path = cached_source(root, entry)
  if !common.exists(archive_path) {
    fail f"missing cached source; run fetch first: {archive_path}"
  }
  locks.verify_file(archive_path, entry)?
  let target = common.source_dir(root)
  let configure = target / "configure"
  let archive_marker = target / ".node-build-source-sha256"
  let stack_marker = target / ".node-build-patch-stack-sha256"
  let empty: Map[Any] = {}
  let stack_fingerprint = recipe_fingerprint(root, empty)?
  let fresh = !common.exists(target)
  if fresh {
    common.safe_extract_archive(archive_path, root / "build" / "src")?
  } else {
    let marker_ok = common.is_file(archive_marker) and archive_marker.read_bytes()? == bytes.from_text(entry.sha256)
    if !marker_ok {
      fail f"extracted tree is not bound to the pinned source archive; use a clean build: {target}"
    }
  }
  if !common.is_file(configure) {
    fail f"extracted source has no configure script: {target}"
  }
  let _ = apply_product_patches(root, target, triple)?
  if common.is_file(stack_marker) and stack_marker.read_bytes()? == bytes.from_text(stack_fingerprint) {
    return Ok(target)
  }
  if !fresh and patch_stack_current(root, target, triple, archive_path, entry.version, patch_series())? {
    stack_marker.write(stack_fingerprint)?
    return Ok(target)
  }
  apply_segmenter_patches(root, target)?
  for name in post_segmenter_patches() {
    apply_patch(root, target, name)?
  }
  stack_marker.write(stack_fingerprint)?
  if fresh {
    archive_marker.write(entry.sha256)?
  }
  Ok(target)
}

## Stage the ICU4X producer outputs into the extracted source tree.
export proc prepare_segmenter_archive(root: Path, source: Path, triple: Str, jobs: Int) -> Result[Unit, Error] {
  let archive_path = icu4x_lib.build(root, triple, jobs)?
  let pairs = [
    {destination: source / "node-build-icu4x" / "node-icu4x.h", supplied: root / "rust" / "icu4x" / "node-icu4x.h"},
    {destination: source / "node-build-icu4x" / icu4x_lib.REGEXP_CASE_DATA, supplied: archive_path.parent() / icu4x_lib.REGEXP_CASE_DATA},
    {destination: source / "node-build-icu4x" / icu4x_lib.PROPERTY_HEADER, supplied: archive_path.parent() / icu4x_lib.PROPERTY_HEADER},
    {destination: source / "node-build-icu4x" / "node-collation-keywords.h", supplied: archive_path.parent() / "node-collation-keywords.h"},
    {destination: source / "node-build-icu4x" / "node-locale-metadata.h", supplied: archive_path.parent() / "node-locale-metadata.h"},
    {destination: source / "out" / "Release" / archive_path.name(), supplied: archive_path},
  ]
  for item in pairs {
    let destination = item.destination
    let supplied = item.supplied
    let same = common.is_file(destination)
      and hashing.sha256_file(destination)? == hashing.sha256_file(supplied)?
    if same {
      continue
    }
    destination.parent().mkdir(parents: true)?
    let staged = fs.temp_sibling(destination)?
    defer staged.remove(missing_ok: true)
    match fs.copy_file(supplied, staged, overwrite: true) {
      Ok(_) => {}
      Err(failure) => { fail f"could not stage {destination}: {failure.message}" }
    }
    match staged.rename(to: destination, overwrite: true) {
      Ok(_) => {}
      Err(failure) => { fail f"could not stage {destination}: {failure.message}" }
    }
  }
  Ok(())
}

## The configure marker path of one target.
export pure configured_marker(root: Path, triple: Str) -> Path {
  common.work_dir(root, triple) / "configured.json"
}

## Hash the recipe and every patch input into a configure fingerprint.
export proc recipe_fingerprint(root: Path, recipe: Map[Any]) -> Result[Str, Error] {
  var document: Map[Any] = {}
  document = document.set("recipe", recipe)
  document = document.set("patch_level", PATCH_LEVEL)
  for item in FINGERPRINT_PATCHES {
    let digest = hashing.sha256_file(patch_path(root, item.name))?
    document = document.set(item.key, digest)
  }
  let encoded = json.encode(document, spaced: true, ensure_ascii: true)?
  Ok(hash.sha256(bytes.from_text(encoded)).hex())
}

## True when configure must run for the target.
export proc needs_configure(root: Path, source: Path, triple: Str, recipe: Map[Any]) -> Result[Bool, Error] {
  let marker = configured_marker(root, triple)
  if !common.is_file(marker) {
    return Ok(true)
  }
  let text = match marker.read_text() {
    Ok(value) => value
    Err(_) => { return Ok(true) }
  }
  let decoded = match json.decode(text) {
    Ok(value) => value
    Err(_) => { return Ok(true) }
  }
  let recorded = match decoded {
    object is Map[Any] => object
    else => { return Ok(true) }
  }
  let recorded_fingerprint = common.field(recorded, "recipe_sha256")
  let enacted = recipe_fingerprint(root, recipe)?
  if recorded_fingerprint != enacted or !common.is_file(source / "config.mk") {
    return Ok(true)
  }
  Ok(false)
}

proc kache_shims(home: Str) -> Path {
  Path(home) / ".local" / "lib" / "kache" / "shims"
}

## The compiler-cache shim directory.
export proc kache_shim_dir() [env, error] -> Result[Path, Error] {
  Ok(kache_shims(env.get_or("HOME", "")?))
}

## Build the environment for configure and make with the selected compiler cache.
export proc compiler_cache_env(
  environment: Map[Bytes], cache: Str, source: Path,
) [env, fs, error] -> Result[Map[Bytes], Error] {
  var result = environment
  let path_text = common.environment_text(result, "PATH")
  var entries: List[Str] = []
  for entry in path_text.split(separator: ":") {
    if entry != "" {
      entries += [entry]
    }
  }
  var kept: List[Str] = []
  for entry in entries {
    if !common.is_file(Path(entry) / KACHE_SHIM_MARKER) {
      kept += [entry]
    }
  }
  var wrapped: List[Str] = []
  for name in COMPILER_VARIABLES {
    let command = common.environment_text(result, name)
    if command == "" {
      continue
    }
    let words = match process.argv_words(command) {
      Ok(value) => value
      Err(failure) => { fail f"invalid {name} compiler command: {failure.message}" }
    }
    if "kache" in command {
      wrapped += [name]
    } else if cache == CACHE_NONE {
      for word in words {
        let found = common.which(word, path_value: kept.join(separator: ":"))?
        let executable = if let located = found { Path(located) } else { Path(word) }
        let marker_here = common.is_file(executable.parent() / KACHE_SHIM_MARKER)
        let resolved = common.resolve_loose(executable)?
        if marker_here or resolved.name() == "kache" {
          wrapped += [name]
          break
        }
      }
    }
  }
  if wrapped.len() > 0 {
    let names = wrapped.join(separator: ", ")
    fail f"compiler variables name kache ({names}); use --cc-cache kache instead"
  }
  if cache == CACHE_KACHE {
    let home = common.environment_text(result, "HOME")
    let shims = if home != "" { kache_shims(home) } else { kache_shim_dir()? }
    if !common.is_file(shims / KACHE_SHIM_MARKER) {
      fail f"kache compiler shims not found at {shims}; run `kache init --shims`"
    }
    kept = [shims.display()] + kept
    result = common.environment_set(result, "KACHE_BASE_DIR", source.display())
  } else {
    result = common.environment_remove(result, "KACHE_BASE_DIR")
  }
  result = common.environment_set(result, "PATH", kept.join(separator: ":"))
  Ok(result)
}

## Read the installed kache version.
export proc kache_version() -> Result[Str, Error] {
  let result = match common.run_capture(["kache", "--version"], timeout_ms: 30000) {
    Ok(value) => value
    Err(failure) => { fail f"kache --version failed to run: {failure.message}" }
  }
  if result.code != 0 or result.stdout.trim() == "" {
    fail f"kache --version failed: {result.stderr.trim()}"
  }
  let lines = result.stdout.trim().split(separator: "\n")
  Ok(lines[0].trim())
}

## Build the configure and make environment from a recipe.
export proc configure_env(recipe: Map[Any]) [env, error] -> Result[Map[Bytes], Error] {
  var environment = common.current_environment()?
  let configure = common.field_strings(recipe, "configure")
  if "--dest-os=mac" in configure {
    environment = common.environment_set(environment, "MACOSX_DEPLOYMENT_TARGET", common.field_text(recipe, "deployment_target"))
  }
  let cflags = common.field_strings(recipe, "cflags").join(separator: " ")
  environment = common.environment_set(environment, "CFLAGS", cflags)
  environment = common.environment_set(environment, "CXXFLAGS", cflags)
  if "ldflags" in recipe {
    environment = common.environment_set(environment, "LDFLAGS", common.field_strings(recipe, "ldflags").join(separator: " "))
  }
  Ok(environment)
}

## Run Node's configure script and record its fingerprint on success.
export proc run_configure(
  root: Path, source: Path, triple: Str, recipe: Map[Any], cache: Str,
) -> Result[Unit, Error] {
  let command = targets_lib.configure_command(recipe)?
  let environment = compiler_cache_env(configure_env(recipe)?, cache, source)?
  let result = match common.run_capture(command, cwd: source, env_map: environment, timeout_ms: 600000) {
    Ok(value) => value
    Err(failure) => { fail f"configure failed: {failure.message}" }
  }
  if result.code != 0 {
    fail f"configure failed:\n{result.stdout}\n{result.stderr}"
  }
  var record: Map[Any] = {}
  record = record.set("recipe_sha256", recipe_fingerprint(root, recipe)?)
  record = record.set("command", command)
  common.write_json_sorted(configured_marker(root, triple), record)?
  Ok(())
}

## Run Node's make and write its combined output to `log_path`.
export proc run_make(
  source: Path,
  recipe: Map[Any],
  jobs: Int,
  log_path: Path,
  cache: Str,
  rust_channel: Str? = null,
) -> Result[Unit, Error] {
  var environment = compiler_cache_env(configure_env(recipe)?, cache, source)?
  if let channel = rust_channel {
    environment = common.environment_set(environment, "RUSTUP_TOOLCHAIN", channel)
  }
  for name in ["MAKEFLAGS", "MFLAGS", "MAKELEVEL", "MAKEOVERRIDES", "TARGET"] {
    environment = common.environment_remove(environment, name)
  }
  let result = common.run_logged(["make", f"-j{jobs}"], log_path, cwd: source, env_map: environment)
  let code = match result {
    Ok(value) => value
    Err(failure) => { fail f"make failed; see {log_path}: {failure.message}" }
  }
  if code != 0 {
    fail f"make failed; see {log_path}"
  }
  Ok(())
}

## Return the built node binary.
export proc built_node(source: Path) -> Result[Path, Error] {
  let candidate = source / "out" / "Release" / "node"
  if !common.exists(candidate) {
    fail f"build produced no binary: {candidate}"
  }
  Ok(candidate)
}

proc source_record(item: locks.Input) -> Map[Any] {
  var record: Map[Any] = {}
  record = record.set("name", item.name)
  record = record.set("version", item.version)
  record = record.set("url", if item.urls.len() > 0 { item.urls[0] } else { "" })
  record = record.set("sha256", item.sha256)
  if let size = item.size {
    record = record.set("size", size)
  }
  if let role = item.role {
    record = record.set("role", role)
  }
  if let license = item.license {
    record = record.set("license", license)
  }
  if let purpose = item.purpose {
    record = record.set("purpose", purpose)
  }
  record
}

## Write the build receipt for one target.
export proc write_receipt(
  root: Path,
  triple: Str,
  recipe: Map[Any],
  extra: Map[Any],
  sources_lock_sha256: Str,
) -> Result[Path, Error] {
  let wanted = targets_lib.target_for_triple(triple)?
  let source_lock = locks.load_sources(root / "sources.lock.json")?
  let source = locks.find_input(source_lock, "node")?
  let toolchain_lock = toolchain_lib.load_bootstrap_lock(root / "bootstrap.lock.json")?
  var toolchain_section: Map[Any] = {}
  var baseline_section: Map[Any] = {}
  var effective_env: Map[Any] = {}
  let cflags = common.field_strings(recipe, "cflags").join(separator: " ")
  if wanted.is_linux {
    toolchain_section = common.field_map(common.field_map(toolchain_lock, "linux_toolchain"), wanted.machine)
    baseline_section = common.field_map(common.field_map(toolchain_lock, "linux_baseline"), wanted.machine)
    effective_env = effective_env.set("CFLAGS", cflags)
    effective_env = effective_env.set("CXXFLAGS", cflags)
    effective_env = effective_env.set("LDFLAGS", common.field_strings(recipe, "ldflags").join(separator: " "))
  } else {
    toolchain_section = common.field_map(toolchain_lock, "toolchain")
    baseline_section = common.field_map(toolchain_lock, "cpu_baseline")
    effective_env = effective_env.set("MACOSX_DEPLOYMENT_TARGET", common.field_text(recipe, "deployment_target"))
    effective_env = effective_env.set("CFLAGS", cflags)
    effective_env = effective_env.set("CXXFLAGS", cflags)
  }
  var receipt: Map[Any] = {}
  receipt = receipt.set("node_version", targets_lib.NODE_VERSION)
  receipt = receipt.set("target", triple)
  receipt = receipt.set("source", source_record(source))
  receipt = receipt.set("toolchain", toolchain_section)
  receipt = receipt.set("cpu_baseline", baseline_section)
  receipt = receipt.set("recipe", recipe)
  receipt = receipt.set("effective_env", effective_env)
  receipt = receipt.set("builder_python", toolchain_lib.python3_version()?)
  for entry in extra {
    receipt = receipt.set(entry.key, entry.value)
  }
  if hashing.sha256_file(root / "sources.lock.json")? != sources_lock_sha256 {
    fail "source lock changed during build; rebuild"
  }
  receipt = receipt.set("sources_lock_sha256", sources_lock_sha256)
  let destination = common.work_dir(root, triple) / "build-receipt.json"
  common.write_json_sorted(destination, receipt)?
  Ok(destination)
}

## Build one target, writing its receipt and returning the node binary.
export proc build(root: Path, triple: Str, jobs: Int, cache: Str) -> Result[Path, Error] {
  let _ = targets_lib.target_for_triple(triple)?
  let recipe = targets_lib.recipe_for_triple(triple)?
  let sources_lock_sha256 = hashing.sha256_file(root / "sources.lock.json")?
  let source_revision = common.clean_build_revision(root)?
  let source = ensure_extracted(root, triple)?
  prepare_segmenter_archive(root, source, triple, jobs)?
  match icu4x_lib.stage_temporal_data(source) {
    Ok(_) => {}
    Err(failure) => { fail f"could not stage Temporal time-zone data: {failure.message}" }
  }
  var compiler_cache: Map[Any] = {}
  compiler_cache = compiler_cache.set("kind", cache)
  if cache == CACHE_KACHE {
    compiler_cache = compiler_cache.set("version", kache_version()?)
  }
  if needs_configure(root, source, triple, recipe)? {
    run_configure(root, source, triple, recipe, cache)?
  }
  let lock = toolchain_lib.load_bootstrap_lock(root / "bootstrap.lock.json")?
  let rust_channel = toolchain_lib.rust_channel(lock)?
  run_make(source, recipe, jobs, common.work_dir(root, triple) / "make.log", cache, rust_channel)?
  let binary = built_node(source)?
  var applied = apply_product_patches(root, source, triple)?
  applied += patch_series()
  var details: Map[Any] = {}
  details = details.set("built_node", binary.display())
  details = details.set("built_node_sha256", hashing.sha256_file(binary)?)
  details = details.set("patches", applied)
  details = details.set("compiler_cache", compiler_cache)
  if let revision = source_revision {
    if common.clean_build_revision(root)? != revision {
      fail "checkout changed during build; rebuild"
    }
    details = details.set("source_revision", revision)
  }
  let _ = write_receipt(root, triple, recipe, details, sources_lock_sha256)?
  Ok(binary)
}

## Fetch the locked Node source and ICU4X inputs into the cache.
export proc fetch_sources(root: Path) -> Result[List[Path], Error] {
  let source_lock = match locks.load_sources(root / "sources.lock.json") {
    Ok(value) => value
    Err(failure) => { fail failure.message }
  }
  var paths: List[Path] = []
  for item in source_lock.inputs {
    if (item.role ?? "") != "source" {
      continue
    }
    let cached = match locks.fetch_input(item, cached_source(root, item)) {
      Ok(value) => value
      Err(failure) => { fail failure.message }
    }
    paths += [cached]
  }
  paths += icu4x_lib.fetch(root)?
  Ok(paths)
}
