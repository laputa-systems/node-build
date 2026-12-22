##! Release assembly, record validation and checksum publication.

use common
use hashing
use release_assets
use targets_lib

proc field_equals(map: Map[Any], key: Str, expected: Str) -> Bool {
  match common.field(map, key) {
    value is Str => value == expected
    else => false
  }
}

## Read a JSON record that must be an object.
export proc load_record(path: Path, what: Str) -> Result[Map[Any], Error] {
  if !common.is_file(path) {
    fail f"missing {what}: {path} (run package/qualify first)"
  }
  let text = match path.read_text() {
    Ok(value) => value
    Err(failure) => { fail f"invalid {what}: {path}: {failure.message}" }
  }
  let decoded = match common.decode_json_text(text) {
    Ok(value) => value
    Err(failure) => { fail f"invalid {what}: {path}: {failure.message}" }
  }
  match decoded {
    object is Map[Any] => Ok(object)
    else => { fail f"invalid {what}: {path}: expected an object" }
  }
}

## True when a record section is a nonempty list of objects whose `ok` is true.
export pure all_checks_ok(entries: Any) -> Bool {
  match entries {
    items is List[Any] => {
      if items.len() == 0 {
        return false
      }
      for item in items {
        match item {
          entry is Map[Any] => match common.field(entry, "ok") {
            flag is Bool => if !flag { return false }
            else => { return false }
          }
          else => { return false }
        }
      }
      true
    }
    else => false
  }
}

## Validate one target's package, build and qualification records.
export proc validate_triple(
  root: Path, triple: Str, lock_sha256: Str, revision: Str,
) -> Result[Map[Any], Error] {
  let archive_name = targets_lib.archive_name(targets_lib.NODE_VERSION, triple)?
  let archive_path = root / "dist" / triple / archive_name
  if !common.is_file(archive_path) {
    fail f"missing packaged archive: {archive_path}"
  }
  let package_record = load_record(common.work_dir(root, triple) / "package-record.json", "package record")?
  let receipt_path = common.work_dir(root, triple) / "build-receipt.json"
  let build_receipt = load_record(receipt_path, "build receipt")?
  if !field_equals(build_receipt, "sources_lock_sha256", lock_sha256) {
    fail f"build receipt source lock missing or stale; rebuild: {triple}"
  }
  if !field_equals(build_receipt, "source_revision", revision) {
    fail f"build receipt checkout revision missing or stale; rebuild: {triple}"
  }
  let archive_sha256 = hashing.sha256_file(archive_path)?
  if !field_equals(package_record, "sha256", archive_sha256) {
    fail f"package record does not match packaged archive bytes; repackage: {triple}"
  }
  if !field_equals(package_record, "build_receipt_sha256", hashing.sha256_file(receipt_path)?) {
    fail f"package record does not match build receipt; repackage: {triple}"
  }
  let qualify_record = load_record(
    common.qualify_dir(root, triple) / "qualify-record.json", "qualify record",
  )?
  if !field_equals(qualify_record, "sha256", archive_sha256) {
    fail f"qualify record does not match packaged archive bytes: {triple}"
  }
  for section in ["product_checks", "smoke", "relocation"] {
    if !all_checks_ok(common.field(qualify_record, section)) {
      fail f"qualify section {section} is not all-ok: {triple}"
    }
  }
  let smoke_entries = common.field_list(qualify_record, "smoke")
  let smoke_count = smoke_entries.len()
  for field in ["smoke_passed", "smoke_total"] {
    let recorded = common.field(qualify_record, field)
    let matches = match recorded {
      number is Int => number == smoke_count
      else => false
    }
    if !matches {
      fail f"qualify smoke counts disagree with {field}: {triple}"
    }
  }
  if !all_checks_ok(common.field(package_record, "product_checks")) {
    fail f"package product checks are not all-ok: {triple}"
  }
  var validated: Map[Any] = {}
  validated = validated.set("archive", archive_path)
  validated = validated.set("package_record", package_record)
  validated = validated.set("build_receipt", build_receipt)
  validated = validated.set("qualify_record", qualify_record)
  Ok(validated)
}

## Stage one validated target's archive and manifest into `release_dir`.
export proc stage_triple(
  validated: Map[Any],
  triple: Str,
  release_dir: Path,
  revision: Str,
  lock_sha256: Str,
) -> Result[Unit, Error] {
  let archive_value = validated.get("archive") ?? null
  let archive_path = match archive_value {
    value is Path => value
    else => { fail f"missing validated archive for {triple}" }
  }
  let package_record = common.field_map(validated, "package_record")
  let build_receipt = common.field_map(validated, "build_receipt")
  let qualify_record = common.field_map(validated, "qualify_record")
  let archive_name = targets_lib.archive_name(targets_lib.NODE_VERSION, triple)?
  let release_archive = release_dir / archive_name
  let _ = fs.copy_file(archive_path, release_archive, overwrite: true)?
  let staged_sha256 = hashing.sha256_file(release_archive)?
  if !field_equals(package_record, "sha256", staged_sha256) {
    fail f"packaged archive changed during staging: {triple}"
  }
  var qualification: Map[Any] = {}
  qualification = qualification.set("product_checks", common.field(qualify_record, "product_checks"))
  qualification = qualification.set("smoke_passed", common.field(qualify_record, "smoke_passed"))
  qualification = qualification.set("smoke_total", common.field(qualify_record, "smoke_total"))
  qualification = qualification.set("relocation", common.field(qualify_record, "relocation"))
  var extra: Map[Any] = {}
  extra = extra.set("archive", release_archive.name())
  extra = extra.set("sha256", staged_sha256)
  extra = extra.set("size", fs.stat(release_archive, follow_symlinks: true)?.size)
  extra = extra.set("source", common.field_map(build_receipt, "source"))
  extra = extra.set("toolchain", common.field_map(build_receipt, "toolchain"))
  extra = extra.set("recipe", common.field_map(build_receipt, "recipe"))
  extra = extra.set("hardening", common.field_map(package_record, "hardening"))
  extra = extra.set("qualification", qualification)
  let manifest = release_assets.build_manifest(
    product: targets_lib.PRODUCT, version: targets_lib.NODE_VERSION, target: triple,
    source_revision: revision, sources_lock_sha256: lock_sha256, extra:,
  )?
  let _ = release_assets.write_manifest(release_dir, manifest)?
  Ok(())
}

## Validate every target and assemble the release directory.
export proc assemble_all(root: Path, triples: List[Str]) -> Result[Map[Any], Error] {
  for triple in triples {
    let _ = targets_lib.target_for_triple(triple)?
  }
  if triples.len() == 0 {
    fail "no targets to assemble"
  }
  let revision = common.git_revision(root)?
  if common.git_dirty(root)? {
    fail "refusing to assemble from a dirty checkout; commit first"
  }
  let lock_sha256 = hashing.sha256_file(root / "sources.lock.json")?
  var validated: Map[Any] = {}
  for triple in triples {
    validated = validated.set(triple, validate_triple(root, triple, lock_sha256, revision)?)
  }
  let final_dir = root / "dist" / targets_lib.RELEASE_DIRNAME
  if common.exists(final_dir) {
    fail f"refusing to overwrite existing release directory: {final_dir}"
  }
  let staging = common.mkdtemp("assembly-tmp-", root / "build")?
  defer staging.remove(missing_ok: true)
  for triple in triples {
    let entry = match validated.get(triple) ?? null {
      value is Map[Any] => value
      else => { fail f"missing validated target: {triple}" }
    }
    stage_triple(entry, triple, staging, revision, lock_sha256)?
  }
  let _ = release_assets.write_sha256sums(staging)?
  match staging.rename(to: final_dir) {
    Ok(_) => {}
    Err(failure) => {
      if common.exists(final_dir) {
        fail f"refusing to overwrite existing release directory: {final_dir}"
      }
      fail failure.message
    }
  }
  var asset_names: List[Str] = []
  for child in fs.children(final_dir)?.collect() {
    asset_names += [child.name]
  }
  asset_names = asset_names |> sort |> collect()
  var result: Map[Any] = {}
  result = result.set("release_dir", final_dir.display())
  result = result.set("targets", triples |> sort |> collect())
  result = result.set("assets", asset_names)
  Ok(result)
}
