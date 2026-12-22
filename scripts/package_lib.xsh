##! Packaging, archive budgets, hardening reports and package records.

use archive
use common
use elf_file
use hashing
use locks
use macho_file
use node_lib
use product_lib
use release_assets
use targets_lib

## The directory holding the install stage of one target.
export proc stage_dir(root: Path, triple: Str) -> Path {
  common.stage_dir(root, triple)
}

proc elf_report(image: Path) -> Result[Map[Any], Error] {
  let report = elf_file.inspect(image)?
  var value: Map[Any] = {}
  value = value.set("arch", report.arch)
  value = value.set("kind", report.kind)
  value = value.set("pie", report.pie)
  value = value.set("interpreter", report.interpreter)
  value = value.set("dependencies", report.dependencies)
  value = value.set("rpaths", report.rpaths)
  value = value.set("relro", report.relro)
  value = value.set("bind_now", report.bind_now)
  value = value.set("stack_nx", report.stack_nx)
  Ok(value)
}

proc macho_report(image: Path) -> Result[Map[Any], Error] {
  let report = macho_file.inspect(image)?
  var value: Map[Any] = {}
  value = value.set("arch", report.arch)
  value = value.set("kind", report.kind)
  value = value.set("is_64", report.is_64)
  value = value.set("pie", report.pie)
  value = value.set("platform", report.platform)
  value = value.set("minos", report.minos)
  value = value.set("sdk", report.sdk)
  value = value.set("install_name", report.install_name)
  value = value.set("dependencies", report.dependencies)
  value = value.set("rpaths", report.rpaths)
  Ok(value)
}

## Install Node into the stage with the python3 on PATH and capture its output.
export proc install_to_stage(source: Path, stage: Path, recipe: Map[Any]) -> Result[Path, Error] {
  let install_root = stage / targets_lib.INSTALL_DIRNAME
  if common.exists(install_root) or common.lstat_exists(install_root) {
    install_root.remove(missing_ok: true)?
  }
  stage.mkdir(parents: true)?
  let log_path = stage / "install.log"
  var environment = node_lib.configure_env(recipe)?
  environment = common.environment_set(environment, "PYTHONIOENCODING", "utf-8")
  let command = [
    "python3", "tools/install.py", "install",
    "--dest-dir", stage.display(), "--prefix", "/node",
  ]
  let code = match common.run_logged(command, log_path, cwd: source, env_map: environment) {
    Ok(value) => value
    Err(_) => { fail f"install failed; see {log_path}" }
  }
  if code != 0 {
    fail f"install failed; see {log_path}"
  }
  if !common.is_dir(install_root) {
    fail f"install produced no tree: {install_root}"
  }
  Ok(install_root)
}

## Remove the unshipped paths from an installed tree.
export proc prune_to_contract(install_root: Path) -> Result[List[Str], Error] {
  var removed: List[Str] = []
  for relative in ["share", "lib/node_modules", "bin/npm", "bin/npx"] {
    let victim = install_root / relative
    if common.is_symlink(victim) or common.is_file(victim) {
      victim.remove(missing_ok: true)?
      removed += [relative]
    } else if common.is_dir(victim) {
      victim.remove(missing_ok: true)?
      removed += [relative]
    }
  }
  let entries = fs.walk(install_root, gitignore: false, hidden: true)?.collect()
  var leftovers: List[Path] = []
  for entry in entries {
    if entry.kind == "file" and entry.name.ends_with(".pyc") {
      leftovers += [entry.path]
    }
  }
  leftovers = leftovers |> sort-by { |path| path.display() } |> collect()
  for leftover in leftovers {
    leftover.remove(missing_ok: true)?
    removed += [leftover.relative_to(install_root).display()]
  }
  Ok(removed)
}

## Strip local symbols from a macOS image.
export proc strip_local_symbols(image: Path, family: Str) -> Result[Unit, Error] {
  if family != "macos" {
    return Ok(())
  }
  let result = match common.run_capture(["strip", "-x", image.display()], timeout_ms: 60000) {
    Ok(value) => value
    Err(failure) => { fail f"strip failed for {image}: {failure.message}" }
  }
  if result.code != 0 {
    fail f"strip failed for {image}: {result.stderr.trim()}"
  }
  Ok(())
}

proc finding_records(findings: List[product_lib.ProductFinding]) -> List[Any] {
  [ {name: finding.name, ok: finding.ok, detail: finding.detail} for finding in findings ]
}

## Write the native hardening report for a stage.
export proc write_hardening_report(
  install_root: Path, machine: Str, deployment_target: Str, destination: Path, family: Str,
) -> Result[Map[Any], Error] {
  var images: Map[Any] = {}
  var checks: List[Any] = []
  if family == "linux-musl" {
    for image in elf_file.find_elfs(install_root)? {
      images = images.set(image.relative_to(install_root).display(), elf_report(image)?)
    }
    checks = finding_records(product_lib.elf_tree_checks(install_root, machine)?)
  } else {
    for image in macho_file.find_machos(install_root)? {
      images = images.set(image.relative_to(install_root).display(), macho_report(image)?)
    }
    checks = finding_records(product_lib.macho_tree_checks(install_root, machine, deployment_target)?)
  }
  var record: Map[Any] = {}
  record = record.set("images", images)
  record = record.set("deployment_target", deployment_target)
  record = record.set("checks", checks)
  common.write_json_sorted(destination, record)?
  Ok(record)
}

## Create the deterministic release archive for an install tree.
export proc create_archive(install_root: Path, archive_path: Path) -> Result[Path, Error] {
  if common.exists(archive_path) {
    fail f"refusing to overwrite existing archive: {archive_path}"
  }
  let epoch_text = env.get_or("SOURCE_DATE_EPOCH", "0")?
  let mtime = match epoch_text.parse_int() {
    Ok(value) => value
    Err(_) => { fail f"invalid SOURCE_DATE_EPOCH: {epoch_text}" }
  }
  release_assets.create_archive(install_root, archive_path, mtime:, prefix: targets_lib.INSTALL_DIRNAME)
}

## Package one built target into `dist/` and write its package record.
export proc package(root: Path, triple: Str, source: Path) -> Result[Map[Any], Error] {
  let wanted = targets_lib.target_for_triple(triple)?
  let recipe = targets_lib.recipe_for_triple(triple)?
  let receipt_path = common.work_dir(root, triple) / "build-receipt.json"
  if !common.is_file(receipt_path) {
    fail f"missing build receipt; build first: {receipt_path}"
  }
  let receipt_bytes = receipt_path.read_bytes()?
  let receipt_sha256 = hash.sha256(receipt_bytes).hex()
  let decoded = match common.decode_json_text(receipt_bytes.utf8()?) {
    Ok(value) => value
    Err(failure) => { fail f"invalid build receipt: {receipt_path}: {failure.message}" }
  }
  let receipt = match decoded {
    object is Map[Any] => object
    else => {
      var empty: Map[Any] = {}
      empty
    }
  }
  let binary_value = if decoded is Map[Any] { common.field(receipt, "built_node_sha256") } else { null }
  let binary_digest = match binary_value {
    value is Str => value
    else => ""
  }
  if !rx"^[0-9a-f]{64}$".matches(binary_digest) {
    fail f"build receipt has no node binary digest; rebuild: {receipt_path}"
  }
  let stage = common.stage_dir(root, triple)
  let install_root = install_to_stage(source, stage, recipe)?
  let installed_node = install_root / "bin" / "node"
  if !common.is_file(installed_node) or hashing.sha256_file(installed_node)? != binary_digest {
    fail f"installed node does not match build receipt; rebuild: {installed_node}"
  }
  strip_local_symbols(installed_node, wanted.family)?
  let _ = fs.copy_file(source / "LICENSE", install_root / "LICENSE", overwrite: true)?
  let removed = prune_to_contract(install_root)?
  let report = write_hardening_report(
    install_root, wanted.machine, wanted.deployment_target, stage / "hardening-report.json", wanted.family,
  )?
  let findings = product_lib.validate_install_tree(
    install_root, wanted.machine, wanted.deployment_target,
    [bytes.from_text(stage.display())], [bytes.from_text(source.display())], wanted.family,
  )?
  product_lib.gate(findings)?
  if hashing.sha256_file(receipt_path)? != receipt_sha256 {
    fail f"build receipt changed while packaging: {receipt_path}"
  }
  let name = targets_lib.archive_name(targets_lib.NODE_VERSION, triple)?
  let archive_path = root / "dist" / triple / name
  let created = create_archive(install_root, archive_path)?
  var result: Map[Any] = {}
  result = result.set("archive", created.display())
  result = result.set("sha256", hashing.sha256_file(created)?)
  result = result.set("build_receipt_sha256", receipt_sha256)
  result = result.set("size", fs.stat(created, follow_symlinks: true)?.size)
  result = result.set("pruned", removed)
  result = result.set("hardening", report)
  result = result.set("product_checks", finding_records(findings))
  common.write_json_sorted(common.work_dir(root, triple) / "package-record.json", result)?
  Ok(result)
}

## The compressed and installed payload sizes of a release archive.
export type ArchivePayload = {compressed: Int, payload: Int}

## The compressed and installed payload sizes of a release archive.
export proc archive_payload_bytes(archive_path: Path) -> Result[ArchivePayload, Error] {
  let compressed = fs.stat(archive_path, follow_symlinks: true)?.size
  let entries = archive.list(archive_path, .Tar, compression: .Auto)? |> collect()
  var payload = 0
  for entry in entries {
    let is_file = match entry.kind {
      archive.EntryKind.File => true
      else => false
    }
    if is_file {
      payload += entry.size ?? 0
    }
  }
  Ok(ArchivePayload(compressed:, payload:))
}

proc byte_limit(budget: Map[Any], triple: Str, field: Str) -> Result[Int, Error] {
  let value = common.field(budget, field)
  match value {
    number is Int => {
      if number < 0 {
        fail f"{triple}.{field}: expected a nonnegative integer byte limit"
      }
      Ok(number)
    }
    else => { fail f"{triple}.{field}: expected a nonnegative integer byte limit" }
  }
}

## Check a packaged archive against the target's release budgets.
export proc check_budgets(root: Path, triple: Str) -> Result[Map[Any], Error] {
  let budgets = match locks.load_budgets(root / "release-budgets.json") {
    Ok(value) => value
    Err(failure) => { fail failure.message }
  }
  let budget = match locks.budget_for(budgets, triple) {
    Ok(value) => value
    Err(failure) => { fail failure.message }
  }
  let compressed_limit = byte_limit(budget, triple, "compressed_max_bytes")?
  let payload_limit = byte_limit(budget, triple, "installed_payload_max_bytes")?
  let name = targets_lib.archive_name(targets_lib.NODE_VERSION, triple)?
  let archive_path = root / "dist" / triple / name
  if !common.is_file(archive_path) {
    fail f"missing archive: {archive_path}"
  }
  let sizes = archive_payload_bytes(archive_path)?
  var failures: List[Str] = []
  if sizes.compressed > compressed_limit {
    failures += [f"compressed {sizes.compressed} > {compressed_limit}"]
  }
  if sizes.payload > payload_limit {
    failures += [f"payload {sizes.payload} > {payload_limit}"]
  }
  var ceilings: Map[Any] = {}
  ceilings = ceilings.set("compressed_max_bytes", compressed_limit)
  ceilings = ceilings.set("installed_payload_max_bytes", payload_limit)
  var record: Map[Any] = {}
  record = record.set("triple", triple)
  record = record.set("compressed", sizes.compressed)
  record = record.set("payload", sizes.payload)
  record = record.set("ceilings", ceilings)
  record = record.set("ok", failures.len() == 0)
  if failures.len() > 0 {
    fail failures.join(separator: "; ")
  }
  Ok(record)
}
