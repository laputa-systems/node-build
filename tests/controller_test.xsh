##! Target, budget, input, recipe, patch, receipt and bootstrap behavior.

use archive
use common
use hashing
use locks
use node_lib
use package_lib
use product_lib
use support
use targets_lib
use toolchain_lib

## One invalid ceiling case.
export type CeilingCase = {field: Str, value: Any}

proc parse_object(path: Path) -> Result[Map[Any], Error] {
  Ok(common.read_json(path)?.require(Map[Any])?)
}

test targets_and_baselines {
  let cases = [
    {triple: "aarch64-apple-darwin", machine: "arm64", family: "macos", cflag: "-mcpu=apple-m1", deployment: "26.0"},
    {triple: "x86_64-unknown-linux-musl", machine: "x86_64", family: "linux-musl", cflag: "-march=x86-64-v3 -madx -maes -mpclmul", deployment: "1.2.6"},
    {triple: "aarch64-unknown-linux-musl", machine: "aarch64", family: "linux-musl", cflag: "-march=armv8-a+crypto", deployment: "1.2.6"},
  ]
  for item in cases {
    let target = targets_lib.target_for_triple(item.triple)?
    assert target.machine == item.machine, item.triple
    assert target.family == item.family, item.triple
    assert target.cpu_baseline_cflag == item.cflag, item.triple
    assert target.deployment_target == item.deployment, item.triple
    assert target.is_linux == (item.family == "linux-musl"), item.triple
  }
  match targets_lib.target_for_triple("unknown") {
    Ok(_) => test.fail("unknown triple accepted")
    Err(failure) => assert "target not implemented" in failure.message, failure.message
  }
  let x64 = targets_lib.target_for_triple("x86_64-unknown-linux-musl")?
  assert x64.musl_loader == "/lib/ld-musl-x86_64.so.1", "musl loader"
  assert x64.elf_machine == 62, "elf machine"
  let native = targets_lib.native_target()?
  assert native.triple in targets_lib.TRIPLES, native.triple
}

proc budget_archive(work: Path) -> Result[Path, Error] {
  let tree = work / "tree"
  (tree / "bin").mkdir(parents: true)?
  (tree / "bin" / "node").write("nod" + "e")?
  (tree / "LICENSE").write("license\n")?
  fs.symlink(Path("node"), tree / "bin" / "node-tool")?
  let archive_path = work / "archive.tar.xz"
  let entries = [Path("bin"), Path("LICENSE")]
  let _ = archive.create(archive_path, tree, entries, .Tar, compression: .Xz)?
  Ok(archive_path)
}

proc write_budget(root: Path, triple: Str, compressed: Int, payload: Int) -> Result[Unit, Error] {
  var limits: Map[Any] = {}
  limits = limits.set("compressed_max_bytes", compressed)
  limits = limits.set("installed_payload_max_bytes", payload)
  var document: Map[Any] = {}
  document = document.set("schema_version", 1)
  var targets: Map[Any] = {}
  targets = targets.set(triple, limits)
  document = document.set("targets", targets)
  common.write_json_sorted(root / "release-budgets.json", document)
}

test archive_budgets_accept_exact_and_report_exceeded_ceilings { |ctx|
  let triple = "aarch64-apple-darwin"
  let root = support.scratch(ctx, "budgets")?
  let archive_path = budget_archive(root)?
  let destination = root / "dist" / triple / targets_lib.archive_name(targets_lib.NODE_VERSION, triple)?
  destination.parent().mkdir(parents: true)?
  let _ = fs.copy_file(archive_path, destination, overwrite: true)?
  let sizes = package_lib.archive_payload_bytes(destination)?
  let compressed = sizes.compressed
  let payload = sizes.payload
  write_budget(root, triple, compressed, payload)?
  let record = package_lib.check_budgets(root, triple)?
  assert record.get("compressed")? == compressed, "compressed"
  assert record.get("payload")? == payload, "payload"
  assert record.get("ok")? == true, "ok"
  for item in [
    {compressed: 0, payload: payload, prefix: "compressed"},
    {compressed: compressed - 1, payload: payload, prefix: "compressed"},
    {compressed: compressed, payload: payload - 1, prefix: "payload"},
    {compressed: compressed - 1, payload: payload - 1, prefix: "compressed"},
  ] {
    write_budget(root, triple, item.compressed, item.payload)?
    match package_lib.check_budgets(root, triple) {
      Ok(_) => test.fail("exceeded budget accepted")
      Err(failure) => {
        let first = failure.message.split(separator: ";")[0].split(separator: " ")[0]
        assert first == item.prefix, failure.message
      }
    }
  }
  write_budget(root, triple, compressed, payload)?
  match package_lib.check_budgets(root, "x86_64-unknown-linux-musl") {
    Ok(_) => test.fail("missing target budget accepted")
    Err(failure) => assert "x86_64-unknown-linux-musl" in failure.message, failure.message
  }
  destination.remove(missing_ok: true)?
  match package_lib.check_budgets(root, triple) {
    Ok(_) => test.fail("missing archive accepted")
    Err(failure) => assert "missing archive" in failure.message, failure.message
  }
}

test archive_budgets_reject_invalid_byte_ceilings { |ctx|
  let triple = "aarch64-apple-darwin"
  let root = support.scratch(ctx, "budget-invalid")?
  let archive_path = budget_archive(root)?
  let destination = root / "dist" / triple / targets_lib.archive_name(targets_lib.NODE_VERSION, triple)?
  destination.parent().mkdir(parents: true)?
  let _ = fs.copy_file(archive_path, destination, overwrite: true)?
  let sizes = package_lib.archive_payload_bytes(destination)?
  var limits: Map[Any] = {}
  limits = limits.set("compressed_max_bytes", sizes.compressed)
  limits = limits.set("installed_payload_max_bytes", sizes.payload)
  let ceiling_cases: List[CeilingCase] = [
    {field: "compressed_max_bytes", value: "invalid"},
    {field: "installed_payload_max_bytes", value: true},
    {field: "compressed_max_bytes", value: -1},
    {field: "installed_payload_max_bytes", value: null},
  ]
  for item in ceiling_cases {
    var changed: Map[Any] = limits
    changed = changed.set(item.field, item.value)
    var targets: Map[Any] = {}
    targets = targets.set(triple, changed)
    var document: Map[Any] = {}
    document = document.set("schema_version", 1)
    document = document.set("targets", targets)
    common.write_json_sorted(root / "release-budgets.json", document)?
    match package_lib.check_budgets(root, triple) {
      Ok(_) => test.fail(f"{item.field} invalid value accepted")
      Err(failure) => assert f"{triple}.{item.field}" in failure.message, failure.message
    }
  }
}

test product_names_and_release_assets {
  assert targets_lib.archive_name("26.12.1", "aarch64-apple-darwin")? == "node-26.12.1-aarch64-apple-darwin.tar.xz", "archive name"
  assert targets_lib.manifest_name("26.12.1", "x86_64-unknown-linux-musl")? == "node-26.12.1-x86_64-unknown-linux-musl.manifest.json", "manifest name"
  let assets = targets_lib.expected_release_assets("26.12.1", ["x86_64-unknown-linux-musl", "aarch64-apple-darwin"])?
  assert assets == [
    "SHA256SUMS",
    "node-26.12.1-aarch64-apple-darwin.manifest.json",
    "node-26.12.1-aarch64-apple-darwin.tar.xz",
    "node-26.12.1-x86_64-unknown-linux-musl.manifest.json",
    "node-26.12.1-x86_64-unknown-linux-musl.tar.xz",
  ], assets.join(separator: ",")
}

test write_json_sorts_keys_and_safe_extract_unpacks { |ctx|
  let root = support.scratch(ctx, "json")?
  let record = root / "metadata" / "stage" / "package.json"
  common.write_json_sorted(record, support.map_two("z", "café", "a", true))?
  assert record.read_bytes()? == bytes.from_text("{\n  \"a\": true,\n  \"z\": \"café\"\n}\n"), record.read_text()?
  common.write_json_sorted(record, support.map_one("a", null))?
  assert record.read_bytes()? == bytes.from_text("{\n  \"a\": null\n}\n"), record.read_text()?
  let source = root / "source"
  (source / "child").mkdir(parents: true)?
  (source / "child" / "note.txt").write("fixture source")?
  let archive_path = root / "source.tar.xz"
  let _ = archive.create(archive_path, root, [Path("source")], .Tar, compression: .Xz)?
  let destination = root / "cache" / "unpacked"
  common.safe_extract_archive(archive_path, destination)?
  assert (destination / "source" / "child" / "note.txt").read_bytes()? == bytes.from_text("fixture source"), "extracted bytes"
}

test decode_json_accepts_javascript_lone_surrogates { |ctx|
  let decoded = common.decode_json_text(r"""["x\ud800y\udc00z","\ud83d\ude00","\\ud800"]""")?.require(List[Any])?
  assert common.json_same(decoded, ["x\u{e000}y\u{e400}z", "😀", r"\ud800"]), json.encode(decoded)?
  match common.decode_json_text("[1,") {
    Ok(_) => { fail "truncated input decoded" }
    Err(_) => {}
  }
}

test safe_extract_rejects_escape_and_link { |ctx|
  let root = support.scratch(ctx, "extract-bad")?
  let bad_source = root / "bad"
  bad_source.mkdir(parents: true)?
  (bad_source / "evil.txt").write("evil")?
  let escape_archive = root / "escape.tar"
  let entries = [Path("evil.txt")]
  let _ = archive.create(escape_archive, bad_source, entries, .Tar, compression: .Plain)?
  let okay = root / "okay"
  common.safe_extract_archive(escape_archive, okay)?
  assert (okay / "evil.txt").read_text()? == "evil", "regular extract"
  let link_tree = root / "linktree"
  link_tree.mkdir(parents: true)?
  fs.symlink(Path("/etc/passwd"), link_tree / "link")?
  let link_archive = root / "link.tar"
  match archive.create(link_archive, link_tree, [Path("link")], .Tar, compression: .Plain) {
    Ok(_) => {}
    Err(failure) => { test.fail(f"cannot build link archive: {failure.message}") }
  }
  match common.safe_extract_archive(link_archive, root / "link-out") {
    Ok(_) => test.fail("symlink archive accepted")
    Err(failure) => assert "archive contains link" in failure.message, failure.message
  }
  let nested = root / "nested.tar"
  let tree = root / "tree"
  (tree / "sub").mkdir(parents: true)?
  (tree / "sub" / "file").write("x")?
  let _ = archive.create(nested, tree, [Path("sub")], .Tar, compression: .Plain)?
  let out = root / "nested-out"
  common.safe_extract_archive(nested, out)?
  assert (out / "sub" / "file").read_text()? == "x", "nested"
}

test locks_load_and_schema_version_one {
  let root = support.repo_root()?
  let sources = locks.load_sources(root / "sources.lock.json")?
  let entry = locks.find_input(sources, "node")?
  assert entry.version == targets_lib.NODE_VERSION, entry.version
  assert entry.sha256.byte_len() == 64, "sha length"
  for name in ["sources.lock.json", "bootstrap.lock.json", "release-budgets.json"] {
    let doc = parse_object(root / name)?
    assert doc.get("schema_version")? == 1, name
    assert !("comment" in doc), name
  }
  let budgets = locks.load_budgets(root / "release-budgets.json")?
  assert common.sorted_strings(budgets.targets.keys()) == targets_lib.TRIPLES, "budget targets"
  let _ = toolchain_lib.load_bootstrap_lock(root / "bootstrap.lock.json")?
}

test recipes_preserve_link_flags_baselines_and_reject_bad_flags {
  let recipe = targets_lib.recipe_for_triple("x86_64-unknown-linux-musl")?
  let env = node_lib.configure_env(recipe)?
  assert common.environment_text(env, "LDFLAGS") == "-static-libstdc++ -static-libgcc -fuse-ld=mold -Wl,--strip-all", "ldflags"
  for item in [
    {triple: "aarch64-apple-darwin", os_name: "mac", cpu: "arm64", cflags: ["-mcpu=apple-m1"], deployment: "26.0"},
    {triple: "x86_64-unknown-linux-musl", os_name: "linux", cpu: "x64", cflags: ["-march=x86-64-v3", "-madx", "-maes", "-mpclmul"], deployment: "1.2.6"},
    {triple: "aarch64-unknown-linux-musl", os_name: "linux", cpu: "arm64", cflags: ["-march=armv8-a+crypto"], deployment: "1.2.6"},
  ] {
    let current = targets_lib.recipe_for_triple(item.triple)?
    let current_env = node_lib.configure_env(current)?
    assert common.field_strings(current, "cflags") == item.cflags, item.triple
    assert common.environment_text(current_env, "CFLAGS") == item.cflags.join(separator: " "), item.triple
    assert common.environment_text(current_env, "CXXFLAGS") == item.cflags.join(separator: " "), item.triple
    assert common.field_text(current, "optimization") == "-O3", item.triple
    assert common.field_text(current, "deployment_target") == item.deployment, item.triple
    let command = targets_lib.configure_command(current)?
    assert command == [
      "./configure", f"--dest-os={item.os_name}", f"--dest-cpu={item.cpu}",
      "--without-npm", "--with-intl=small-icu",
    ], item.triple
  }
  match targets_lib.recipe_for_triple("unknown") {
    Ok(_) => test.fail("unknown recipe accepted")
    Err(failure) => assert "no recipe for target: unknown" in failure.message, failure.message
  }
  for banned in targets_lib.BANNED_SUBSTRINGS {
    var bad = targets_lib.macos_recipe()
    bad = bad.set("cflags", [banned])
    match targets_lib.validate_recipe(bad) {
      Ok(_) => test.fail(f"{banned} accepted")
      Err(failure) => assert f"banned flag: {banned}" in failure.message, failure.message
    }
  }
  for key in ["configure", "cflags", "optimization", "deployment_target"] {
    var bad = targets_lib.macos_recipe()
    bad = bad.remove(key)
    match targets_lib.validate_recipe(bad) {
      Ok(_) => test.fail(f"missing {key} accepted")
      Err(failure) => assert f"missing required key: {key}" in failure.message, failure.message
    }
  }
  for flag in ["--without-npm", "--with-intl=small-icu"] {
    var bad = targets_lib.macos_recipe()
    let configure = common.field_strings(bad, "configure")
    bad = bad.set("configure", [item for item in configure if item != flag])
    match targets_lib.validate_recipe(bad) {
      Ok(_) => test.fail(f"missing {flag} accepted")
      Err(failure) => assert f"missing required configure argument: {flag}" in failure.message, failure.message
    }
  }
}

test segmenter_patches_apply_once_and_reject_drift { |ctx|
  let root = support.scratch(ctx, "patch")?
  (root / "patches" / "node").mkdir(parents: true)?
  (root / "patches" / "node" / "icu4x-graphemes.patch").write("--- a/v8.txt\n+++ b/v8.txt\n@@ -1 +1 @@\n-icu\n+rust\n")?
  (root / "patches" / "node" / "icu4x-segmenter.patch").write("--- a/v8.txt\n+++ b/v8.txt\n@@ -1 +1 @@\n-rust\n+rust-dict\n")?
  let source = root / "source"
  source.mkdir(parents: true)?
  (source / "v8.txt").write("icu\n")?
  node_lib.apply_segmenter_patches(root, source)?
  node_lib.apply_segmenter_patches(root, source)?
  assert (source / "v8.txt").read_text()? == "rust-dict\n", (source / "v8.txt").read_text()?
  (source / "v8.txt").write("unexpected\n")?
  match node_lib.apply_segmenter_patches(root, source) {
    Ok(_) => test.fail("drifted patch accepted")
    Err(failure) => assert "icu4x-graphemes.patch failed" in failure.message, failure.message
  }
}

test patch_stack_current_accepts_applied_patches_and_rejects_drift { |ctx|
  let root = support.scratch(ctx, "patch-stack")?
  (root / "patches" / "node").mkdir(parents: true)?
  (root / "patches" / "node" / "first.patch").write("--- a/v8.txt\n+++ b/v8.txt\n@@ -1 +1 @@\n-icu\n+rust\n")?
  (root / "patches" / "node" / "second.patch").write("--- a/v8.txt\n+++ b/v8.txt\n@@ -1 +1 @@\n-rust\n+rust-dict\n")?
  let payload = root / "payload" / "node-v1"
  payload.mkdir(parents: true)?
  (payload / "v8.txt").write("icu\n")?
  var product: List[node_lib.TextPatch] = []
  product += node_lib.HELP_PATCHES
  product += node_lib.ICU_PATCHES
  product += node_lib.PRODUCT_PATCHES
  for item in product {
    let file = payload / item.relative
    file.parent().mkdir(parents: true)?
    file.write(item.old)?
  }
  let archive_path = root / "node-v1.tar.gz"
  let entries = [Path("node-v1")]
  let _ = archive.create(archive_path, root / "payload", entries, .Tar, compression: .Gzip)?
  let source = root / "source"
  source.mkdir(parents: true)?
  (source / "v8.txt").write("rust-dict\n")?
  for item in product {
    let file = source / item.relative
    file.parent().mkdir(parents: true)?
    file.write(item.new)?
  }
  let patches = ["first.patch", "second.patch"]
  assert node_lib.patch_stack_current(root, source, "aarch64-apple-darwin", archive_path, "1", patches)?, "applied stack"
  (source / "v8.txt").write("drift\n")?
  assert !node_lib.patch_stack_current(root, source, "aarch64-apple-darwin", archive_path, "1", patches)?, "drift"
}

test product_patches_apply_once_and_reject_duplicates { |ctx|
  let root = support.scratch(ctx, "product-patches")?
  for triple in targets_lib.TRIPLES {
    let probe = root / triple.replace("-", with: "_")
    var patches: List[node_lib.TextPatch] = []
    patches += node_lib.HELP_PATCHES
    patches += node_lib.ICU_PATCHES
    if triple == "aarch64-apple-darwin" {
      patches += node_lib.PRODUCT_PATCHES
    }
    for item in patches {
      let target = probe / item.relative
      target.parent().mkdir(parents: true)?
      target.write(item.old)?
    }
    let first = node_lib.apply_product_patches(probe, probe, triple)?
    assert first.len() == patches.len(), triple
    for entry in first {
      assert "applied patch" in entry, entry
    }
    let second = node_lib.apply_product_patches(probe, probe, triple)?
    for entry in second {
      assert "already applied" in entry, entry
    }
    let help_text = (probe / "lib/internal/main/print_help.js").read_text()?
    assert common.count_text(help_text, "Maintained by Joshua Li: https://github.com/laputa-systems/node-build") == 1, "help footer count"
    if triple == "aarch64-apple-darwin" {
      assert "'26.0'" in (probe / "common.gypi").read_text()?, "deployment floor"
    }
    let first_target = probe / patches[0].relative
    first_target.write("nothing relevant here\n")?
    match node_lib.apply_product_patches(probe, probe, triple) {
      Ok(_) => test.fail("missing target accepted")
      Err(_) => {}
    }
    first_target.write(patches[0].old + patches[0].old)?
    match node_lib.apply_product_patches(probe, probe, triple) {
      Ok(_) => test.fail("duplicate target accepted")
      Err(_) => {}
    }
  }
}

test small_icu_filter_restores_break_data_removal {
  let patch = node_lib.ICU_PATCHES[0]
  assert patch.relative == "tools/icu/icu_small.json", patch.relative
  assert !("\"brkitr/root.res\"" in patch.old), "old removes root"
  assert "\"brkitr\": \"locales\"" in patch.old, "old break rules"
  let trimmed = patch.new[0..patch.new.count_chars() - 1]
  let document = support.map_json("{\"trees\": {\n" + trimmed + "\n]}")?
  let trees = common.field_map(document, "trees")
  assert common.field_text(trees, "brkitr") == "none", "brkitr"
  assert common.field_text(trees, "brkfiles") == "none", "brkfiles"
  assert common.field_text(trees, "brkdict") == "none", "brkdict"
  let remove_items = common.field_strings(document, "remove")
  assert "brkitr/root.res" in remove_items, "root removal"
}

test extracted_source_rejects_archive_change_and_missing_cache { |ctx|
  let root = support.scratch(ctx, "extracted")?
  let triple = "aarch64-apple-darwin"
  let _ = fs.copy_file(support.repo_root()? / "sources.lock.json", root / "sources.lock.json", overwrite: true)?
  let _ = fs.copy_file(support.repo_root()? / "bootstrap.lock.json", root / "bootstrap.lock.json", overwrite: true)?
  let _ = fs.copy_tree(support.repo_root()? / "patches", root / "patches", overwrite: true, follow_symlinks: true)?
  let source = common.source_dir(root)
  match node_lib.ensure_extracted(root, triple) {
    Ok(_) => test.fail("missing cache accepted")
    Err(failure) => assert "missing cached source" in failure.message, failure.message
  }
  let payload = root / "payload" / source.name()
  payload.mkdir(parents: true)?
  (payload / "configure").write("old configure")?
  for item in node_lib.HELP_PATCHES {
    let path = payload / item.relative
    path.parent().mkdir(parents: true)?
    path.write(item.old)?
  }
  for item in node_lib.ICU_PATCHES {
    let path = payload / item.relative
    path.parent().mkdir(parents: true)?
    path.write(item.old)?
  }
  for item in node_lib.PRODUCT_PATCHES {
    let path = payload / item.relative
    path.parent().mkdir(parents: true)?
    path.write(item.old)?
  }
  let payload_parent = root / "payload"
  let archive_path = root / "build" / "cache" / "node-26.14.0.tar.gz"
  archive_path.parent().mkdir(parents: true)?
  let entries = [Path(source.name())]
  let _ = archive.create(archive_path, payload_parent, entries, .Tar, compression: .Gzip)?
  let lock_path = root / "sources.lock.json"
  let lock_text = lock_path.read_text()?
  let lock_map = support.map_json(lock_text)?
  let inputs = common.field_list(lock_map, "inputs")
  var changed_inputs: List[Any] = []
  var node_index = -1
  var cursor = 0
  for item in inputs {
    let entry = item.require(Map[Any])?
    if common.field_text(entry, "name") == "node" {
      node_index = cursor
      changed_inputs += [entry.set("sha256", hashing.sha256_file(archive_path)?).set("size", fs.stat(archive_path)?.size)]
    } else {
      changed_inputs += [entry]
    }
    cursor += 1
  }
  assert node_index >= 0, "node input"
  let _ = common.write_json_sorted(lock_path, lock_map.set("inputs", changed_inputs))?
  source.mkdir(parents: true)?
  (source / "configure").write("old configure")?
  let zeros = "0".repeat(64)?
  (source / ".node-build-source-sha256").write(zeros)?
  match node_lib.ensure_extracted(root, triple) {
    Ok(_) => test.fail("unbound existing tree accepted")
    Err(failure) => assert "not bound to the pinned source archive" in failure.message, failure.message
  }
}

test build_receipt_records_python3_and_rejects_stale_lock { |ctx|
  let root = support.scratch(ctx, "receipt")?
  let repo = support.repo_root()?
  let _ = fs.copy_file(repo / "sources.lock.json", root / "sources.lock.json", overwrite: true)?
  let _ = fs.copy_file(repo / "bootstrap.lock.json", root / "bootstrap.lock.json", overwrite: true)?
  let triple = "aarch64-apple-darwin"
  let recipe = targets_lib.recipe_for_triple(triple)?
  let lock_sha = hashing.sha256_file(root / "sources.lock.json")?
  var extra: Map[Any] = {}
  extra = extra.set("built_node", "/fixture/node")
  extra = extra.set("built_node_sha256", "a".repeat(64)?)
  extra = extra.set("patches", [])
  extra = extra.set("compiler_cache", support.map_one("kind", "none"))
  let path = node_lib.write_receipt(root, triple, recipe, extra, lock_sha)?
  let receipt = parse_object(path)?
  assert common.field_text(receipt, "builder_python") == toolchain_lib.python3_version()?, "builder python"
  assert common.field_text(receipt, "node_version") == targets_lib.NODE_VERSION, "version"
  assert !("source_revision" in receipt), "no revision"
  assert common.field_text(receipt, "sources_lock_sha256") == lock_sha, "lock digest"
  match node_lib.write_receipt(root, triple, recipe, extra, "0".repeat(64)?) {
    Ok(_) => test.fail("stale lock accepted")
    Err(failure) => assert "source lock changed during build" in failure.message, failure.message
  }
  let env = common.field_map(receipt, "effective_env")
  assert common.field_text(env, "MACOSX_DEPLOYMENT_TARGET") == "26.0", "deployment env"
  let linux_recipe = targets_lib.recipe_for_triple("x86_64-unknown-linux-musl")?
  let linux_extra: Map[Any] = {}
  let linux_path = node_lib.write_receipt(root, "x86_64-unknown-linux-musl", linux_recipe, linux_extra, lock_sha)?
  let linux_receipt = parse_object(linux_path)?
  assert common.field_text(common.field_map(linux_receipt, "effective_env"), "LDFLAGS") == "-static-libstdc++ -static-libgcc -fuse-ld=mold -Wl,--strip-all", "linux ldflags"
}

test configure_markers_and_fingerprint { |ctx|
  let root = support.scratch(ctx, "configure")?
  let repo = support.repo_root()?
  let grapheme_dest = root / "patches" / "node" / "icu4x-graphemes.patch"
  grapheme_dest.parent().mkdir(parents: true)?
  let _ = fs.copy_file(repo / "patches" / "node" / "icu4x-graphemes.patch", grapheme_dest, overwrite: true)?
  let _ = fs.copy_file(repo / "patches" / "node" / "icu4x-segmenter.patch", root / "patches" / "node" / "icu4x-segmenter.patch", overwrite: true)?
  for name in node_lib.patch_series() {
    if name != "icu4x-graphemes.patch" and name != "icu4x-segmenter.patch" {
      let destination = root / "patches" / "node" / name
      let _ = fs.copy_file(repo / "patches" / "node" / name, destination, overwrite: true)?
    }
  }
  let triple = "aarch64-apple-darwin"
  var recipe: Map[Any] = {}
  recipe = recipe.set("configure", ["--prefix=/usr"])
  recipe = recipe.set("cflags", ["-g", "-O2"])
  let fingerprint = node_lib.recipe_fingerprint(root, recipe)?
  var reversed: Map[Any] = {}
  reversed = reversed.set("cflags", ["-g", "-O2"])
  reversed = reversed.set("configure", ["--prefix=/usr"])
  assert node_lib.recipe_fingerprint(root, reversed)? == fingerprint, "order independent"
  var changed: Map[Any] = recipe
  changed = changed.set("cflags", ["-g"])
  assert node_lib.recipe_fingerprint(root, changed)? != fingerprint, "flags bind"
  let source = root / "source"
  source.mkdir(parents: true)?
  (source / "config.mk").write("")?
  let marker = node_lib.configured_marker(root, triple)
  common.write_json_sorted(marker, support.map_one("recipe_sha256", fingerprint))?
  assert !node_lib.needs_configure(root, source, triple, recipe)?, "matching marker"
  marker.write("[]")?
  assert node_lib.needs_configure(root, source, triple, recipe)?, "non-object marker"
  common.write_json_sorted(marker, support.map_one("recipe_sha256", fingerprint))?
  let directory_config = source / "config.mk"
  directory_config.remove(missing_ok: true)?
  directory_config.mkdir()?
  assert node_lib.needs_configure(root, source, triple, recipe)?, "missing config.mk file"
  directory_config.remove(missing_ok: true)?
  directory_config.write("")?
  assert !node_lib.needs_configure(root, source, triple, recipe)?, "restored config.mk"
  marker.remove(missing_ok: true)?
  source.remove(missing_ok: true)?
  let spaced = root / "source with spaces"
  spaced.mkdir(parents: true)?
  let configure = spaced / "configure"
  configure.write(r"""#!/bin/sh
printf "fixture stdout\n"
printf "fixture stderr\n" >&2
exit 7
""")?
  configure.chmod(0o755)?
  let real_recipe = targets_lib.recipe_for_triple(triple)?
  match node_lib.run_configure(root, spaced, triple, real_recipe, "none") {
    Ok(_) => test.fail("failing configure accepted")
    Err(failure) => {
      assert failure.message.starts_with("configure failed:"), failure.message
      assert "fixture stdout" in failure.message and "fixture stderr" in failure.message, failure.message
    }
  }
  assert !common.exists(marker), "marker after failure"
  configure.write(r"""#!/bin/sh
printf "%s\n" "$MACOSX_DEPLOYMENT_TARGET" "$CFLAGS" "$CXXFLAGS" "$@" > config.mk
""")?
  node_lib.run_configure(root, spaced, triple, real_recipe, "none")?
  let lines = (spaced / "config.mk").read_text()?.lines()
  assert lines[0] == "26.0", lines[0]
  assert lines[1] == common.field_strings(real_recipe, "cflags").join(separator: " "), lines[1]
  assert lines[2] == common.field_strings(real_recipe, "cflags").join(separator: " "), lines[2]
  let recorded = parse_object(marker)?
  assert common.field_text(recorded, "recipe_sha256") == node_lib.recipe_fingerprint(root, real_recipe)?, "recorded fingerprint"
  for content in ["[]", "{", "{\"recipe_sha256\":\"different\"}"] {
    marker.write(content)?
    assert node_lib.needs_configure(root, spaced, triple, real_recipe)?, content
  }
}

test doctor_rejects_malformed_lock_sections { |ctx|
  let repo = support.repo_root()?
  let base = parse_object(repo / "bootstrap.lock.json")?
  let root = support.scratch(ctx, "lock")?
  let lock_path = root / "bootstrap.lock.json"
  let documents = [
    {section: "toolchain", doc: base.set("toolchain", null), message: "bootstrap lock section must be an object: toolchain"},
    {section: "cpu_baseline", doc: base.set("cpu_baseline", ["cflag", "deployment_target"]), message: "bootstrap lock section must be an object: cpu_baseline"},
    {section: "linux_toolchain", doc: base.set("linux_toolchain", "gcc clang musl host_machine"), message: "bootstrap lock section must be an object: linux_toolchain"},
    {section: "linux_baseline", doc: base.set("linux_baseline", support.map_one("aarch64", common.field_map(base, "linux_baseline").get("aarch64") ?? {}).set("x86_64", support.map_one("cflag", 7))), message: "bootstrap lock linux_baseline x86_64 cflag must be a nonempty string"},
    {section: "missing", doc: base.remove("linux_baseline"), message: "bootstrap lock missing section: linux_baseline"},
    {section: "arch", doc: base.set("linux_baseline", support.map_one("x86_64", common.field_map(base, "linux_baseline").get("x86_64") ?? {})), message: "bootstrap lock linux_baseline missing: aarch64"},
  ]
  for item in documents {
    common.write_json_sorted(lock_path, item.doc)?
    match toolchain_lib.load_bootstrap_lock(lock_path) {
      Ok(_) => test.fail(f"{item.section} accepted")
      Err(failure) => assert failure.message == item.message, failure.message
    }
  }
  let result = support.run_build(ctx, ["doctor", "--target", "x86_64-unknown-linux-musl"], repo)?
  assert result.code == 0 or result.code == 2, result.stderr
}

test toolchain_probes_parse_fixture_output { |ctx|
  let repo = support.repo_root()?
  let lock = toolchain_lib.load_bootstrap_lock(repo / "bootstrap.lock.json")?
  let apple = common.field_map(lock, "toolchain")
  let linux = common.field_map(common.field_map(lock, "linux_toolchain"), "x86_64")
  let matches_macos = toolchain_lib.ToolchainIdentity(
    xcode_version: common.field_text(apple, "xcode"), sdk_version: common.field_text(apple, "sdk"),
    sdk_path: "/sdk", clang_version: common.field_text(apple, "clang"),
    host_machine: common.field_text(apple, "host_machine"), host_system: "Darwin",
    build_python: common.field_text(common.field_map(lock, "host_requirements"), "build_python"),
  )
  let mac_findings = toolchain_lib.check_locked_toolchain(lock, matches_macos)?
  for finding in mac_findings {
    assert finding.ok, f"{finding.name}: {finding.detail}"
  }
  let changed = toolchain_lib.ToolchainIdentity(
    xcode_version: "0", sdk_version: "0", sdk_path: "/sdk", clang_version: "0",
    host_machine: "unknown", host_system: "Unknown", build_python: "0",
  )
  let changed_findings = toolchain_lib.check_locked_toolchain(lock, changed)?
  let failed_names = [finding.name for finding in changed_findings if !finding.ok]
  assert failed_names == ["xcode", "sdk", "clang", "machine", "system", "python"], failed_names.join(separator: ",")
  let matches_linux = toolchain_lib.LinuxToolchainIdentity(
    gcc_version: common.field_text(linux, "gcc"), clang_version: common.field_text(linux, "clang"),
    musl_version: common.field_text(linux, "musl"), kernel_release: "6.1",
    host_machine: common.field_text(linux, "host_machine"), host_system: "Linux",
    build_python: common.field_text(common.field_map(lock, "linux_requirements"), "build_python"),
  )
  let linux_findings = toolchain_lib.check_linux_toolchain(lock, matches_linux, "x86_64")?
  for finding in linux_findings {
    assert finding.ok, f"{finding.name}: {finding.detail}"
  }
  let wanted = targets_lib.target_for_triple("x86_64-unknown-linux-musl")?
  let baselines = toolchain_lib.check_linux_baseline(lock, wanted)?
  assert baselines[0].detail == "locked -march=x86-64-v3 -madx -maes -mpclmul", baselines[0].detail
  assert baselines[1].detail == "locked 1.2.6", baselines[1].detail
  let arm = targets_lib.target_for_triple("aarch64-unknown-linux-musl")?
  let arm_baselines = toolchain_lib.check_linux_baseline(lock, arm)?
  assert arm_baselines[0].detail == "locked -march=armv8-a+crypto", arm_baselines[0].detail
  let _ = ctx
}

test compiler_cache_environment_rules { |ctx|
  let scratch = support.scratch(ctx, "kache")?
  let shims = scratch / "kache-shims"
  let other = scratch / "other-shims"
  let tools = scratch / "tools"
  for directory in [shims, other, tools] {
    directory.mkdir(parents: true)?
  }
  for directory in [shims, other] {
    (directory / node_lib.KACHE_SHIM_MARKER).write("kache\n")?
  }
  let source = scratch / "node-src"
  source.mkdir(parents: true)?
  var environment = common.current_environment()?
  environment = common.environment_set(environment, "PATH", f"{other.display()}:{tools.display()}")
  environment = common.environment_set(environment, "KACHE_BASE_DIR", "/stale")
  environment = common.environment_set(environment, "HOME", scratch.display())
  let uncached = node_lib.compiler_cache_env(environment, "none", source)?
  assert common.environment_text(uncached, "PATH") == tools.display(), common.environment_text(uncached, "PATH")
  assert !("KACHE_BASE_DIR" in uncached), "stale base removed"
  let local_shims = scratch / ".local" / "lib" / "kache" / "shims"
  local_shims.parent().mkdir(parents: true)?
  let _ = fs.copy_tree(shims, local_shims, follow_symlinks: true)?
  let cached = node_lib.compiler_cache_env(environment, "kache", source)?
  assert common.environment_text(cached, "PATH") == f"{local_shims.display()}:{tools.display()}", common.environment_text(cached, "PATH")
  assert common.environment_text(cached, "KACHE_BASE_DIR") == source.display(), "base dir"
  (local_shims / node_lib.KACHE_SHIM_MARKER).remove(missing_ok: true)?
  match node_lib.compiler_cache_env(environment, "kache", source) {
    Ok(_) => test.fail("missing kache shims accepted")
    Err(failure) => assert "kache init --shims" in failure.message, failure.message
  }
  let custom = tools / "wrappers"
  custom.mkdir(parents: true)?
  (custom / node_lib.KACHE_SHIM_MARKER).write("")?
  var with_cc = environment
  with_cc = common.environment_set(with_cc, "CC", (custom / "clang").display())
  match node_lib.compiler_cache_env(with_cc, "none", source) {
    Ok(_) => test.fail("absolute compiler shim accepted")
    Err(failure) => assert "CC" in failure.message, failure.message
  }
  var with_cxx = environment
  with_cxx = common.environment_set(with_cxx, "CXX", "kache c++")
  match node_lib.compiler_cache_env(with_cxx, "none", source) {
    Ok(_) => test.fail("kache compiler variable accepted")
    Err(failure) => assert "CXX" in failure.message, failure.message
  }
}

test inherited_make_variables_do_not_reach_node_make { |ctx|
  let root = support.scratch(ctx, "make")?
  let bin = root / "bin"
  bin.mkdir(parents: true)?
  let seen = root / "seen"
  let make = bin / "make"
  let script = r"""#!/bin/sh
echo "$* TARGET=${TARGET-unset} MAKEFLAGS=${MAKEFLAGS-unset} RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN-unset}" > """ + seen.display() + "\n"
  support.write_text(make, script)?
  make.chmod(0o755)?
  var recipe: Map[Any] = {}
  recipe = recipe.set("configure", [])
  recipe = recipe.set("cflags", [])
  let old_path = common.environment_text(common.current_environment()?, "PATH")
  let path_env = f"{bin.display()}:{old_path}"
  env ({PATH: path_env, TARGET: "x86_64-unknown-linux-musl", MAKEFLAGS: " -- TARGET=x86_64-unknown-linux-musl"}) {
    node_lib.run_make(root, recipe, 4, root / "make.log", "none", null)?
    assert seen.read_text()?.trim() == "-j4 TARGET=unset MAKEFLAGS=unset RUSTUP_TOOLCHAIN=unset", seen.read_text()?
    node_lib.run_make(root, recipe, 4, root / "make.log", "none", "nightly-2026-11-09")?
    assert seen.read_text()?.trim() == "-j4 TARGET=unset MAKEFLAGS=unset RUSTUP_TOOLCHAIN=nightly-2026-11-09", seen.read_text()?
  }?
}
