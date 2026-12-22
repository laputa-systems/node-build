##! Packaging primitives, release assembly, workflows and git provenance.

use archive
use common
use elf_file
use hashing
use macho_file
use package_lib
use product_lib
use release_lib
use release_assets
use support
use targets_lib
use toolchain_lib

## One record field mutation fixture.
type FieldCase = {field: Str, value: Any}

proc init_repo(root: Path) -> Result[Str, Error] {
  let _ = common.run_capture(["git", "init", "-q"], cwd: root)?
  let _ = common.run_capture(["git", "config", "user.name", "t"], cwd: root)?
  let _ = common.run_capture(["git", "config", "user.email", "t@t"], cwd: root)?
  let _ = common.run_capture(["git", "add", "."], cwd: root)?
  let _ = common.run_capture(["git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "fixture"], cwd: root)?
  Ok(common.git_revision(root)?)
}

test release_records_git_revision_and_cleanliness { |ctx|
  let root = support.scratch(ctx, "release-git")?
  match release_lib.load_record(root / "record.json", "build receipt") {
    Ok(_) => test.fail("missing record accepted")
    Err(failure) => {
      let missing_path = root / "record.json"
      let expected = f"missing build receipt: {missing_path} (run package/qualify first)"
      assert failure.message == expected, failure.message
    }
  }
  let path = root / "record.json"
  path.write("{")?
  match release_lib.load_record(path, "build receipt") {
    Ok(_) => test.fail("invalid record accepted")
    Err(failure) => assert failure.message.starts_with(f"invalid build receipt: {path}: "), failure.message
  }
  path.write("[]")?
  match release_lib.load_record(path, "record") {
    Ok(_) => test.fail("non-object accepted")
    Err(failure) => assert failure.message == f"invalid record: {path}: expected an object", failure.message
  }
  path.write("{\"name\": \"café\", \"nested\": {\"ok\": true}}")?
  let record = release_lib.load_record(path, "record")?
  assert common.field_text(record, "name") == "café", "utf8 record"
  match common.git_revision(root) {
    Ok(_) => test.fail("not git accepted")
    Err(failure) => assert "not a git checkout" in failure.message, failure.message
  }
  let checkout = root / "checkout\nwith trailing space "
  checkout.mkdir(parents: true)?
  (checkout / ".gitignore").write("ignored\n")?
  let _ = common.run_capture(["git", "init", "-q"], cwd: checkout)?
  match common.git_revision(checkout) {
    Ok(_) => test.fail("empty repo accepted")
    Err(failure) => assert failure.message == "not a git checkout", failure.message
  }
  let revision = init_repo(checkout)?
  assert common.git_revision(checkout)? == revision, "revision"
  assert common.clean_build_revision(checkout)? == revision, "clean revision"
  (checkout / "ignored").write("ignored")?
  assert common.clean_build_revision(checkout)? == revision, "ignored file"
  let child = checkout / "child"
  child.mkdir()?
  match common.git_revision(child) {
    Ok(_) => test.fail("child accepted")
    Err(failure) => assert failure.message == "not a git checkout root", failure.message
  }
  let _ = common.run_capture(["git", "config", "status.showUntrackedFiles", "no"], cwd: checkout)?
  (child / "untracked").write("dirty")?
  assert common.clean_build_revision(checkout)? == null, "untracked dirty"
  (child / "untracked").remove()?
  (checkout / ".git" / "index").write("incomplete Git index")?
  match common.git_dirty(checkout) {
    Ok(_) => test.fail("corrupt index accepted")
    Err(failure) => assert failure.message == "git status failed", failure.message
  }
  assert common.clean_build_revision(checkout)? == null, "corrupt index revision"
}

proc qualified_fixture(root: Path, triple: Str, revision: Str) -> Result[Unit, Error] {
  let archive_name = targets_lib.archive_name(targets_lib.NODE_VERSION, triple)?
  let archive_path = root / "dist" / triple / archive_name
  archive_path.parent().mkdir(parents: true)?
  archive_path.write("archive bytes")?
  var checks: List[Any] = []
  var check_item: Map[Any] = {}
  check_item = check_item.set("name", "c")
  check_item = check_item.set("ok", true)
  check_item = check_item.set("detail", "")
  checks = [check_item]
  let build = root / "build" / triple
  (build / "qualify").mkdir(parents: true)?
  let receipt = build / "build-receipt.json"
  var receipt_map: Map[Any] = {}
  receipt_map = receipt_map.set("sources_lock_sha256", hashing.sha256_file(root / "sources.lock.json")?)
  receipt_map = receipt_map.set("source_revision", revision)
  common.write_json_sorted(receipt, receipt_map)?
  var package_map: Map[Any] = {}
  package_map = package_map.set("product_checks", checks)
  package_map = package_map.set("hardening", {})
  package_map = package_map.set("sha256", hashing.sha256_file(archive_path)?)
  package_map = package_map.set("build_receipt_sha256", hashing.sha256_file(receipt)?)
  common.write_json_sorted(build / "package-record.json", package_map)?
  var qualify_map: Map[Any] = {}
  qualify_map = qualify_map.set("sha256", hashing.sha256_file(archive_path)?)
  qualify_map = qualify_map.set("product_checks", checks)
  qualify_map = qualify_map.set("smoke", checks)
  qualify_map = qualify_map.set("relocation", checks)
  qualify_map = qualify_map.set("smoke_passed", 1)
  qualify_map = qualify_map.set("smoke_total", 1)
  common.write_json_sorted(build / "qualify" / "qualify-record.json", qualify_map)?
  Ok(())
}

test stage_triple_writes_manifest_and_rejects_changed_bytes { |ctx|
  let root = support.scratch(ctx, "stage-triple")?
  let triple = "aarch64-apple-darwin"
  let archive_path = root / "input.tar.xz"
  archive_path.write("sealed archive bytes")?
  let digest = hashing.sha256_file(archive_path)?
  var package_map: Map[Any] = {}
  package_map = package_map.set("sha256", digest)
  package_map = package_map.set("hardening", support.map_one("pie", "enabled"))
  var source_map: Map[Any] = {}
  source_map = source_map.set("name", "upstream")
  var toolchain_map: Map[Any] = {}
  toolchain_map = toolchain_map.set("compiler", "clang")
  var recipe_map: Map[Any] = {}
  recipe_map = recipe_map.set("flags", ["release"])
  var receipt_map: Map[Any] = {}
  receipt_map = receipt_map.set("source", source_map)
  receipt_map = receipt_map.set("toolchain", toolchain_map)
  receipt_map = receipt_map.set("recipe", recipe_map)
  var check_map: Map[Any] = {}
  check_map = check_map.set("name", "identity")
  check_map = check_map.set("ok", true)
  var qualify_map: Map[Any] = {}
  qualify_map = qualify_map.set("product_checks", [check_map])
  qualify_map = qualify_map.set("smoke_passed", 2)
  qualify_map = qualify_map.set("smoke_total", 3)
  let move_map = support.map_one("ok", true).set("name", "move")
  qualify_map = qualify_map.set("relocation", [move_map])
  var validated: Map[Any] = {}
  validated = validated.set("archive", archive_path)
  validated = validated.set("package_record", package_map)
  validated = validated.set("build_receipt", receipt_map)
  validated = validated.set("qualify_record", qualify_map)
  let staging = root / "staging"
  staging.mkdir()?
  release_lib.stage_triple(validated, triple, staging, "a".repeat(40)?, "b".repeat(64)?)?
  let archive_name = targets_lib.archive_name(targets_lib.NODE_VERSION, triple)?
  assert (staging / archive_name).read_bytes()? == bytes.from_text("sealed archive bytes"), "staged bytes"
  let manifest = common.read_json(staging / targets_lib.manifest_name(targets_lib.NODE_VERSION, triple)?)?.require(Map[Any])?
  assert common.field_text(manifest, "product") == "node", "product"
  assert common.field_text(manifest, "version") == targets_lib.NODE_VERSION, "version"
  assert common.field_text(manifest, "source_revision") == "a".repeat(40)?, "revision"
  assert common.field_text(manifest, "sha256") == digest, "digest"
  assert manifest.get("size")? == 20, "size"
  let qualification = common.field_map(manifest, "qualification")
  assert qualification.get("smoke_passed")? == 2, "smoke passed"
  let second = root / "second"
  second.mkdir()?
  var empty_receipt: Map[Any] = {}
  var digest_only: Map[Any] = {}
  digest_only = digest_only.set("sha256", digest)
  var missing_optional: Map[Any] = {}
  missing_optional = missing_optional.set("archive", archive_path)
  missing_optional = missing_optional.set("package_record", digest_only)
  missing_optional = missing_optional.set("build_receipt", empty_receipt)
  missing_optional = missing_optional.set("qualify_record", qualify_map)
  release_lib.stage_triple(missing_optional, triple, second, "a".repeat(40)?, "b".repeat(64)?)?
  let empty_manifest = common.read_json(second / targets_lib.manifest_name(targets_lib.NODE_VERSION, triple)?)?.require(Map[Any])?
  for field in ["source", "toolchain", "recipe", "hardening"] {
    assert common.field_map(empty_manifest, field).keys().len() == 0, field
  }
  var wrong: Map[Any] = package_map
  wrong = wrong.set("sha256", "0".repeat(64)?)
  var changed_validated: Map[Any] = validated
  changed_validated = changed_validated.set("package_record", wrong)
  let third = root / "third"
  third.mkdir()?
  match release_lib.stage_triple(changed_validated, triple, third, "a".repeat(40)?, "b".repeat(64)?) {
    Ok(_) => test.fail("changed archive accepted")
    Err(failure) => assert failure.message == f"packaged archive changed during staging: {triple}", failure.message
  }
  let children = fs.children(third)?.collect()
  assert children.len() == 1, "manifest written after mismatch"
  archive_path.remove()?
  let fourth = root / "fourth"
  fourth.mkdir()?
  match release_lib.stage_triple(validated, triple, fourth, "a".repeat(40)?, "b".repeat(64)?) {
    Ok(_) => test.fail("missing archive staged")
    Err(_) => {}
  }
  assert fs.children(fourth)?.collect().len() == 0, "copy error left files"
}

test assemble_all_validates_and_writes_sorted_assets { |ctx|
  let root = support.scratch(ctx, "assemble")?
  (root / "sources.lock.json").write("{\"schema_version\": 1}\n")?
  (root / ".gitignore").write("build/\ndist/\n")?
  let revision = init_repo(root)?
  let triple = "aarch64-apple-darwin"
  qualified_fixture(root, triple, revision)?
  let result = release_lib.assemble_all(root, [triple])?
  let release_dir = root / "dist" / "release"
  assert common.field_text(result, "release_dir") == release_dir.display(), "release dir"
  let assets = common.field_strings(result, "assets")
  assert assets == targets_lib.expected_release_assets(targets_lib.NODE_VERSION, [triple])?, "assets"
  let manifest = common.read_json(release_dir / targets_lib.manifest_name(targets_lib.NODE_VERSION, triple)?)?.require(Map[Any])?
  assert common.field_text(manifest, "target") == triple, "manifest target"
  assert common.field_text(manifest, "source_revision") == revision, "manifest revision"
  assert common.field_text(manifest, "sources_lock_sha256") == hashing.sha256_file(root / "sources.lock.json")?, "manifest lock"
  let sums = (release_dir / "SHA256SUMS").read_text()?.lines()
  let names = [line.split(separator: "  ")[1] for line in sums]
  assert names == common.sorted_strings(names), "sorted sums"
  assert !("SHA256SUMS" in names), "sums excludes itself"
  assert names.len() == 2, "sum count"
  release_assets.verify_sha256sums(release_dir)?
}

test assemble_all_refusals_preserve_outputs { |ctx|
  let root = support.scratch(ctx, "assemble-refusals")?
  (root / "sources.lock.json").write("{\"schema_version\": 1}\n")?
  (root / ".gitignore").write("build/\ndist/\n")?
  let revision = init_repo(root)?
  let triple = "aarch64-apple-darwin"
  qualified_fixture(root, triple, revision)?
  (root / "stray.txt").write("x")?
  match release_lib.assemble_all(root, [triple]) {
    Ok(_) => test.fail("dirty checkout assembled")
    Err(failure) => assert failure.message == "refusing to assemble from a dirty checkout; commit first", failure.message
  }
  (root / "stray.txt").remove()?
  let build_dir = root / "build" / triple
  let package_path = build_dir / "package-record.json"
  let package_original = package_path.read_text()?
  for content in ["[]", "{"] {
    package_path.write(content)?
    match release_lib.assemble_all(root, [triple]) {
      Ok(_) => test.fail("malformed package record accepted")
      Err(failure) => assert "invalid package record" in failure.message, failure.message
    }
    assert !common.exists(root / "dist" / "release"), "release published"
    package_path.write(package_original)?
  }
  let package_map = support.map_json(package_original)?
  let package_cases: List[FieldCase] = [
    {field: "product_checks", value: []},
    {field: "product_checks", value: null},
    {field: "product_checks", value: [support.map_one("name", "c").set("ok", "yes")]},
  ]
  for item in package_cases {
    common.write_json_sorted(package_path, package_map.set(item.field, item.value))?
    match release_lib.assemble_all(root, [triple]) {
      Ok(_) => test.fail("incomplete package checks accepted")
      Err(failure) => assert "package product checks are not all-ok" in failure.message, failure.message
    }
    package_path.write(package_original)?
  }
  let qualify_path = build_dir / "qualify" / "qualify-record.json"
  let qualify_original = qualify_path.read_text()?
  let qualify_map = support.map_json(qualify_original)?
  let qualify_cases: List[FieldCase] = [
    {field: "product_checks", value: []},
    {field: "smoke", value: null},
    {field: "relocation", value: [support.map_one("name", "c").set("ok", "yes")]},
    {field: "smoke_passed", value: 0},
    {field: "smoke_total", value: true},
  ]
  for item in qualify_cases {
    common.write_json_sorted(qualify_path, qualify_map.set(item.field, item.value))?
    match release_lib.assemble_all(root, [triple]) {
      Ok(_) => test.fail(f"invalid qualification accepted {item.field}")
      Err(_) => {}
    }
    assert !common.exists(root / "dist" / "release"), "release published on bad qualification"
    qualify_path.write(qualify_original)?
  }
  let receipt_path = build_dir / "build-receipt.json"
  let receipt_original = receipt_path.read_text()?
  var stale_receipt: Map[Any] = {}
  stale_receipt = stale_receipt.set("sources_lock_sha256", hashing.sha256_file(root / "sources.lock.json")?)
  stale_receipt = stale_receipt.set("source_revision", "b".repeat(40)?)
  common.write_json_sorted(receipt_path, stale_receipt)?
  match release_lib.assemble_all(root, [triple]) {
    Ok(_) => test.fail("stale revision accepted")
    Err(failure) => assert "build receipt checkout revision missing or stale" in failure.message, failure.message
  }
  assert !common.exists(root / "dist" / "release"), "release published on stale revision"
  common.write_json_sorted(receipt_path, support.map_one("source_revision", revision))?
  match release_lib.assemble_all(root, [triple]) {
    Ok(_) => test.fail("stale lock accepted")
    Err(failure) => assert "build receipt source lock missing or stale" in failure.message, failure.message
  }
  receipt_path.write(receipt_original)?
  let _ = toolchain_lib.python3_version()?
  let _ = product_lib.ProductFinding(name: "x", ok: true, detail: "")
  let _ = elf_file.PF_R
  let _ = macho_file.MH_PIE
}

test installer_runs_python3_with_env_and_captures_output { |ctx|
  let root = support.scratch(ctx, "installer")?
  let source = root / "source"
  (source / "tools").mkdir(parents: true)?
  (source / "tools" / "install.py").write("fixture")?
  let bin = root / "bin"
  bin.mkdir(parents: true)?
  let fake = bin / "python3"
  support.write_text(fake, r"""#!/bin/sh
command=$2
dest_option=$3
dest=$4
prefix_option=$5
prefix=$6
mode=$(cat install-mode)
test "$command" = install
test "$dest_option" = --dest-dir
test "$prefix_option" = --prefix
test "$prefix" = /node
test "$MACOSX_DEPLOYMENT_TARGET" = "26.0"
printf 'installer stdout: %s\n' "$mode"
printf 'installer stderr: %s\n' "$mode" >&2
if [ "$mode" != missing ]; then
  mkdir -p "$dest/node/bin"
  printf 'fixture node' > "$dest/node/bin/node"
fi
if [ "$mode" = failure ]; then exit 7; fi
""")?
  fake.chmod(0o755)?
  let recipe = targets_lib.recipe_for_triple("aarch64-apple-darwin")?
  let stage = root / "stage with spaces"
  (stage / "node").mkdir(parents: true)?
  (stage / "node" / "previous-install").write("obsolete")?
  (stage / "stage-marker").write("keep")?
  let old_path = env.get_or("PATH", "")?
  let path_env = f"{bin.display()}:{old_path}"
  for item in [
    {mode: "complete", message: ""},
    {mode: "failure", message: "install failed; see " + (stage / "install.log").display()},
    {mode: "missing", message: "install produced no tree: " + (stage / "node").display()},
  ] {
    (source / "install-mode").write(item.mode)?
    (stage / "node").mkdir(parents: true)?
    (stage / "node" / "previous-install").write("obsolete")?
    env ({PATH: path_env, MACOSX_DEPLOYMENT_TARGET: "25.0"}) {
      match package_lib.install_to_stage(source, stage, recipe) {
        Ok(installed) => {
          assert item.mode == "complete", item.mode
          assert (installed / "bin" / "node").read_bytes()? == bytes.from_text("fixture node"), "installed node"
        }
        Err(failure) => {
          assert item.mode != "complete", item.mode
          assert item.message in failure.message, failure.message
        }
      }
    }?
    assert !common.exists(stage / "node" / "previous-install") or item.mode == "missing", "old tree remains"
    assert (stage / "stage-marker").read_text()? == "keep", "stage marker"
    let log = (stage / "install.log").read_text()?.lines()
    assert "installer stdout: " + item.mode in log, "stdout log"
    assert "installer stderr: " + item.mode in log, "stderr log"
  }
}

test hardening_reports_and_strip_rules { |ctx|
  let root = support.scratch(ctx, "hardening")?
  let stage = root / "stage"
  (stage / "bin").mkdir(parents: true)?
  let image = support.standard_image()?
  (stage / "bin" / "node").write(image)?
  (stage / "LICENSE").write("license")?
  let destination = root / "report.json"
  let report = package_lib.write_hardening_report(stage, "x86_64", "1.2.6", destination, "linux-musl")?
  assert common.json_same(common.read_json(destination)?, report), "report persisted"
  let images = common.field_map(report, "images")
  assert "bin/node" in images, "image entry"
  assert common.field_text(common.field_map(images, "bin/node"), "arch") == "x86_64", "arch"
  let checks = common.field_list(report, "checks")
  var hardening_ok = false
  for item in checks {
    let entry = item.require(Map[Any])?
    if common.field_text(entry, "name") == "elf-hardening" {
      hardening_ok = entry.get("ok")? == true
    }
  }
  assert hardening_ok, "elf hardening ok"
  let mac_root = root / "mac"
  let mac_stage = mac_root / "stage"
  (mac_stage / "bin").mkdir(parents: true)?
  (mac_stage / "bin" / "node").write(support.make_macho([support.build_version_command()?], flags: 0)?)?
  (mac_stage / "LICENSE").write("license")?
  let mac_bin = root / "mac-bin"
  mac_bin.mkdir(parents: true)?
  let codesign = mac_bin / "codesign"
  support.write_text(codesign, "#!/bin/sh\nexit 0\n")?
  codesign.chmod(0o755)?
  let mac_old_path = env.get_or("PATH", "")?
  let mac_path_env = f"{mac_bin.display()}:{mac_old_path}"
  let mac_reports = env ({PATH: mac_path_env}) {
    package_lib.write_hardening_report(mac_stage, "arm64", "26.0", root / "mac.json", "macos")?
  }?
  var non_pie_ok = true
  for item in common.field_list(mac_reports, "checks") {
    let entry = item.require(Map[Any])?
    if common.field_text(entry, "name") == "macho-non-pie" {
      non_pie_ok = entry.get("ok")? == true
    }
  }
  assert !non_pie_ok, "macho non-pie detected"
  let bin = root / "bin"
  bin.mkdir(parents: true)?
  let strip_log = root / "strip.log"
  let strip = bin / "strip"
  support.write_text(strip, "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"" + strip_log.display() + "\"\n")?
  strip.chmod(0o755)?
  let old_path = env.get_or("PATH", "")?
  let path_env = f"{bin.display()}:{old_path}"
  let binary = root / "image"
  binary.write(image)?
  env ({PATH: path_env}) {
    package_lib.strip_local_symbols(binary, "macos")?
    assert strip_log.read_text()?.trim() == f"-x {binary.display()}", strip_log.read_text()?
    package_lib.strip_local_symbols(binary, "linux-musl")?
    assert strip_log.read_text()?.lines().len() == 1, "linux stripped"
  }?
  let failing_bin = root / "failing-bin"
  failing_bin.mkdir(parents: true)?
  let failing_strip = failing_bin / "strip"
  support.write_text(failing_strip, "#!/bin/sh\nprintf 'not a Mach-O\\n' >&2\nexit 9\n")?
  failing_strip.chmod(0o755)?
  let path_env2 = f"{failing_bin.display()}:{old_path}"
  env ({PATH: path_env2}) {
    match package_lib.strip_local_symbols(binary, "macos") {
      Ok(_) => test.fail("strip failure accepted")
      Err(failure) => assert "strip failed" in failure.message, failure.message
    }
  }?
}

test workflow_contract_and_native_container_dispatch { |ctx|
  let root = support.repo_root()?
  let release = (root / ".github" / "workflows" / "release.yml").read_text()?
  assert "on:\n  workflow_dispatch:\n" in release, "dispatch only"
  assert "aarch64-apple-darwin" in release and "x86_64-unknown-linux-musl" in release and "aarch64-unknown-linux-musl" in release, "targets"
  assert "sh bootstrap/buildlib-tasks build.xsh assemble" in release, "assembler invocation"
  assert "build.xsh published-smoke --target" in release, "smoke invocation"
  assert "sh bootstrap/buildlib-tasks .github/workflows/scripts/build_native.xsh" in release, "native build invocation"
  assert "sha256sum -c SHA256SUMS" in release, "checksums"
  assert "GH_TOKEN" not in release.split("  release:", 1)[0].split("  build:", 1)[1], "no token in build job"
  assert "permissions: {}" in release, "top permissions"
  assert "persist-credentials: false" in release, "checkout credentials"
  for record in ["build-receipt.json", "package-record.json", "qualify/qualify-record.json"] {
    assert record in release, record
  }
  let ci = (root / ".github" / "workflows" / "ci.yml").read_text()?
  let lint = (root / ".github" / "workflows" / "lint.yml").read_text()?
  assert !("setup-uv" in ci) and !("setup-uv" in lint), "no uv"
  assert !("tools: cpython" in ci) and !("tools: cpython" in lint), "no cpython setup in test/lint"
  assert "python3 -I" in release or "build_native.xsh" in release, "xsh workflow"
  let scratch = support.scratch(ctx, "native-dispatch")?
  let bin = scratch / "bin"
  bin.mkdir(parents: true)?
  let docker_log = scratch / "docker.log"
  let docker = bin / "docker"
  support.write_text(docker, "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"" + docker_log.display() + "\"\nexit 0\n")?
  docker.chmod(0o755)?
  let old_path = env.get_or("PATH", "")?
  let path_env = f"{bin.display()}:{old_path}"
  for item in [
    {target: "x86_64-unknown-linux-musl", platform: "linux/amd64", image: "alpine@sha256:x64"},
    {target: "aarch64-unknown-linux-musl", platform: "linux/arm64", image: "alpine@sha256:arm64"},
  ] {
    docker_log.write("")?
    env ({PATH: path_env, TARGET: item.target, TOOLS_DIR: "/runner/tools", ALPINE_AMD64: "alpine@sha256:x64", ALPINE_AARCH64: "alpine@sha256:arm64"}) {
      let result = support.run_catalog(ctx, root / ".github" / "workflows" / "scripts" / "build_native.xsh", [], root)?
      assert result.code == 0, result.stderr
    }?
    let call = docker_log.read_text()?
    assert "run --rm --platform " + item.platform in call, call
    assert item.image in call, call
    assert "TARGET=" + item.target in call, call
    assert "OWNED_TOOLS_PATH=" in call, call
  }
}

test build_native_rejects_unsupported_target { |ctx|
  let root = support.repo_root()?
  let scratch = support.scratch(ctx, "native-unsupported")?
  env ({TARGET: "unsupported", TMPDIR: scratch.display()}) {
    let result = support.run_catalog(ctx, root / ".github" / "workflows" / "scripts" / "build_native.xsh", [], root)?
    assert result.code == 1, result.stderr
    assert "unsupported target: unsupported" in result.stderr, result.stderr
  }?
}
