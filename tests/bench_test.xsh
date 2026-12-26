##! Benchmark selection, preflight and dry-run behavior.

use bench_lib
use common
use hashing
use targets_lib
use support

test bench_tier_exclusions_names_areas_skips { |ctx|
  let selection = bench_lib.select("edit", [], [], [])?
  assert selection.chosen.len() == 1 and selection.chosen[0].name == "harness-tests", "edit tier"
  assert selection.excluded.len() == 9, "excluded count"
  var compare_reason = ""
  for item in selection.excluded {
    if item.name == "compare-darwin" {
      compare_reason = item.reason
    }
  }
  assert compare_reason == "above tier ceiling", compare_reason
  for item in [
    {names: ["size"], areas: [], skips: []},
    {names: [], areas: ["harness-tests"], skips: []},
    {names: [], areas: [], skips: ["missing"]},
    {names: ["harness-tests"], areas: ["size"], skips: []},
    {names: [], areas: [], skips: ["harness-tests"]},
  ] {
    match bench_lib.select("edit", item.names, item.areas, item.skips) {
      Ok(_) => test.fail("invalid selection accepted")
      Err(_) => {}
    }
  }
  let changed = bench_lib.select("change", [], [], ["size-darwin"])?
  var chosen_names = [item.name for item in changed.chosen]
  assert !("size-darwin" in chosen_names), "skip visible"
  var found_reason = ""
  for item in changed.excluded {
    if item.name == "size-darwin" {
      found_reason = item.reason
    }
  }
  assert found_reason == "skipped", found_reason
  let _ = ctx
}

test bench_preflight_and_dry_run { |ctx|
  let root = support.repo_root()?
  let check = support.run_build(ctx, ["bench", "check", "--tier", "edit"], root)?
  assert check.code == 0, check.stderr
  assert "preflight passed" in check.stdout, check.stdout
  let dry = support.run_build(ctx, ["bench", "run", "--tier", "edit", "--dry-run"], root)?
  assert dry.code == 0, dry.stderr
  assert "selected harness-tests:" in dry.stdout, dry.stdout
  assert "excluded build-darwin: above tier ceiling" in dry.stdout, dry.stdout
  let workloads = bench_lib.workloads()
  let archive_workload = bench_lib.Workload(
    name: "missing-archive", tier: "change", area: "size", purpose: "fixture",
    cost: "seconds", target: "aarch64-apple-darwin", command: ["true"], requirement: "archive",
  )
  let scratch_root = support.scratch(ctx, "bench-preflight")?
  let failures = bench_lib.preflight([archive_workload], scratch_root)?
  assert failures.len() == 1 and "missing " in failures[0], failures[0]
  assert workloads.len() == 10, "workloads"
  let list = support.run_build(ctx, ["bench", "list"], root)?
  assert list.code == 0, list.stderr
  assert list.stdout.lines().len() == 10, "list count"
}

proc fixture_repo(root: Path) -> Result[Str, Error] {
  (root / ".gitignore").write("/build/\n/dist/\n")?
  (root / "sources.lock.json").write("locked sources\n")?
  for command in [
    ["git", "init", "-q"],
    ["git", "add", ".gitignore", "sources.lock.json"],
    ["git", "-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "fixture"],
  ] {
    let result = common.run_capture(command, cwd: root)?
    assert result.code == 0, result.stderr
  }
  common.git_revision(root)
}

proc has_failure(failures: List[Str], needle: Str) -> Bool {
  for failure in failures {
    if needle in failure { return true }
  }
  false
}

test bench_archive_requires_current_receipt_chain { |ctx|
  let root = support.scratch(ctx, "bench-archive-provenance")?
  let triple = "x86_64-unknown-linux-musl"
  let revision = fixture_repo(root)?
  let work = common.work_dir(root, triple)
  let archive = root / "dist" / triple / targets_lib.archive_name(targets_lib.NODE_VERSION, triple)?
  support.write_text(archive, "archive bytes")?
  let workload = bench_lib.Workload(
    name: "size", tier: "change", area: "size", purpose: "fixture",
    cost: "seconds", target: triple, command: ["true"], requirement: "archive",
  )
  let missing = bench_lib.preflight([workload], root)?
  assert has_failure(missing, "missing build receipt"), missing.join(separator: "; ")
  let receipt = work / "build-receipt.json"
  let lock_sha = hashing.sha256_file(root / "sources.lock.json")?
  let valid = {
    node_version: targets_lib.NODE_VERSION, target: triple,
    source_revision: revision, sources_lock_sha256: lock_sha, built_node_sha256: hash.sha256(bytes.from_text("node")).hex(),
  }
  common.write_json_sorted(receipt, valid)?
  let package = work / "package-record.json"
  let record = {sha256: hashing.sha256_file(archive)?, build_receipt_sha256: hashing.sha256_file(receipt)?}
  common.write_json_sorted(package, record)?
  assert bench_lib.preflight([workload], root)?.is_empty(), "valid chain"
  archive.write("changed archive")?
  assert has_failure(bench_lib.preflight([workload], root)?, "archive bytes"), "mutated archive"
  archive.write("archive bytes")?
  common.write_json_sorted(receipt, {...valid, source_revision: "old"})?
  assert has_failure(bench_lib.preflight([workload], root)?, "checkout revision"), "stale revision"
  common.write_json_sorted(receipt, {...valid, sources_lock_sha256: "old"})?
  assert has_failure(bench_lib.preflight([workload], root)?, "source lock"), "stale lock"
  common.write_json_sorted(receipt, {...valid, target: "wrong-target"})?
  assert has_failure(bench_lib.preflight([workload], root)?, "target"), "wrong target"
  common.write_json_sorted(receipt, valid)?
  common.write_json_sorted(package, {...record, build_receipt_sha256: "old"})?
  assert has_failure(bench_lib.preflight([workload], root)?, "build receipt"), "receipt chain"
  common.write_json_sorted(package, record)?
  (root / "sources.lock.json").write("dirty sources")?
  assert has_failure(bench_lib.preflight([workload], root)?, "clean checkout"), "dirty source"
}

test bench_candidate_rejects_unbound_executable_before_probe { |ctx|
  let root = support.scratch(ctx, "bench-candidate-provenance")?
  let triple = "x86_64-unknown-linux-musl"
  let revision = fixture_repo(root)?
  let work = common.work_dir(root, triple)
  let binary = common.source_dir(root) / "out" / "Release" / "node"
  let marker = work / "probed"
  work.mkdir(parents: true)?
  let script = "#!/bin/sh\nprintf x > \"" + marker.display() + "\"\nprintf 'v" + targets_lib.NODE_VERSION + "\\n'\n"
  support.write_text(binary, script)?
  binary.chmod(0o755)?
  let bin = work / "bin"
  let gate = bin / "perf-gate-ready"
  let reference = bin / "node"
  support.write_text(gate, "#!/bin/sh\nexit 0\n")?
  support.write_text(reference, "#!/bin/sh\nprintf 'v" + targets_lib.NODE_VERSION + "\\n'\n")?
  gate.chmod(0o755)?
  reference.chmod(0o755)?
  let receipt = work / "build-receipt.json"
  let workload = bench_lib.Workload(
    name: "compare", tier: "scenario", area: "runtime", purpose: "fixture",
    cost: "seconds", target: triple, command: ["true"], requirement: "nodes",
  )
  env ({PATH: support.path_with(bin)?}) {
    assert has_failure(bench_lib.preflight([workload], root)?, "missing build receipt"), "missing receipt"
    assert !common.exists(marker), "unbound binary executed"
    let valid = {
      node_version: targets_lib.NODE_VERSION, target: triple,
      source_revision: revision, sources_lock_sha256: hashing.sha256_file(root / "sources.lock.json")?,
      built_node_sha256: hashing.sha256_file(binary)?,
    }
    common.write_json_sorted(receipt, valid)?
    assert bench_lib.preflight([workload], root)?.is_empty(), "valid candidate"
    assert common.exists(marker), "bound candidate not probed"
    marker.remove()?
    binary.write(script + "# altered\n")?
    assert has_failure(bench_lib.preflight([workload], root)?, "binary bytes"), "mutated binary"
    assert !common.exists(marker), "mutated binary executed"
  }?
}
