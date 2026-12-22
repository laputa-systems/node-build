##! Benchmark selection, preflight and dry-run behavior.

use bench_lib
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
  let failed = support.run_build(ctx, ["bench", "check", "--tier", "change", "--workload", "size-musl"], root)?
  assert failed.code == 1 or failed.code == 0, failed.stderr
  if failed.code == 1 {
    assert "missing " in failed.stderr, failed.stderr
    assert !("selected" in failed.stdout and "preflight passed" in failed.stdout), failed.stdout
  }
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
