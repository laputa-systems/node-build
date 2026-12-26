##! Tiered benchmark entrypoint and workload selection.

use common
use compare_lib
use hashing
use shlex
use targets_lib
use time

## One benchmark workload.
export type Workload = {
  name: Str,
  tier: Str,
  area: Str,
  purpose: Str,
  cost: Str,
  target: Str,
  command: List[Str],
  requirement: Str,
}

## One excluded workload and the reason.
export type Exclusion = {name: Str, reason: Str}

## The result of selecting workloads.
export type Selection = {chosen: List[Workload], excluded: List[Exclusion]}

## Every supported tier, from cheapest to fullest.
export const TIERS = ["edit", "change", "scenario", "full"]

const XSH_RUN = ["sh", "bootstrap/buildlib-tasks", "build.xsh"]

proc build_workloads() -> List[Workload] {
  var workloads: List[Workload] = []
  var harness_command: List[Str] = ["sh", "bootstrap/xsht", "test", "compare", "archive_budget"]
  workloads += [Workload(
    name: "harness-tests", tier: "edit", area: "harness",
    purpose: "comparison and size gate correctness", cost: "estimated seconds", target: "any",
    command: harness_command, requirement: "xsh",
  )]
  for item in [
    {short: "darwin", target: "aarch64-apple-darwin"},
    {short: "musl", target: "x86_64-unknown-linux-musl"},
    {short: "musl-arm64", target: "aarch64-unknown-linux-musl"},
  ] {
    workloads += [Workload(
      name: f"size-{item.short}", tier: "change", area: "size",
      purpose: "compressed and installed archive size", cost: "estimated seconds", target: item.target,
      command: XSH_RUN + ["check-budgets", "--target", item.target], requirement: "archive",
    )]
  }
  for item in [
    {short: "darwin", target: "aarch64-apple-darwin"},
    {short: "musl", target: "x86_64-unknown-linux-musl"},
    {short: "musl-arm64", target: "aarch64-unknown-linux-musl"},
  ] {
    workloads += [Workload(
      name: f"compare-{item.short}", tier: "scenario", area: "runtime",
      purpose: "startup and JSON against reference", cost: "estimated minutes", target: item.target,
      command: XSH_RUN + ["compare-reference", "--target", item.target], requirement: "nodes",
    )]
  }
  for item in [
    {short: "darwin", target: "aarch64-apple-darwin"},
    {short: "musl", target: "x86_64-unknown-linux-musl"},
    {short: "musl-arm64", target: "aarch64-unknown-linux-musl"},
  ] {
    workloads += [Workload(
      name: f"build-{item.short}", tier: "full", area: "build",
      purpose: "native build and package elapsed time", cost: "estimated 2 hours", target: item.target,
      command: ["make", "build", f"TARGET={item.target}"], requirement: "toolchain",
    )]
  }
  workloads
}

## Every workload in tier order.
export proc workloads() -> List[Workload] {
  build_workloads()
}

proc tier_index(tier: Str) -> Int {
  var index = 0
  for value in TIERS {
    if value == tier { return index }
    index += 1
  }
  -1
}

proc supported(target: Str) -> Result[Bool, Error] {
  if target == "any" {
    return Ok(true)
  }
  let host = system.uname()?
  if target == "aarch64-apple-darwin" and host.sysname == "Darwin" and host.machine in ["arm64", "aarch64"] {
    return Ok(true)
  }
  if target == "x86_64-unknown-linux-musl" and host.sysname == "Linux" and host.machine == "x86_64" {
    return Ok(true)
  }
  if target == "aarch64-unknown-linux-musl" and host.sysname == "Linux" and host.machine in ["aarch64", "arm64"] {
    return Ok(true)
  }
  Ok(false)
}

## Select the workloads matching the tier and filters.
export proc select(
  tier: Str, names: List[Str], areas: List[Str], skips: List[Str],
) -> Result[Selection, Error] {
  let all = build_workloads()
  var known_names: Set[Str] = set.empty()
  var known_areas: Set[Str] = set.empty()
  for workload in all {
    known_names = known_names.add(workload.name)
    known_areas = known_areas.add(workload.area)
  }
  var unknown: List[Str] = []
  for value in names {
    if !(value in known_names) { unknown += [value] }
  }
  if unknown.len() > 0 {
    let listed = common.sorted_strings(unknown).join(separator: ", ")
    fail f"unknown workload: {listed}"
  }
  unknown = []
  for value in areas {
    if !(value in known_areas) { unknown += [value] }
  }
  if unknown.len() > 0 {
    let listed = common.sorted_strings(unknown).join(separator: ", ")
    fail f"unknown area: {listed}"
  }
  unknown = []
  for value in skips {
    if !(value in known_names) { unknown += [value] }
  }
  if unknown.len() > 0 {
    let listed = common.sorted_strings(unknown).join(separator: ", ")
    fail f"unknown skip: {listed}"
  }
  let tier_limit = tier_index(tier)
  var chosen: List[Workload] = []
  var excluded: List[Exclusion] = []
  for workload in all {
    var reason = ""
    if tier_index(workload.tier) > tier_limit {
      reason = "above tier ceiling"
    } else if names.len() > 0 and !(workload.name in names) {
      reason = "workload selector"
    } else if areas.len() > 0 and !(workload.area in areas) {
      reason = "area selector"
    } else if workload.name in skips {
      reason = "skipped"
    } else if !supported(workload.target)? {
      reason = "unsupported platform"
    }
    if reason != "" {
      excluded += [Exclusion(name: workload.name, reason:)]
    } else {
      chosen += [workload]
    }
  }
  if chosen.len() == 0 {
    fail "selection matches no supported workloads"
  }
  Ok(Selection(chosen:, excluded:))
}

type BenchmarkReceipt = {fields: Map[Any], sha256: Str}

# The same receipt identity required by release assembly, without requiring
# release qualification for an ordinary size or runtime benchmark.
proc build_receipt(root: Path, triple: Str) -> Result[BenchmarkReceipt, Error] {
  let path = common.work_dir(root, triple) / "build-receipt.json"
  if !common.is_file(path) {
    fail f"missing build receipt: {path}; build the target"
  }
  let raw = path.read_bytes()?
  let fields = common.decode_json_text(raw as Str)?.require(Map[Any])?
  if common.field_text(fields, "target") != triple or common.field_text(fields, "node_version") != targets_lib.NODE_VERSION {
    fail f"build receipt target or node version is wrong: {path}; rebuild"
  }
  guard let revision = common.clean_build_revision(root)? else {
    fail "cannot establish artifact freshness without a clean checkout"
  }
  if common.field_text(fields, "source_revision") != revision {
    fail f"build receipt checkout revision missing or stale: {path}; rebuild"
  }
  if common.field_text(fields, "sources_lock_sha256") != hashing.sha256_file(root / "sources.lock.json")? {
    fail f"build receipt source lock missing or stale: {path}; rebuild"
  }
  Ok(BenchmarkReceipt(fields:, sha256: hash.sha256(raw).hex()))
}

proc check_binary(root: Path, triple: Str, binary: Path) {
  let receipt = build_receipt(root, triple)?
  if common.field_text(receipt.fields, "built_node_sha256") != hashing.sha256_file(binary)? {
    fail f"candidate binary bytes do not match build receipt: {binary}; rebuild"
  }
  Ok(())
}

proc check_archive(root: Path, triple: Str, archive_path: Path) {
  let receipt = build_receipt(root, triple)?
  let package = common.work_dir(root, triple) / "package-record.json"
  if !common.is_file(package) {
    fail f"missing package record: {package}; package the target"
  }
  let record = common.read_json(package)?.require(Map[Any])?
  if common.field_text(record, "build_receipt_sha256") != receipt.sha256 {
    fail f"package record does not match build receipt: {package}; repackage"
  }
  if common.field_text(record, "sha256") != hashing.sha256_file(archive_path)? {
    fail f"package record does not match archive bytes: {archive_path}; repackage"
  }
  Ok(())
}

## Check every requirement of the chosen workloads.
export proc preflight(chosen: List[Workload], root: Path) -> Result[List[Str], Error] {
  var failures: List[Str] = []
  for workload in chosen {
    if workload.tier in ["scenario", "full"] {
      let gate = common.which("perf-gate-ready")?
      var ready = false
      if let path_text = gate {
        match common.run_capture([path_text], cwd: root) {
          Ok(result) => { ready = result.code == 0 }
          Err(_) => { ready = false }
        }
      }
      if !ready {
        failures += [f"{workload.name}: perf gate deferred: host busy or perf-gate-ready unavailable; establish host readiness"]
      }
    }
    if workload.requirement == "archive" {
      let archive_name = targets_lib.archive_name(targets_lib.NODE_VERSION, workload.target)?
      let archive_path = root / "dist" / workload.target / archive_name
      if !common.is_file(archive_path) {
        failures += [f"{workload.name}: missing {archive_path}; build and package the target"]
      } else {
        match check_archive(root, workload.target, archive_path) {
          Ok(_) => {}
          Err(failure) => { failures += [f"{workload.name}: {failure.message}"] }
        }
      }
    } else if workload.requirement == "nodes" {
      let candidate = common.source_dir(root) / "out" / "Release" / "node"
      let reference = common.which("node")?
      let nodes = [
        {label: "candidate", path: if common.is_file(candidate) { candidate.display() } else { "" }},
        {label: "reference", path: if let found = reference { found } else { "" }},
      ]
      for item in nodes {
        if item.path == "" or !common.is_executable(Path(item.path)) {
          failures += [f"{workload.name}: missing executable {item.label} node; provide a built candidate and reference on PATH"]
          continue
        }
        if item.label == "candidate" {
          match check_binary(root, workload.target, fp"{item.path}") {
            Ok(_) => {}
            Err(failure) => {
              failures += [f"{workload.name}: {failure.message}"]
              continue
            }
          }
        }
        let result = match common.run_capture([item.path, "--version"], timeout_ms: 10000) {
          Ok(value) => value
          Err(failure) => {
            failures += [f"{workload.name}: cannot run {item.label}: {failure.message}; repair the executable"]
            continue
          }
        }
        let expected = f"v{targets_lib.NODE_VERSION}"
        if result.code != 0 or result.stdout.trim() != expected {
          failures += [f"{workload.name}: {item.label} must be Node {expected}; install the locked version"]
        }
      }
    } else if workload.requirement == "toolchain" {
      let command = ["sh", "bootstrap/buildlib-tasks", "build.xsh", "doctor", "--target", workload.target]
      let result = common.run_capture(command, cwd: root, timeout_ms: 120000)?
      if result.code != 0 {
        let detail = f"{result.stderr.trim()} {result.stdout.trim()}"
        failures += [f"{workload.name}: doctor failed; install the locked toolchain: {detail}"]
      }
    }
  }
  Ok(failures)
}

# Read and bind the two files from the invocation before copying either
# into the benchmark run. The historical latest file is never consulted.
proc copy_comparison_receipts(record: Path, output: Path, workload: Str) {
  let sidecar = record.parent() / "compare-inputs.json"
  if !common.is_file(record) or !common.is_file(sidecar) {
    fail f"comparison completed without its run record and input receipt: {record}"
  }
  let record_bytes = record.read_bytes()?
  let inputs_bytes = sidecar.read_bytes()?
  let evidence = common.decode_json_text(inputs_bytes as Str)?.require(Map[Any])?
  if common.field_text(evidence, "comparison_record_sha256") != hash.sha256(record_bytes).hex() {
    fail f"comparison input receipt does not match run record: {record}"
  }
  (output / f"{workload}-inputs.json").write_atomic(inputs_bytes)?
  (output / f"{workload}-record.json").write_atomic(record_bytes)?
}

## Run the benchmark entrypoint with parsed arguments.
export proc run_main(arguments: List[Str]) -> Result[Int, Error] {
  if arguments.len() == 0 {
    eprint "usage: build.xsh bench {run,check,list} ..."
    return Ok(2)
  }
  let mode = arguments[0]
  if !(mode in ["run", "check", "list"]) {
    eprint f"build.xsh bench: invalid choice: {mode}"
    return Ok(2)
  }
  var tier: Str? = null
  var names: List[Str] = []
  var areas: List[Str] = []
  var skips: List[Str] = []
  var dry_run = false
  var index = 1
  while index < arguments.len() {
    let argument = arguments[index]
    if argument == "--dry-run" {
      dry_run = true
      index += 1
    } else if argument == "--tier" or argument == "--workload" or argument == "--area" or argument == "--skip" {
      if index + 1 >= arguments.len() {
        eprint f"build.xsh bench: error: argument {argument}: expected one argument"
        return Ok(2)
      }
      let value = arguments[index + 1]
      if argument == "--tier" {
        tier = value
      } else if argument == "--workload" {
        names += [value]
      } else if argument == "--area" {
        areas += [value]
      } else {
        skips += [value]
      }
      index += 2
    } else if argument.starts_with("--tier=") {
      tier = argument.byte_slice(7)
      index += 1
    } else if argument.starts_with("--workload=") {
      names += [argument.byte_slice(11)]
      index += 1
    } else if argument.starts_with("--area=") {
      areas += [argument.byte_slice(7)]
      index += 1
    } else if argument.starts_with("--skip=") {
      skips += [argument.byte_slice(7)]
      index += 1
    } else {
      eprint f"build.xsh bench: error: unrecognized arguments: {argument}"
      return Ok(2)
    }
  }
  if mode == "list" {
    for workload in build_workloads() {
      let command = shlex.join(workload.command)
      print f"{workload.name}: {workload.tier} | {workload.area} | {workload.purpose} | {workload.cost} | {workload.target} | {workload.requirement} | {command}"
    }
    return Ok(0)
  }
  let chosen_tier = if let requested = tier { requested } else if mode == "run" { "full" } else { "edit" }
  if !(chosen_tier in TIERS) {
    eprint f"build.xsh bench: invalid choice: {chosen_tier}"
    return Ok(2)
  }
  let selection = match select(chosen_tier, names, areas, skips) {
    Ok(value) => value
    Err(failure) => {
      eprint $failure.message
      return Ok(2)
    }
  }
  for item in selection.excluded {
    print f"excluded {item.name}: {item.reason}"
  }
  for workload in selection.chosen {
    let command = shlex.join(workload.command)
    print f"selected {workload.name}: {command}"
  }
  if dry_run {
    return Ok(0)
  }
  let uname = system.uname()?
  print f"host: {uname.sysname}-{uname.release}-{uname.machine}; timing readiness not established"
  let failures = preflight(selection.chosen, fs.cwd()?)?
  if failures.len() > 0 {
    for failure in failures {
      eprint $failure
    }
    return Ok(1)
  }
  if mode == "check" {
    print "preflight passed"
    return Ok(0)
  }
  let root = fs.cwd()?
  let stamp = time.format_ms(time.now(), "%Y%m%d-%H%M%S-%f")?
  let nonce = hash.sha256(random.bytes(16)?).hex()[0..16]
  let output = root / ".work" / "benchmark" / f"{stamp}-{nonce}"
  output.parent().mkdir(parents: true)?
  output.mkdir(parents: false)?
  var workloads: Map[Any] = {}
  var failing = false
  for workload in selection.chosen {
    let log = output / f"{workload.name}.log"
    let run_id = if workload.requirement == "nodes" { hash.sha256(random.bytes(16)?).hex()[0..16] } else { null }
    let command = if let id = run_id { [@workload.command, "--run-id", id] } else { workload.command }
    let started = time.monotonic()?
    var code = match common.run_logged(command, log, cwd: root) {
      Ok(value) => value
      Err(_) => 127
    }
    let duration_ns = time.monotonic()? - started
    let duration = f"{duration_ns}".parse_float()? / 1000000000.0
    var timing = "not a timing gate"
    if workload.tier in ["scenario", "full"] {
      let gate = common.which("perf-gate-ready")?
      var valid = false
      if let path_text = gate {
        match common.run_capture([path_text, "-1"], cwd: root) {
          Ok(result) => { valid = result.code == 0 }
          Err(_) => { valid = false }
        }
      }
      timing = if valid {
        "host gate passed; inspect harness for discarded samples"
      } else {
        "inconclusive: perf gate deferred: host busy"
      }
    }
    if let id = run_id {
      if code == 0 {
        let record = compare_lib.run_record(root, workload.target, id)?
        match copy_comparison_receipts(record, output, workload.name) {
          Ok(_) => {}
          Err(failure) => {
            eprint f"{workload.name}: {failure.message}"
            code = 1
          }
        }
      }
    }
    var verdict_text = "completion is not a performance verdict"
    if workload.area == "size" {
      verdict_text = if code == 0 { "within budget" } else { "regression or error; inspect log" }
    }
    if code != 0 or timing.starts_with("inconclusive") {
      failing = true
    }
    var summary_entry: Map[Any] = {}
    summary_entry = summary_entry.set("exit_status", code)
    summary_entry = summary_entry.set("duration_seconds", duration)
    summary_entry = summary_entry.set("timing_validity", timing)
    summary_entry = summary_entry.set("verdict", verdict_text)
    workloads = workloads.set(workload.name, summary_entry)
  }
  let summary_path = output / "summary.json"
  var exclusions: Map[Any] = {}
  for item in selection.excluded {
    exclusions = exclusions.set(item.name, item.reason)
  }
  common.write_json_sorted(summary_path, {exclusions: exclusions, workloads: workloads})?
  print f"summary: {summary_path}"
  Ok(if failing { 1 } else { 0 })
}
