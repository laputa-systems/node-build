##! Runtime comparison, benchmark samples and reproduction records.

use common
use elf_file
use hashing
use macho_file
use targets_lib
use time

## Benchmarked timing samples for one side.
export type Samples = {label: Str, values_ms: List[Float]}

## Two interleaved timing series.
export type Interleaved = {baseline: Samples, candidate: Samples}

## A builder callback used by reproduction.
export type Builder = proc(root: Path, triple: Str, jobs: Int, cache: Str) -> Result[Path, Error]

## The JSON parsing benchmark probe.
export const JSON_PROBE = "const input = JSON.stringify({a: Array.from({length: 500}, (_, i) => ({i, s: 'x'.repeat(40)}))});let n = 0;const start = process.hrtime.bigint();for (let i = 0; i < 60; i++) { n += JSON.parse(input).a.length; }if (n !== 30000) { process.exit(1); }console.log(Number(process.hrtime.bigint() - start) / 1e6);"

## The startup benchmark probe.
export const STARTUP_PROBE = "1"

proc sorted_values(values: List[Float]) -> List[Float] {
  values |> sort |> collect()
}

## The median of sample values.
export proc median(samples: Samples) -> Float {
  let values = sorted_values(samples.values_ms)
  if values.len() == 0 {
    return 0.0
  }
  let middle = values.len() / 2
  if values.len() % 2 == 1 {
    values[middle]
  } else {
    (values[middle - 1] + values[middle]) / 2.0
  }
}

## The spread between the largest and smallest sample.
export proc spread(samples: Samples) -> Float {
  if samples.values_ms.len() == 0 {
    return 0.0
  }
  var low = samples.values_ms[0]
  var high = samples.values_ms[0]
  for value in samples.values_ms {
    if value < low { low = value }
    if value > high { high = value }
  }
  high - low
}

## Compare two sample sets by their medians and spreads.
export proc verdict(baseline: Samples, candidate: Samples) -> Str {
  if baseline.values_ms.len() == 0 or candidate.values_ms.len() == 0 {
    return "inconclusive"
  }
  let baseline_median = median(baseline)
  let candidate_median = median(candidate)
  let gap = (candidate_median - baseline_median).abs()
  let noise = (spread(baseline) + spread(candidate)) / 2.0
  if gap <= noise {
    return "no-measurable-difference"
  }
  if candidate_median < baseline_median {
    "faster"
  } else {
    "slower"
  }
}

## Run one timed process and return elapsed milliseconds.
export proc time_process(
  binary: Path, binary_args: List[Str], cwd: Path, timeout_ms: Int = 120000,
) -> Result[Float, Error] {
  let started = time.monotonic()?
  var command: List[Str] = [binary.display()]
  command += binary_args
  let completed = match common.run_capture(command, cwd:, timeout_ms:) {
    Ok(value) => value
    Err(failure) => {
      let arguments = binary_args.join(separator: " ")
      fail f"{binary} {arguments} failed: {failure.message}"
    }
  }
  let elapsed_ns = time.monotonic()? - started
  if completed.code != 0 {
    let arguments = binary_args.join(separator: " ")
    fail f"{binary} {arguments} failed: {common.truncate(completed.stderr, 200)}"
  }
  f"{elapsed_ns}".parse_float()? / 1000000.0
}

## Run one JSON timing probe and read the reported milliseconds.
export proc time_probe(binary: Path, probe: Str, cwd: Path) -> Result[Float, Error] {
  let completed = match common.run_capture([binary.display(), "-e", probe], cwd:, timeout_ms: 120000) {
    Ok(value) => value
    Err(failure) => { fail f"probe failed on {binary}: {failure.message}" }
  }
  if completed.code != 0 {
    fail f"probe failed on {binary}: {common.truncate(completed.stderr, 200)}"
  }
  let fields = completed.stdout.trim().split(separator: " ")
  if fields.len() == 0 {
    fail f"probe failed on {binary}: no timing output"
  }
  let sample = fields[fields.len() - 1].parse_float()?
  # Elapsed time is finite and nonnegative. Both comparisons also reject NaN;
  # the upper endpoint is the largest finite binary64, not a timing budget.
  if !(sample >= 0.0 and sample <= 1.7976931348623157e308) {
    fail f"probe failed on {binary}: nonfinite or negative timing sample"
  }
  Ok(sample)
}

proc measure(mode: Str, binary: Path, work: Path) -> Result[Float, Error] {
  if mode == "startup" {
    time_process(binary, ["-e", STARTUP_PROBE], work)
  } else {
    time_probe(binary, JSON_PROBE, work)
  }
}

proc interleave(
  reference: Path, candidate: Path, repeats: Int, mode: Str, work: Path, reference_first: Bool,
) -> Result[Interleaved, Error] {
  var baseline_values: List[Float] = []
  var candidate_values: List[Float] = []
  for round in range(repeats) {
    let even = round % 2 == 0
    if even == reference_first {
      baseline_values += [measure(mode, reference, work)?]
      candidate_values += [measure(mode, candidate, work)?]
    } else {
      candidate_values += [measure(mode, candidate, work)?]
      baseline_values += [measure(mode, reference, work)?]
    }
  }
  Ok(Interleaved(
    baseline: Samples(label: "reference", values_ms: baseline_values),
    candidate: Samples(label: "candidate", values_ms: candidate_values),
  ))
}

## Write a comparison record with sorted keys and a trailing newline.
export proc record_json(record: Map[Any], path: Path) -> Result[Unit, Error] {
  common.write_json_sorted(path, record)
}

## Read the version banner of one node binary.
export proc binary_version(binary: Path, cwd: Path) -> Result[Str, Error] {
  let completed = match common.run_capture([binary.display(), "--version"], cwd:, timeout_ms: 60000) {
    Ok(value) => value
    Err(failure) => {
      if "timed out" in failure.message {
        fail f"{binary} --version timed out"
      }
      fail f"{binary} --version could not run: {failure.message}"
    }
  }
  if completed.code != 0 {
    fail f"{binary} --version failed"
  }
  Ok(completed.stdout.trim())
}

## Resolve the reference node binary from an explicit path or PATH.
export proc resolve_reference(explicit: Str?) -> Result[Path, Error] {
  if let value = explicit {
    if value != "" {
      let candidate = Path(value)
      if !common.is_file(candidate) {
        fail f"reference binary not found: {value}"
      }
      return Ok(candidate)
    }
  }
  let found = common.which("node")?
  if let path_text = found {
    return Ok(Path(path_text))
  }
  fail "no reference node on PATH; pass --reference"
}

proc processor_name() -> Result[Str, Error] {
  let uname = system.uname()?
  let result = common.run_capture(["uname", "-p"], timeout_ms: 10000)?
  let text = result.stdout.trim()
  if result.code != 0 or text == "unknown" {
    return Ok("")
  }
  if text == "" and uname.sysname == "Darwin" {
    return Ok("arm")
  }
  Ok(text)
}

## The result path for one comparison invocation. A caller-supplied ID
## is a fixed-size token, never a path.
export proc run_record(root: Path, triple: Str, run_id: Str) -> Result[Path, Error] {
  if !rx"^[0-9a-f]{16}$".matches(run_id) {
    fail "comparison run ID must be 16 lowercase hexadecimal digits"
  }
  Ok(common.work_dir(root, triple) / "compare-work" / f"run-{run_id}" / "compare-record.json")
}

proc reserve_work(root: Path, triple: Str, requested: Str?) -> Result[Path, Error] {
  let run_id = requested ?? hash.sha256(random.bytes(16)?).hex()[0..16]
  let record = run_record(root, triple, run_id)?
  let work = record.parent()
  work.parent().mkdir(parents: true)?
  match work.mkdir(parents: false) {
    Ok(_) => Ok(work)
    Err(failure) => { fail f"cannot reserve comparison run {run_id}: {failure.message}" }
  }
}

# Snapshot metadata before probes, not file contents: hashing the binaries
# first would warm pages in the startup samples.
type BinaryStamp = {
  path: Str, resolved_path: Str, dev: Int, ino: Int, size: Int,
  mtime_ns: Int, ctime_ns: Int, mode: Int,
}
type BinaryIdentity = {path: Str, resolved_path: Str, size: Int, sha256: Str}

proc binary_stamp(binary: Path) -> Result[BinaryStamp, Error] {
  let stat = fs.stat(binary, follow_symlinks: true)?
  if stat.kind != "file" { fail f"comparison input is not a regular file: {binary}" }
  Ok(BinaryStamp(
    path: binary.display(), resolved_path: binary.resolve()?.display(),
    dev: stat.dev, ino: stat.ino, size: stat.size,
    mtime_ns: stat.mtime_ns, ctime_ns: stat.ctime_ns, mode: stat.mode,
  ))
}

proc attest_binary(binary: Path, before: BinaryStamp, label: Str) -> Result[BinaryIdentity, Error] {
  if binary_stamp(binary)? != before {
    fail f"{label} binary changed during comparison: {binary}"
  }
  let digest = hashing.digest_file(binary)?
  if digest.size != before.size or binary_stamp(binary)? != before {
    fail f"{label} binary changed during comparison: {binary}"
  }
  Ok(BinaryIdentity(path: before.path, resolved_path: before.resolved_path, size: digest.size, sha256: digest.sha256))
}

## Compare a built candidate with a reference node.
export proc compare(root: Path, triple: Str, reference: Str?, run_id: Str? = null) -> Result[Map[Any], Error] {
  let candidate = node_binary(root)?
  let reference_binary = resolve_reference(reference)?
  let work = reserve_work(root, triple, run_id)?
  let candidate_before = binary_stamp(candidate)?
  let reference_before = binary_stamp(reference_binary)?
  let candidate_version = binary_version(candidate, work)?
  let reference_version = binary_version(reference_binary, work)?
  if candidate_version != reference_version {
    fail f"version mismatch: candidate {candidate_version} vs reference {reference_version}"
  }
  let startup = interleave(reference_binary, candidate, 5, "startup", work, reference_first: true)?
  let json_probe = interleave(reference_binary, candidate, 5, "json", work, reference_first: false)?
  let candidate_identity = attest_binary(candidate, candidate_before, "candidate")?
  let reference_identity = attest_binary(reference_binary, reference_before, "reference")?
  if binary_stamp(candidate)? != candidate_before {
    fail f"candidate binary changed during comparison: {candidate}"
  }
  if binary_stamp(reference_binary)? != reference_before {
    fail f"reference binary changed during comparison: {reference_binary}"
  }
  let uname = system.uname()?
  let cpu = processor_name()?
  var startup_entry: Map[Any] = {}
  startup_entry = startup_entry.set("reference_ms", startup.baseline.values_ms)
  startup_entry = startup_entry.set("candidate_ms", startup.candidate.values_ms)
  startup_entry = startup_entry.set("verdict", verdict(startup.baseline, startup.candidate))
  var json_entry: Map[Any] = {}
  json_entry = json_entry.set("reference_ms", json_probe.baseline.values_ms)
  json_entry = json_entry.set("candidate_ms", json_probe.candidate.values_ms)
  json_entry = json_entry.set("verdict", verdict(json_probe.baseline, json_probe.candidate))
  var probes: Map[Any] = {}
  probes = probes.set("startup", startup_entry)
  probes = probes.set("json", json_entry)
  var record: Map[Any] = {}
  record = record.set("node_version", candidate_version)
  record = record.set("machine", uname.machine)
  record = record.set("cpu", cpu)
  record = record.set("toolchain", "as recorded in build-receipt.json")
  record = record.set("probes", probes)
  record = record.set("limiter_note", "host-shared timing; interleave sides and treat gaps inside run-to-run spread as no-measurable-difference")
  # Preserve the comparison record's schema and exact serialization. The
  # sibling identity receipt binds the exact bytes before they are published.
  let receipt_bytes = bytes.from_text(json.encode(record, pretty: true)? + "\n")
  let inputs = {
    comparison_record_sha256: hash.sha256(receipt_bytes).hex(),
    candidate: candidate_identity, reference: reference_identity,
  }
  (work / "compare-inputs.json").write_atomic(json.encode(inputs, pretty: true)? + "\n")?
  (work / "compare-record.json").write_atomic(receipt_bytes)?
  # Keep the historical latest-record location, atomically replaced, for
  # direct callers. The benchmark driver uses only its own run's record.
  (work.parent() / "compare-record.json").write_atomic(receipt_bytes)?
  Ok(record)
}

proc node_binary(root: Path) -> Result[Path, Error] {
  let candidate = common.source_dir(root) / "out" / "Release" / "node"
  if !common.exists(candidate) {
    fail f"build produced no binary: {candidate}"
  }
  Ok(candidate)
}

# ---- Reproduction ----

## Normalize one built binary for reproducibility comparisons.
export proc normalize_for_triple(binary: Path, triple: Str) -> Result[Bytes, Error] {
  let target = targets_lib.target_for_triple(triple)?
  if target.is_linux {
    elf_file.normalized_bytes(binary)
  } else {
    macho_file.normalized_bytes(binary)
  }
}

proc wipe_tree(root: Path, triple: Str) -> Result[Unit, Error] {
  let source_root = root / "build" / "src"
  let work = root / "build" / triple
  for victim in [source_root, work] {
    if common.exists(victim) {
      victim.remove(missing_ok: true)?
    }
  }
  Ok(())
}

## Find the offsets of differing chunk windows between two byte strings.
export pure differing_chunks(first: Bytes, second: Bytes, size: Int = 1048576) -> List[Int] {
  var offsets: List[Int] = []
  let limit = if first.len() < second.len() { first.len() } else { second.len() }
  var offset = 0
  while offset < limit {
    let first_len = if offset + size <= first.len() { size } else { first.len() - offset }
    let second_len = if offset + size <= second.len() { size } else { second.len() - offset }
    if first_len != second_len or first.slice(offset, first_len) != second.slice(offset, second_len) {
      offsets += [offset]
    }
    offset += size
  }
  if first.len() != second.len() {
    offsets += [limit]
  }
  offsets
}

## Build twice from clean trees and record raw and normalized agreement.
export proc reproduce(
  root: Path, triple: Str, jobs: Int, builder: Builder,
) -> Result[Map[Any], Error] {
  let keep = root / "build" / "reproduce-keep"
  if common.exists(keep) {
    keep.remove(missing_ok: true)?
  }
  keep.mkdir(parents: true)?
  var attempts: List[Any] = []
  var retained: List[Path] = []
  for attempt in [1, 2] {
    wipe_tree(root, triple)?
    let binary = builder(root, triple, jobs, "none")?
    let raw = binary.read_bytes()?
    let normalized = normalize_for_triple(binary, triple)?
    let kept = keep / f"attempt-{attempt}-node"
    kept.write(raw)?
    retained += [kept]
    var entry: Map[Any] = {}
    entry = entry.set("attempt", attempt)
    entry = entry.set("raw_sha256", hash.sha256(raw).hex())
    entry = entry.set("normalized_sha256", hash.sha256(normalized).hex())
    entry = entry.set("size", raw.len())
    attempts += [entry]
  }
  let first_normalized = normalize_for_triple(retained[0], triple)?
  let second_normalized = normalize_for_triple(retained[1], triple)?
  let chunks = differing_chunks(first_normalized, second_normalized)
  let first_attempt = attempts[0].require(Map[Any])?
  let second_attempt = attempts[1].require(Map[Any])?
  let raw_match = common.field_text(first_attempt, "raw_sha256") == common.field_text(second_attempt, "raw_sha256")
  let normalized_match = common.field_text(first_attempt, "normalized_sha256")
    == common.field_text(second_attempt, "normalized_sha256")
  var verdict_text = ""
  if raw_match {
    verdict_text = "bit-for-bit reproducible"
  } else if normalized_match {
    let target = targets_lib.target_for_triple(triple)?
    if target.is_linux {
      verdict_text = "content identical outside ELF build-ID (NT_GNU_BUILD_ID regenerates per link)"
    } else {
      verdict_text = "content identical outside Mach-O signing metadata (UUID and ad-hoc signature regenerate per link)"
    }
  } else {
    verdict_text = "content differs beyond signing metadata; not reproducible"
  }
  var record: Map[Any] = {}
  record = record.set("triple", triple)
  record = record.set("attempts", attempts)
  record = record.set("raw_match", raw_match)
  record = record.set("normalized_match", normalized_match)
  record = record.set("differing_chunk_offsets", chunks)
  record = record.set("verdict", verdict_text)
  let _ = record_json(record, root / "build" / triple / "reproduce-record.json")?
  Ok(record)
}
