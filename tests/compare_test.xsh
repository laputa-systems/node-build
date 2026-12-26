##! Runtime comparison, sample verdicts and reproduction records.

use compare_lib
use common
use hashing
use elf_file
use macho_file
use support
use targets_lib

proc fake_node(path: Path, version: Str) -> Result[Unit, Error] {
  let script = "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then printf '%s\\n' \"" + version + "\"; exit 0; fi\nif [ \"$1\" = \"-e\" ]; then printf '10\\n'; exit 0; fi\nexit 8\n"
  support.write_text(path, script)?
  path.chmod(0o755)?
  Ok(())
}

proc fake_builder(root: Path, triple: Str, jobs: Int, cache: Str) -> Result[Path, Error] {
  let _ = jobs
  let _ = cache
  let keep = root / "build" / "reproduce-keep"
  let attempt = if common.exists(keep / "attempt-1-node") { 2 } else { 1 }
  let image = root / f"fixture-binary-{attempt}"
  let work = root / "build" / triple
  work.mkdir(parents: true)?
  let output = work / "node"
  let _ = fs.copy_file(image, output, overwrite: true)?
  Ok(output)
}

test verdict_samples_median_spread_and_record_json { |ctx|
  let faster = compare_lib.verdict(
    compare_lib.Samples(label: "reference", values_ms: [100.0, 101.0, 100.5, 99.5, 100.2]),
    compare_lib.Samples(label: "candidate", values_ms: [80.0, 81.0, 80.5, 79.5, 80.2]),
  )
  assert faster == "faster", faster
  let slower = compare_lib.verdict(
    compare_lib.Samples(label: "reference", values_ms: [80.0, 81.0, 80.5, 79.5, 80.2]),
    compare_lib.Samples(label: "candidate", values_ms: [100.0, 101.0, 100.5, 99.5, 100.2]),
  )
  assert slower == "slower", slower
  let overlap = compare_lib.verdict(
    compare_lib.Samples(label: "reference", values_ms: [100.0, 110.0, 105.0, 95.0, 102.0]),
    compare_lib.Samples(label: "candidate", values_ms: [101.0, 109.0, 104.0, 96.0, 103.0]),
  )
  assert overlap == "no-measurable-difference", overlap
  let empty = compare_lib.verdict(
    compare_lib.Samples(label: "a", values_ms: []),
    compare_lib.Samples(label: "b", values_ms: [1.0]),
  )
  assert empty == "inconclusive", empty
  let samples = compare_lib.Samples(label: "x", values_ms: [3.0, 1.0, 2.0])
  let mid = compare_lib.median(samples)
  let range = compare_lib.spread(samples)
  assert mid == 2.0, f"{mid}"
  assert range == 2.0, f"{range}"
  let root = support.repo_root()?
  let path = root / ".work" / "tmp" / "record.json"
  let _ = compare_lib.record_json(support.map_one("verdict", "faster"), path)?
  assert common.read_json(path)?.require(Map[Any])?.get("verdict")? == "faster", "record"
  path.remove(missing_ok: true)?
}

test reference_resolution_and_version_errors { |ctx|
  let root = support.scratch(ctx, "compare-errors")?
  let missing = root / "missing-node"
  match compare_lib.resolve_reference(missing.display()) {
    Ok(_) => test.fail("missing reference accepted")
    Err(failure) => assert failure.message == f"reference binary not found: {missing.display()}", failure.message
  }
  let node = root / "node"
  let reference = root / "reference-node"
  fake_node(reference, "v26.14.0")?
  node.symlink(to: reference)?
  env ({PATH: root.display()}) {
    assert compare_lib.resolve_reference(null)? == root / "node", "path lookup"
    assert compare_lib.resolve_reference(reference.display())? == reference, "explicit"
    match compare_lib.resolve_reference(null) {
      Ok(_) => {}
      Err(_) => test.fail("reference resolution failed")
    }
  }?
  let failing = root / "failing-node"
  support.write_text(failing, "#!/bin/sh\nexit 7\n")?
  failing.chmod(0o755)?
  match compare_lib.binary_version(failing, root) {
    Ok(_) => test.fail("nonzero version accepted")
    Err(failure) => assert failure.message == f"{failing.display()} --version failed", failure.message
  }
  match compare_lib.binary_version(root / "absent", root) {
    Ok(_) => test.fail("missing binary accepted")
    Err(failure) => assert "could not run" in failure.message, failure.message
  }
  let _ = node
}

test comparison_preserves_sides_and_isolates_work_directories { |ctx|
  let root = support.scratch(ctx, "compare-run")?
  let triple = "aarch64-apple-darwin"
  let candidate = common.source_dir(root) / "out" / "Release" / "node"
  let reference = root / "reference-node"
  candidate.parent().mkdir(parents: true)?
  let log = root / "compare.log"
  let directories = root / "directories.log"
  let script = "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then cat \"" + (root / "version.txt").display() + "\"; exit 0; fi\nif [ \"$1\" = \"-e\" ]; then printf '%s\\n' \"$0\" >> \"" + log.display() + "\"; printf '%s\\n' \"$PWD\" >> \"" + directories.display() + "\"; printf '10\\n'; exit 0; fi\nexit 8\n"
  (root / "version.txt").write("v26.14.0\n")?
  support.write_text(candidate, script.replace("printf '10", with: "printf '20.25"))?
  support.write_text(reference, script.replace("printf '10", with: "printf '10.125"))?
  candidate.chmod(0o755)?
  reference.chmod(0o755)?
  let record = compare_lib.compare(root, triple, reference.display())?
  assert common.field_text(record, "node_version") == "v26.14.0", "version"
  assert common.field_text(record, "toolchain") == "as recorded in build-receipt.json", "toolchain"
  assert "host-shared timing" in common.field_text(record, "limiter_note"), "limiter"
  let probes = common.field_map(record, "probes")
  assert common.field_text(common.field_map(probes, "startup"), "verdict") in ["faster", "slower", "no-measurable-difference"], "startup verdict"
  let json_probe = common.field_map(probes, "json")
  assert common.field_text(json_probe, "verdict") == "slower", "json verdict"
  assert json_probe.get("reference_ms")?.require(List[Float])? == [10.125, 10.125, 10.125, 10.125, 10.125]
  assert json_probe.get("candidate_ms")?.require(List[Float])? == [20.25, 20.25, 20.25, 20.25, 20.25]
  let report = root / "build" / triple / "compare-work" / "compare-record.json"
  assert common.exists(report), "report written"
  let lines = log.read_text()?.lines()
  assert lines.len() == 20, f"{lines.len()}"
  let a = reference.display()
  let b = candidate.display()
  assert lines == [a, b, b, a, a, b, b, a, a, b, b, a, a, b, b, a, a, b, b, a], "sample order"
  (root / "version.txt").write("v26.14.1\n")?
  let second = compare_lib.compare(root, triple, reference.display())?
  assert common.field_text(second, "node_version") == "v26.14.1", "replaced record"
  assert common.field_text(common.read_json(report)?.require(Map[Any])?, "node_version") == "v26.14.1", "report replaced"
  let working_dirs = directories.read_text()?.lines()
  assert working_dirs.len() == 40, "two sets of actual probes"
  assert working_dirs[0] != working_dirs[20], "comparison runs share a working directory"
  assert [name for name in working_dirs[0..20] if name != working_dirs[0]].is_empty(), "first work directory"
  assert [name for name in working_dirs[20..40] if name != working_dirs[20]].is_empty(), "second work directory"
  let first_report = fp"{working_dirs[0]}" / "compare-record.json"
  let second_report = fp"{working_dirs[20]}" / "compare-record.json"
  assert common.field_text(common.read_json(first_report)?.require(Map[Any])?, "node_version") == "v26.14.0", "first report retained"
  assert second_report.read_bytes()? == report.read_bytes()?, "latest matches second complete report"
  assert first_report.read_text()? == json.encode(record, pretty: true)? + "\n", "legacy comparison bytes"
  assert common.sorted_strings(record.keys()) == ["cpu", "limiter_note", "machine", "node_version", "probes", "toolchain"]
  let first_inputs = common.read_json(first_report.parent() / "compare-inputs.json")?.require(Map[Any])?
  assert common.field_text(first_inputs, "comparison_record_sha256") == hashing.sha256_file(first_report)?
  let reference_identity = common.field_map(first_inputs, "reference")
  let candidate_identity = common.field_map(first_inputs, "candidate")
  assert common.field_text(reference_identity, "sha256") == hashing.sha256_file(reference)?
  assert common.field_text(candidate_identity, "sha256") == hashing.sha256_file(candidate)?
  assert common.field(reference_identity, "size") == fs.stat(reference, follow_symlinks: true)?.size
  assert common.field(candidate_identity, "size") == fs.stat(candidate, follow_symlinks: true)?.size
  assert common.field_text(reference_identity, "path") == reference.display()
  assert common.field_text(candidate_identity, "path") == candidate.display()
  assert !common.exists(common.work_dir(root, triple) / "build-receipt.json"), "exploratory pair remains receiptless"
  let chosen = "0123456789abcdef"
  let selected = compare_lib.compare(root, triple, reference.display(), chosen)?
  let selected_report = compare_lib.run_record(root, triple, chosen)?
  assert common.field_text(selected, "node_version") == "v26.14.1", "selected run"
  let before = selected_report.read_bytes()?
  let probes_before = directories.read_text()?
  match compare_lib.compare(root, triple, reference.display(), chosen) {
    Ok(_) => test.fail("existing run accepted")
    Err(failure) => assert "cannot reserve comparison run" in failure.message, failure.message
  }
  assert selected_report.read_bytes()? == before, "collision overwrote report"
  assert directories.read_text()? == probes_before, "collision ran probes"
  match compare_lib.compare(root, triple, reference.display(), "../outside") {
    Ok(_) => test.fail("invalid run ID accepted")
    Err(failure) => assert "16 lowercase hexadecimal digits" in failure.message, failure.message
  }
  assert directories.read_text()? == probes_before, "invalid run ID ran probes"
}

test comparison_refuses_ordinary_binary_mutation_without_publishing { |ctx|
  let triple = "aarch64-apple-darwin"
  for label in ["candidate", "reference"] {
    let root = support.scratch(ctx, f"compare-mutation-{label}")?
    let candidate = common.source_dir(root) / "out" / "Release" / "node"
    let reference = root / "reference-node"
    let header = "#!/bin/sh\nif [ \"$1\" = --version ]; then printf 'v26.14.0\\n'; exit 0; fi\n"
    let stable = "printf '10.125\\n'\n"
    let altered = "offset=$(($(wc -c < \"$0\") - 2)); printf B | dd of=\"$0\" bs=1 seek=\"$offset\" conv=notrunc 2>/dev/null\nprintf '10.125\\n'\n# A\n"
    support.write_text(candidate, header + (if label == "candidate" { altered } else { stable }))?
    support.write_text(reference, header + (if label == "reference" { altered } else { stable }))?
    candidate.chmod(0o755)?
    reference.chmod(0o755)?
    let latest = common.work_dir(root, triple) / "compare-work" / "compare-record.json"
    support.write_text(latest, "previous record")?
    let mutated = if label == "candidate" { candidate } else { reference }
    let before = hashing.digest_file(mutated)?
    let id = "fedcba9876543210"
    let invocation = compare_lib.run_record(root, triple, id)?
    match compare_lib.compare(root, triple, reference.display(), id) {
      Ok(_) => test.fail(f"mutating {label} accepted")
      Err(failure) => assert f"{label} binary changed during comparison" in failure.message, failure.message
    }
    let after = hashing.digest_file(mutated)?
    assert before.size == after.size and before.sha256 != after.sha256, "same-size binary mutation was exercised"
    assert !common.exists(invocation) and !common.exists(invocation.parent() / "compare-inputs.json"), "failed comparison published evidence"
    assert latest.read_text()? == "previous record", "failed comparison replaced latest"
  }
}

test failed_input_receipt_does_not_publish_successful_comparison { |ctx|
  let root = support.scratch(ctx, "compare-receipt-failure")?
  let triple = "aarch64-apple-darwin"
  let candidate = common.source_dir(root) / "out" / "Release" / "node"
  let reference = root / "reference-node"
  let header = "#!/bin/sh\nif [ \"$1\" = --version ]; then printf 'v26.14.0\\n'; exit 0; fi\n"
  support.write_text(candidate, header + "mkdir -p compare-inputs.json\nprintf '10.125\\n'\n")?
  support.write_text(reference, header + "printf '10.125\\n'\n")?
  candidate.chmod(0o755)?
  reference.chmod(0o755)?
  let latest = common.work_dir(root, triple) / "compare-work" / "compare-record.json"
  support.write_text(latest, "previous record")?
  let id = "1111111111111111"
  let invocation = compare_lib.run_record(root, triple, id)?
  match compare_lib.compare(root, triple, reference.display(), id) {
    Ok(_) => test.fail("unwritable input receipt accepted")
    Err(failure) => assert "compare-inputs.json" in failure.message, failure.message
  }
  assert common.is_dir(invocation.parent() / "compare-inputs.json"), "sidecar obstacle was created"
  assert !common.exists(invocation), "failed input receipt left a successful comparison record"
  assert latest.read_text()? == "previous record", "failed input receipt replaced latest"
}

test json_timing_samples_are_nonnegative_finite_numbers { |ctx|
  let root = support.scratch(ctx, "compare-samples")?
  let binary = root / "node"
  support.write_text(binary, "#!/bin/sh\ncat timing.txt\n")?
  binary.chmod(0o755)?
  for row in [
    {text: "10.125", expected: 10.125}, {text: "0", expected: 0.0}, {text: "-0.0", expected: 0.0},
    {text: "prefix 0.25", expected: 0.25}, {text: "1.7976931348623157e308", expected: 1.7976931348623157e308},
  ] {
    (root / "timing.txt").write(row.text + "\n")?
    assert compare_lib.time_probe(binary, compare_lib.JSON_PROBE, root)? == row.expected, row.text
  }
  for value in ["malformed", "NaN", "Infinity", "-Infinity", "1e999", "-12.5"] {
    (root / "timing.txt").write(value + "\n")?
    match compare_lib.time_probe(binary, compare_lib.JSON_PROBE, root) {
      Ok(_) => test.fail(f"invalid timing sample accepted: {value}")
      Err(_) => {}
    }
  }
}

test comparison_refuses_invalid_timing_without_publishing { |ctx|
  let triple = "aarch64-apple-darwin"
  for value in ["-12.5", "NaN", "Infinity", "-Infinity", "1e999", "malformed"] {
    for label in ["candidate", "reference"] {
      let root = support.scratch(ctx, f"compare-invalid-{label}-{value}")?
      let candidate = common.source_dir(root) / "out" / "Release" / "node"
      let reference = root / "reference-node"
      let header = "#!/bin/sh\nif [ \"$1\" = --version ]; then printf 'v26.14.0\\n'; exit 0; fi\n"
      let stable = "printf '10.125\\n'\n"
      let invalid = "printf '%s\\n' '" + value + "'\n"
      support.write_text(candidate, header + (if label == "candidate" { invalid } else { stable }))?
      support.write_text(reference, header + (if label == "reference" { invalid } else { stable }))?
      candidate.chmod(0o755)?
      reference.chmod(0o755)?
      let latest = common.work_dir(root, triple) / "compare-work" / "compare-record.json"
      support.write_text(latest, "previous record")?
      let id = "1234567890abcdef"
      let invocation = compare_lib.run_record(root, triple, id)?
      match compare_lib.compare(root, triple, reference.display(), id) {
        Ok(_) => test.fail(f"invalid timing {value} from {label} accepted")
        Err(failure) => {
          if value != "malformed" { assert "nonfinite or negative timing sample" in failure.message, failure.message }
        }
      }
      assert !common.exists(invocation) and !common.exists(invocation.parent() / "compare-inputs.json"), "failed comparison published evidence"
      assert latest.read_text()? == "previous record", "failed comparison replaced latest"
    }
  }
}

test mismatched_versions_stop_before_sampling { |ctx|
  let root = support.scratch(ctx, "compare-mismatch")?
  let triple = "aarch64-apple-darwin"
  let candidate = common.source_dir(root) / "out" / "Release" / "node"
  let reference = root / "reference-node"
  candidate.parent().mkdir(parents: true)?
  let log = root / "compare.log"
  let reference_script = "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then printf 'v25.0.0\\n'; exit 0; fi\nprintf '%s\\n' \"$0\" >> \"" + log.display() + "\"\n"
  let candidate_script = "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then printf 'v26.14.0\\n'; exit 0; fi\nprintf '%s\\n' \"$0\" >> \"" + log.display() + "\"\n"
  support.write_text(candidate, candidate_script)?
  support.write_text(reference, reference_script)?
  candidate.chmod(0o755)?
  reference.chmod(0o755)?
  match compare_lib.compare(root, triple, reference.display()) {
    Ok(_) => test.fail("mismatched versions accepted")
    Err(failure) => assert failure.message == "version mismatch: candidate v26.14.0 vs reference v25.0.0", failure.message
  }
  assert !common.exists(log), "sampling ran after mismatch"
}

proc macho_uuid_image(uuid_bytes: Bytes, extra: Bytes?) -> Result[Bytes, Error] {
  var commands = [support.uuid_command(uuid_bytes)?]
  if let extra_bytes = extra {
    commands += [extra_bytes]
  }
  support.make_macho(commands)
}

proc check_reproduce(ctx: TestContext, triple: Str, images: List[Bytes], normalized: List[Bytes], verdict: Str, offsets: List[Int]) -> Result[Unit, Error] {
  let root = support.scratch(ctx, "reproduce")?
  let _ = fs.copy_file(support.repo_root()? / "bootstrap.lock.json", root / "bootstrap.lock.json", overwrite: true)?
  let _ = fs.copy_file(support.repo_root()? / "sources.lock.json", root / "sources.lock.json", overwrite: true)?
  (root / "fixture-binary-1").write(images[0])?
  (root / "fixture-binary-2").write(images[1])?
  let old_source = root / "build" / "src"
  old_source.mkdir(parents: true)?
  (old_source / "old").write("previous")?
  let old_work = root / "build" / triple
  old_work.mkdir(parents: true)?
  (old_work / "old").write("previous")?
  let old_keep = root / "build" / "reproduce-keep"
  old_keep.mkdir(parents: true)?
  (old_keep / "old").write("previous")?
  let unrelated = root / "build" / "other-target"
  unrelated.mkdir(parents: true)?
  (unrelated / "old").write("previous")?
  let result = compare_lib.reproduce(root, triple, 3, fake_builder)?
  assert (unrelated / "old").read_text()? == "previous", "unrelated target"
  let retained = root / "build" / "reproduce-keep"
  assert common.exists(retained / "attempt-1-node"), "attempt 1"
  assert common.exists(retained / "attempt-2-node"), "attempt 2"
  assert (retained / "attempt-1-node").read_bytes()? == images[0], "kept raw 1"
  assert (retained / "attempt-2-node").read_bytes()? == images[1], "kept raw 2"
  assert common.field_text(result, "verdict") == verdict, common.field_text(result, "verdict")
  assert common.field_list(result, "differing_chunk_offsets").len() == offsets.len(), "offsets length"
  let record = common.read_json(root / "build" / triple / "reproduce-record.json")?.require(Map[Any])?
  assert common.json_same(record, result), "record bytes"
  let attempts = common.field_list(result, "attempts")
  assert attempts.len() == 2, "attempts"
  let first = attempts[0].require(Map[Any])?
  assert common.field_text(first, "raw_sha256") == hash.sha256(images[0]).hex(), "raw sha"
  assert common.field_text(first, "normalized_sha256") == hash.sha256(normalized[0]).hex(), "normalized sha"
  Ok(())
}

test reproduce_persists_macho_and_elf_verdicts { |ctx|
  let uuid_a = bytes.from_ints([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15])?
  let uuid_b = bytes.from_ints([15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0])?
  let zero = bytes.zero(16)?
  let first = macho_uuid_image(uuid_a, null)?
  let relink = macho_uuid_image(uuid_b, null)?
  let clean = macho_uuid_image(zero, null)?
  let clean_len = clean.len()
  check_reproduce(ctx, "aarch64-apple-darwin", [first, first], [clean, clean], "bit-for-bit reproducible", [])?
  check_reproduce(
    ctx, "aarch64-apple-darwin", [first, relink], [clean, clean],
    "content identical outside Mach-O signing metadata (UUID and ad-hoc signature regenerate per link)", [],
  )?
  check_reproduce(
    ctx, "aarch64-apple-darwin", [relink, bytes.concat([relink, bytes.from_text("changed")])],
    [clean, clean],
    "content differs beyond signing metadata; not reproducible", [0, clean_len],
  )?
  let elf_first = support.standard_image()?
  let elf_second = bytes.concat([
    elf_first.slice(0, elf_first.len() - 20),
    bytes.from_ints([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19])?,
  ])
  let elf_clean = bytes.concat([elf_first.slice(0, elf_first.len() - 20), bytes.zero(20)?])
  check_reproduce(
    ctx, "x86_64-unknown-linux-musl", [elf_first, elf_second], [elf_clean, elf_clean],
    "content identical outside ELF build-ID (NT_GNU_BUILD_ID regenerates per link)", [],
  )?
}

test reproduce_diff_chunks { |ctx|
  let _ = ctx
  let data = support.repeated("abcdefgh", 1024)
  let first = bytes.from_text(data)
  let second_bytes = first
  assert compare_lib.differing_chunks(first, second_bytes) == [], "identical"
  let bigger = bytes.concat([first, bytes.from_text("abcd")])
  let chunks = compare_lib.differing_chunks(bytes.from_text("abc"), bigger)
  let _ = chunks
  let prefix_chunks = compare_lib.differing_chunks(first, bigger)
  assert prefix_chunks.len() == 2 and prefix_chunks[0] == 0 and prefix_chunks[1] == first.len(), f"{prefix_chunks.len()}"
  let one = bytes.from_text("abc")
  let two = bytes.from_text("abd")
  let different = compare_lib.differing_chunks(one, two)
  assert different == [0], f"{different.len()}"
  let short = compare_lib.differing_chunks(bytes.from_text("abc"), bytes.from_text("abcd"))
  assert short == [0, 3], f"{short.len()}"
}
