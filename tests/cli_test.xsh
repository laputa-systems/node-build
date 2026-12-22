##! Process-boundary CLI behavior.

use support
use targets_lib

test explicit_unknown_target_fails_before_any_command { |ctx|
  let root = support.repo_root()?
  for command in [
    "doctor", "fetch", "build", "qualify", "package", "reproduce",
    "compare-reference", "assemble", "published-smoke", "check-budgets", "icu4x-archive",
  ] {
    let result = support.run_build(ctx, [command, "--target", "unknown"], root)?
    assert result.code == 2, f"{command}: {result.stderr}"
    assert result.stdout == "", f"{command}: {result.stdout}"
    assert "target not implemented: unknown" in result.stderr, result.stderr
    assert f"See build.xsh {command} --help" in result.stderr, result.stderr
  }
}

test assemble_rejects_unsupported_target_and_trims_lists { |ctx|
  let root = support.repo_root()?
  let result = support.run_build(ctx, ["assemble", "--target", "x86_64-unknown-linux-musl,unknown"], root)?
  assert result.code == 2, result.stderr
  assert result.stdout == "", result.stdout
  assert "assemble --target: target not implemented: unknown" in result.stderr, result.stderr
  let empty = support.run_build(ctx, ["assemble", "--target", ",  "], root)?
  assert empty.code == 2, empty.stderr
  assert empty.stderr == "error: no --target given\n", empty.stderr
  let spaced = support.run_build(ctx, ["assemble", "--target", "  x86_64-unknown-linux-musl, ,aarch64-apple-darwin "], root)?
  assert spaced.code == 2, spaced.stderr
  assert "refusing to assemble from a dirty checkout" in spaced.stderr or "missing packaged archive" in spaced.stderr, spaced.stderr
}

test parser_rejects_missing_and_unknown_arguments { |ctx|
  let root = support.repo_root()?
  for arguments in [
    [],
    ["unknown"],
    ["build", "--jobs", "not-a-number", "--target", "aarch64-apple-darwin"],
    ["build", "--cc-cache", "bad", "--target", "aarch64-apple-darwin"],
    ["doctor", "--unknown"],
    ["fetch", "--target"],
    ["controller-test", "--target", "x86_64-unknown-linux-musl"],
  ] {
    let shown = arguments.join(separator: " ")
    let result = support.run_build(ctx, arguments, root)?
    assert result.code == 2, f"{shown}: {result.stderr}"
    assert result.stdout == "", f"{shown}: {result.stdout}"
    assert "error:" in result.stderr, result.stderr
  }
}

test help_exits_zero_and_names_commands { |ctx|
  let root = support.repo_root()?
  let result = support.run_build(ctx, ["--help"], root)?
  assert result.code == 0, result.stderr
  assert "build.xsh" in result.stdout, result.stdout
  assert "doctor" in result.stdout and "assemble" in result.stdout, result.stdout
  let command_help = support.run_build(ctx, ["fetch", "--help"], root)?
  assert command_help.code == 0, command_help.stderr
  assert "--icu4x" in command_help.stdout, command_help.stdout
}

test targeted_commands_report_usage_for_unknown_native_and_options { |ctx|
  let root = support.repo_root()?
  let budgets = support.run_build(ctx, ["check-budgets", "--target", "aarch64-apple-darwin"], root)?
  assert budgets.code == 2 or budgets.code == 0, budgets.stderr
  let compare = support.run_build(ctx, [
    "compare-reference", "--target", "aarch64-apple-darwin", "--reference", "missing-reference",
  ], root)?
  assert compare.code == 2, compare.stderr
  assert compare.stdout == "", compare.stdout
  assert "error:" in compare.stderr, compare.stderr
}

test bench_cli_lists_workloads { |ctx|
  let root = support.repo_root()?
  let result = support.run_cli(ctx, "build.xsh", ["bench", "list"], root)?
  assert result.code == 0, result.stderr
  let lines = result.stdout.lines()
  assert lines.len() == 10, f"{lines.len()}"
  assert lines[0].starts_with("harness-tests: edit | harness |"), lines[0]
  assert "build-musl: full | build |" in result.stdout, result.stdout
  let _ = targets_lib.TRIPLES.len()
}
