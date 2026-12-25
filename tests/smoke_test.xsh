##! Smoke probes, help footer and addon/exclusion checks.

use common
use qualify_lib
use support

proc write_script(path: Path, source: Str) -> Result[Unit, Error] {
  support.write_text(path, source)?
  path.chmod(0o755)?
  Ok(())
}

test run_node_passes_workdir_environment_and_status { |ctx|
  let root = support.scratch(ctx, "run-node")?
  (root / "owner fixture").write("")?
  let program = root / "node fixture"
  let script = r"""#!/bin/sh -e
test -f "owner fixture"
printf "%s:%s" "$TEST_SMOKE_RUNNER" "$1"
printf "probe stderr" >&2
exit 7
"""
  write_script(program, script)?
  let env_map = common.environment_set(common.current_environment()?, "TEST_SMOKE_RUNNER", "inherited")
  let result = qualify_lib.run_node(program, ["two words"], root, env_map:) ?
  assert result.code == 7, f"{result.code}"
  assert result.stdout == "inherited:two words", result.stdout
  assert result.stderr == "probe stderr", result.stderr
  let sleeper = root / "sleeper"
  write_script(sleeper, "#!/bin/sh\nexec sleep 1\n")?
  match qualify_lib.run_node(sleeper, [], root, timeout_ms: 100) {
    Ok(_) => test.fail("slow probe accepted")
    Err(failure) => assert "timed out" in failure.message, failure.message
  }
}

test version_and_help_footer_probe_statuses_and_contents { |ctx|
  let root = support.scratch(ctx, "help")?
  let work = root / "work"
  work.mkdir(parents: true)?
  let help_text = "Usage: node [options]\n" + qualify_lib.OWNED_FOOTER + "\n"
  (work / "help.-h").write(help_text)?
  (work / "help.--help").write(help_text)?
  let node = root / "node fixture"
  let script = r"""#!/bin/sh -e
case "$1" in
  --version) cat version; if [ -t 1 ] && [ -f footer ]; then cat footer; fi;;
  -h|--help) cat "help.$1";;
  -p) test "$2" = 'JSON.stringify({answer:42})'; cat evaluate;;
  --completion-bash) cat completion;;
  *) exit 8;;
esac
if [ -f "stderr.$1" ]; then cat "stderr.$1" >&2; fi
if [ -f "status.$1" ]; then exit "$(cat "status.$1")"; fi
"""
  write_script(node, script)?
  (work / "version").write("v26.14.0\n")?
  (work / "footer").write(qualify_lib.OWNED_FOOTER + "\n")?
  (work / "evaluate").write("{\"answer\":42}\n")?
  (work / "completion").write("complete -F _node node\n")?
  assert qualify_lib.check_version(node, work, work)? == "v26.14.0", "version"
  assert qualify_lib.check_help_footer(node, work, work)? == "help footer, version, JSON and completion ok", "footer"
  for item in [
    {file: "help.-h", content: help_text.replace("Usage: node", with: "options"), error: "-h footer or help unexpected"},
    {file: "help.--help", content: "header\n" + help_text, error: "-h and --help differ"},
    {file: "help.-h", content: help_text + help_text, error: "-h footer or help unexpected"},
    {file: "version", content: "v26.12.0\n", error: "unexpected output for --version"},
    {file: "footer", content: "", error: "unexpected terminal output for --version"},
    {file: "evaluate", content: "{\"answer\":41}\n", error: "unexpected output for -p"},
    {file: "completion", content: qualify_lib.OWNED_FOOTER, error: "completion output unexpected"},
  ] {
    let target = work / item.file
    let original = target.read_text()?
    target.write(item.content)?
    match qualify_lib.check_help_footer(node, work, work) {
      Ok(_) => test.fail(f"{item.file} invalid accepted")
      Err(failure) => assert item.error in failure.message, failure.message
    }
    target.write(original)?
  }
  (work / "version").remove()?
  match qualify_lib.check_version(node, work, work) {
    Ok(_) => test.fail("missing version accepted")
    Err(failure) => assert "--version failed:" in failure.message, failure.message
  }
}

test architecture_fs_and_inline_probes { |ctx|
  let root = support.scratch(ctx, "probes")?
  let work = root / "work"
  (work / "smoke").mkdir(parents: true)?
  let node = root / "node"
  let script = r"""#!/bin/sh
case "$1" in
  -p) printf 'x64/linux\n'; exit 0;;
  -e) printf 'cjs+esm ok\ndns+tcp ok\nhttp ok\nhttps ok\ncrypto ok\ncompression ok\nfetch ok\nintl ok\nworkers ok\nsegmenter ok\nCJK: ["今日","は","天気"]\n'; exit 0;;
  *) printf 'workers ok\n'; exit 0;;
esac
"""
  write_script(node, script)?

  assert qualify_lib.check_arch(node, work, work, "x86_64-unknown-linux-musl")? == "x64/linux", "arch"
  assert qualify_lib.check_modules(node, work, work)? == "cjs+esm ok", "modules"
  assert qualify_lib.check_dns_tcp(node, work, work)? == "dns+tcp ok", "dns"
  assert qualify_lib.check_http(node, work, work)? == "http ok", "http"
  assert qualify_lib.check_https(node, work, work)? == "trusted accepted, untrusted rejected", "https"
  assert qualify_lib.check_crypto(node, work, work)? == "webcrypto vector + aes-gcm roundtrip", "crypto"
  assert qualify_lib.check_compression(node, work, work)? == "zlib + brotli roundtrips", "compression"
  assert qualify_lib.check_fetch_streams(node, work, work)? == "fetch ok", "fetch"
  assert qualify_lib.check_intl(node, work, work)? == "en-US currency + weekday", "intl"
  assert qualify_lib.check_workers_child(node, work, work)? == "worker + child ok", "workers"
  assert qualify_lib.check_intl_segmenter(node, work, work)? == "grapheme 3, word segments 5 (words 2), CJK stock boundaries", "segmenter"
  let startup = qualify_lib.check_startup(node, work, work)?
  assert startup.starts_with("cold start "), "startup"
  let bad_arch = root / "bad-arch"
  write_script(bad_arch, "#!/bin/sh\nprintf 'x64/linux\\n'; printf 'fixture failure\\n' >&2; exit 7\n")?
  match qualify_lib.check_arch(bad_arch, work, work, "x86_64-unknown-linux-musl") {
    Ok(_) => test.fail("failed arch accepted")
    Err(failure) => assert "identity probe failed (7): fixture failure" in failure.message, failure.message
  }
  let segment = root / "segment"
  write_script(segment, r"""#!/bin/sh
printf 'segmenter ok\nCJK: ["今日は天気"]\n'
""")?
  assert qualify_lib.check_intl_segmenter(segment, work, work)? == "grapheme 3, word segments 5 (words 2), CJK known small-ICU difference: 1 segment (stock: 3)", "cjk diff"
  let bad_segment = root / "bad-segment"
  write_script(bad_segment, "#!/bin/sh\nprintf 'segmenter ok\\nCJK: [\"今日は\",\"天気\"]\\n'\n")?
  match qualify_lib.check_intl_segmenter(bad_segment, work, work) {
    Ok(_) => test.fail("unexpected boundaries accepted")
    Err(failure) => assert "unexpected CJK boundaries" in failure.message, failure.message
  }
}

test fs_async_and_node_test_probes { |ctx|
  let root = support.scratch(ctx, "fs-probe")?
  let work = root / "work"
  work.mkdir(parents: true)?
  let fixtures = root / "fixtures"
  let smoke_dir = fixtures / "smoke"
  smoke_dir.mkdir(parents: true)?
  (smoke_dir / "report").write("TAP version 13\nok 1 - fixture\n1..1\n# tests 1\n# pass 1\n# fail 0\n")?
  let node = root / "node"
  let script = r"""#!/bin/sh -e
case "$1" in
  -e) shift; printf 'x%.0s' $(seq 1 1000) 2>/dev/null || { i=0; while [ $i -lt 1000 ]; do printf 'x'; i=$((i+1)); done; }; exit 0;;
  --test) cat report; exit 0;;
  *) exit 8;;
esac
"""
  write_script(node, script)?
  let fs_result = qualify_lib.check_fs_async(node, work, fixtures)?
  assert fs_result == "fs ok", fs_result
  assert qualify_lib.check_node_test(node, work, fixtures)? == "pass 1", "node test"
  (smoke_dir / "report").write("# pass 10\n")?
  match qualify_lib.check_node_test(node, work, fixtures) {
    Ok(_) => test.fail("wrong pass count accepted")
    Err(failure) => assert "node:test unexpected output" in failure.message, failure.message
  }
  let bad_fs = root / "bad-fs"
  write_script(bad_fs, "#!/bin/sh\nprintf 'y'; exit 0\n")?
  match qualify_lib.check_fs_async(bad_fs, work, fixtures) {
    Ok(_) => test.fail("mismatched readback accepted")
    Err(failure) => assert "unexpected data" in failure.message, failure.message
  }
}

test excluded_payload_and_napi_addon_compile { |ctx|
  let root = support.scratch(ctx, "addon")?
  let work = root / "work"
  let install = root / "install"
  (work / "smoke").mkdir(parents: true)?
  (install / "bin").mkdir(parents: true)?
  let node = root / "node"
  let script = r"""#!/bin/sh -e
case "$1" in
  --help) printf 'Usage: node\n'; exit 0;;
  -e) test -f addon.node; printf 'addon ok\n'; exit 0;;
  *) exit 8;;
esac
"""
  write_script(node, script)?
  let compiler = root / "g++"
  let compiler_script = r"""#!/bin/sh -e
printf '%s\n' "$@" > "$FIXTURE_ARGUMENTS"
for arg do destination="$arg"; done
printf 'addon fixture' > "$destination"
"""
  write_script(compiler, compiler_script)?
  let headers = root / "shipped headers"
  let args_file = root / "compiler-args"
  let smoke_dir = root / "fixtures" / "smoke"
  smoke_dir.mkdir(parents: true)?
  (smoke_dir / "addon.cc").write("fixture")?
  let old_path = env.get_or("PATH", "")?
  let path_env = f"{root.display()}:{old_path}"
  env ({PATH: path_env, FIXTURE_ARGUMENTS: args_file.display()}) {
    assert qualify_lib.check_exclusions(node, work, root / "fixtures", install)? == "npm/npx absent, --help ok", "exclusions"
    assert qualify_lib.check_napi_addon(node, work, root / "fixtures", headers, "x86_64-unknown-linux-musl")? == "compiled against shipped headers and loaded", "addon"
    assert (work / "addon.node").read_bytes()? == bytes.from_text("addon fixture"), "addon bytes"
    let args = args_file.read_text()?.lines()
    assert args[0] == "-shared" and args[1] == "-fPIC", args.join(separator: ",")
    assert args[2] == f"-I{headers.display()}", args.join(separator: ",")
  }?
  (install / "bin" / "npm").write("unexpected")?
  match qualify_lib.check_exclusions(node, work, root / "fixtures", install) {
    Ok(_) => test.fail("npm accepted")
    Err(failure) => assert failure.message == "excluded payload present: bin/npm", failure.message
  }
  (install / "bin" / "npm").remove()?
  fs.symlink(Path("missing-program"), install / "bin" / "npx")?
  match qualify_lib.check_exclusions(node, work, root / "fixtures", install) {
    Ok(_) => test.fail("dangling npx accepted")
    Err(failure) => assert failure.message == "excluded payload present: bin/npx", failure.message
  }
}
