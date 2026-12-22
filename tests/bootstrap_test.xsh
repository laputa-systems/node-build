##! Bootstrap pins, lock agreement and tracked artifact hygiene.

use common
use hashing
use support

test bootstrap_locks_agree_on_runtime_revision { |ctx|
  let _ = ctx
  let root = support.repo_root()?
  let tasks_lock = (root / "bootstrap" / "buildlib-tasks.lock").read_text()?
  let xsht_lock = (root / "bootstrap" / "xsht-runtime.lock").read_text()?
  var revisions: Set[Str] = set.empty()
  var runtime_rows = 0
  var module_rows = 0
  var archive_rows = 0
  for line in tasks_lock.lines() {
    let fields = line.fields()
    if fields.len() == 5 {
      revisions = revisions.add(fields[4])
      runtime_rows += 1
    } else if fields.len() == 4 {
      assert fields[0] == "archive", line
      assert fields[1].starts_with("https://"), line
      assert hashing.is_sha256(fields[3]), line
      archive_rows += 1
    } else if fields.len() == 3 {
      assert fields[0] == "module", line
      assert fields[1].ends_with(".xsh"), line
      assert hashing.is_sha256(fields[2]), line
      module_rows += 1
    } else {
      test.fail(f"unexpected lock line: {line}")
    }
  }
  assert runtime_rows == 3, f"{runtime_rows}"
  assert archive_rows == 1, f"{archive_rows}"
  assert module_rows > 0, "no modules pinned"
  var xsht_rows = 0
  for line in xsht_lock.lines() {
    let fields = line.fields()
    assert fields.len() == 5, line
    revisions = revisions.add(fields[4])
    xsht_rows += 1
  }
  assert xsht_rows == 3, f"{xsht_rows}"
  assert revisions.to_list().len() == 1, "bootstrap locks disagree on the XSH runtime revision"
}

test python_bootstrap_and_packaging_inputs_are_gone { |ctx|
  let _ = ctx
  let root = support.repo_root()?
  assert !common.exists(root / "bootstrap" / "buildlib-run"), "buildlib-run remains"
  assert !common.exists(root / "bootstrap" / "python.lock"), "python.lock remains"
  assert !common.exists(root / "uv.lock"), "uv.lock remains"
  assert !common.exists(root / "pyproject.toml"), "pyproject remains"
  let sources = common.read_json(root / "sources.lock.json")?.require(Map[Any])?
  for item in common.field_list(sources, "inputs") {
    let entry = item.require(Map[Any])?
    assert common.field_text(entry, "name") != "laputa-buildlib", "buildlib wheel input remains"
  }
  let tools = common.read_json(root / ".github" / "tools.lock.json")?.require(Map[Any])?
  let tools_map = common.field_map(tools, "tools")
  assert !("cpython" in tools_map), "cpython tool pin remains"
  assert "git" in tools_map, "git tool pin removed"
  let tasks = (root / "bootstrap" / "buildlib-tasks").read_text()?
  assert "buildlib_tasks_main" in tasks, "bootstrap entry"
  assert (root / "bootstrap" / "buildlib-tasks").is_file()?, "bootstrap file"
  let lock = common.read_json(root / "bootstrap.lock.json")?.require(Map[Any])?
  assert common.field_text(common.field_map(lock, "host_requirements"), "build_python") == "3.15.1", "macos build python"
  assert common.field_text(common.field_map(lock, "linux_requirements"), "build_python") == "3.14.11", "linux build python"
}

test tracked_tree_has_no_python_controller_files { |ctx|
  let _ = ctx
  let root = support.repo_root()?
  let result = common.run_capture(["git", "ls-files"], cwd: root)?
  assert result.code == 0, result.stderr
  for line in result.stdout.lines() {
    assert !line.ends_with(".py"), f"tracked python file: {line}"
    assert line != "bootstrap/buildlib-run", "tracked buildlib-run"
    assert line != "bootstrap/python.lock", "tracked python.lock"
    assert line != "uv.lock", "tracked uv.lock"
  }
}
