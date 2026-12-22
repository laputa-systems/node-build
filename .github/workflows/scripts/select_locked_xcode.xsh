##! Point DEVELOPER_DIR at the Xcode version pinned in bootstrap.lock.json.

use common

proc select_xcode() -> Result[Unit, Error] {
  let root = fs.cwd()?.resolve()?
  let raw = common.read_json(root / "bootstrap.lock.json")?
  let lock = raw.require(Map[Any])?
  let toolchain = common.field_map(lock, "toolchain")
  let xcode = common.field_text(toolchain, "xcode")
  let developer_dir = Path(f"/Applications/Xcode_{xcode}.app/Contents/Developer")
  if !common.is_dir(developer_dir) {
    fail f"locked Xcode {xcode} is not installed at {developer_dir}"
  }
  let github_env = env.get_or("GITHUB_ENV", "")?
  if github_env == "" {
    fail "GITHUB_ENV is not set"
  }
  let destination = Path(github_env)
  let existing = if common.exists(destination) { destination.read_text()? } else { "" }
  destination.parent().mkdir(parents: true)?
  destination.write(existing + f"DEVELOPER_DIR={developer_dir.display()}\n")?
  print f"DEVELOPER_DIR={developer_dir.display()}"
  Ok(())
}

match select_xcode() {
  Ok(_) => { exit 0 }
  Err(failure) => {
    eprint $failure.message
    exit 1
  }
}
