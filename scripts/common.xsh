##! Shared paths, JSON, process and string helpers for the node-build controller.

use archive
use hashing
use python_json
use safe_extract
use targets

## The message printed when an owned run is interrupted.
export const INTERRUPTED = "node-build: interrupted. Retry to start a fresh run with the pinned inputs."

## One captured command status.
export type RunStatus = {code: Int, stdout: Str, stderr: Str}

## Resolve the repository root from the entry script or the current directory.
export proc root() [fs, process, error] -> Result[Path, Error] {
  match process.script_path() {
    Ok(script) => {
      let resolved = script.resolve()?
      let parent = resolved.parent()
      if parent.name() == "scripts" {
        Ok(parent.parent())
      } else {
        Ok(parent)
      }
    }
    Err(_) => fs.cwd()
  }
}

## The build directory of one target.
export pure work_dir(root: Path, triple: Str) -> Path {
  root / "build" / triple
}

## The extracted cached Node source tree.
export pure source_dir(root: Path) -> Path {
  root / "build" / "src" / "node-v26.14.0"
}

## The install stage of one target.
export pure stage_dir(root: Path, triple: Str) -> Path {
  work_dir(root, triple) / "stage"
}

## The qualification directory of one target.
export pure qualify_dir(root: Path, triple: Str) -> Path {
  work_dir(root, triple) / "qualify"
}

## True when the path exists after following a final symlink.
export proc exists(path: Path) -> Bool {
  path.exists() ?? false
}

## True when the path exists without following a final symlink.
export proc lstat_exists(path: Path) -> Bool {
  match fs.stat(path, follow_symlinks: false) {
    Ok(_) => true
    Err(_) => false
  }
}

## True when the path is a regular file after following a final symlink.
export proc is_file(path: Path) -> Bool {
  match fs.stat(path, follow_symlinks: true) {
    Ok(info) => info.kind == "file"
    Err(_) => false
  }
}

## True when the path is a directory after following a final symlink.
export proc is_dir(path: Path) -> Bool {
  match fs.stat(path, follow_symlinks: true) {
    Ok(info) => info.kind == "dir"
    Err(_) => false
  }
}

## True when the path is a symlink.
export proc is_symlink(path: Path) -> Bool {
  path.is_symlink() ?? false
}

## Create a directory and its missing parents.
export proc ensure_dir(path: Path) -> Result[Unit, Error] {
  if !is_dir(path) {
    path.mkdir(parents: true)?
  }
  Ok(())
}

## Remove a file or directory tree when it exists.
export proc remove_path(path: Path) -> Result[Unit, Error] {
  if exists(path) or lstat_exists(path) {
    path.remove(missing_ok: true)?
  }
  Ok(())
}

## Resolve a path that may not exist: symlinks are followed in the part that does.
export proc resolve_loose(input: Path) [fs, error] -> Result[Path, Error] {
  if let Ok(found) = input.resolve() {
    return Ok(found)
  }
  let absolute = path.absolute(input)?
  var pending: List[Str] = []
  var current = absolute
  while true {
    if let Ok(resolved) = current.resolve() {
      var result = resolved
      var index = pending.len()
      while index > 0 {
        index -= 1
        let part = pending[index]
        if part == ".." {
          result = result.parent()
        } else if part != "." and part != "" {
          result = result / part
        }
      }
      return Ok(result)
    }
    let parent = current.parent()
    if parent == current {
      return Ok(absolute)
    }
    pending += [current.name()]
    current = parent
  }
  Ok(absolute)
}

proc hex4(value: Int) -> Str {
  let digits = "0123456789abcdef"
  var text = ""
  var rest = value
  for _ in range(4) {
    text = digits[rest % 16..rest % 16 + 1] + text
    rest = rest / 16
  }
  text
}

proc hex4_at(data: Bytes, offset: Int) -> Int? {
  if offset + 4 > data.len() {
    return null
  }
  var value = 0
  for index in range(4) {
    let byte = data.byte_at(offset + index) ?? 0
    let digit = if byte >= 48 and byte <= 57 {
      byte - 48
    } else if byte >= 97 and byte <= 102 {
      byte - 87
    } else if byte >= 65 and byte <= 70 {
      byte - 55
    } else {
      return null
    }
    value = value * 16 + digit
  }
  value
}

## Decode JSON text, mapping lone surrogate escapes to private-use scalars.
export proc decode_json_text(text: Str) -> Result[Any, Error] {
  let data = bytes.from_text(text)
  var output = bytes.from_text("")
  var index = 0
  while index < data.len() {
    let byte = data.byte_at(index) ?? 0
    if byte != 92 {
      output = bytes.concat([output, data.slice(index, 1)])
      index += 1
      continue
    }
    if index + 1 < data.len() and (data.byte_at(index + 1) ?? 0) == 117 {
      if let unit = hex4_at(data, index + 2) {
        if unit >= 55296 and unit <= 56319 {
          let paired = index + 12 <= data.len()
            and (data.byte_at(index + 6) ?? 0) == 92 and (data.byte_at(index + 7) ?? 0) == 117
          if paired {
            if let low = hex4_at(data, index + 8) {
              if low >= 56320 and low <= 57343 {
                output = bytes.concat([output, data.slice(index, 12)])
                index += 12
                continue
              }
            }
          }
          output = bytes.concat([output, bytes.from_text("\\u" + hex4(57344 + unit - 55296))])
          index += 6
          continue
        }
        if unit >= 56320 and unit <= 57343 {
          output = bytes.concat([output, bytes.from_text("\\u" + hex4(57344 + unit - 55296))])
          index += 6
          continue
        }
        output = bytes.concat([output, data.slice(index, 6)])
        index += 6
        continue
      }
    }
    if index + 1 < data.len() {
      output = bytes.concat([output, data.slice(index, 2)])
      index += 2
    } else {
      output = bytes.concat([output, data.slice(index, 1)])
      index += 1
    }
  }
  json.decode(output.utf8()?)
}

## Read and decode one JSON document.
export proc read_json(path: Path) -> Result[Any, Error] {
  let text = match path.read_text() {
    Ok(value) => value
    Err(failure) => { fail f"cannot read {path}: {failure.message}" }
  }
  match decode_json_text(text) {
    Ok(value) => Ok(value)
    Err(failure) => { fail f"cannot read {path}: {failure.message}" }
  }
}

## Write JSON with sorted keys, two-space indentation and a trailing newline.
export proc write_json_sorted(path: Path, value: Any) -> Result[Unit, Error] {
  let rendered = python_json.render(value)?
  path.parent().mkdir(parents: true)?
  path.write(rendered + "\n")?
  Ok(())
}

## Read a field from a JSON object with a fallback for absent keys.
export pure field(map: Map[Any], key: Str, fallback: Any = null) -> Any {
  if key in map {
    map.get(key) ?? fallback
  } else {
    fallback
  }
}

## Read a string field from a JSON object.
export pure field_text(map: Map[Any], key: Str, fallback: Str = "") -> Str {
  match field(map, key) {
    value is Str => value
    else => fallback
  }
}

## Read an object field from a JSON object, or an empty object.
export pure field_map(map: Map[Any], key: Str) -> Map[Any] {
  match field(map, key) {
    value is Map[Any] => value
    else => {
      var empty: Map[Any] = {}
      empty
    }
  }
}

## Read a list field from a JSON object, or an empty list.
export pure field_list(map: Map[Any], key: Str) -> List[Any] {
  match field(map, key) {
    value is List[Any] => value
    else => []
  }
}

## Keep the string items of a JSON list.
export pure strings(value: Any) -> List[Str] {
  match value {
    items is List[Any] => {
      var result: List[Str] = []
      for item in items {
        if item is Str {
          result += [item]
        }
      }
      result
    }
    else => []
  }
}

## Read a string list field from a JSON object.
export pure field_strings(map: Map[Any], key: Str) -> List[Str] {
  strings(field(map, key))
}

## Remove duplicate strings while keeping the first occurrence.
export pure dedupe(values: List[Str]) -> List[Str] {
  var seen: Set[Str] = set.empty()
  var result: List[Str] = []
  for value in values {
    if !(value in seen) {
      seen = seen.add(value)
      result += [value]
    }
  }
  result
}

## Sort strings.
export pure sorted_strings(values: List[Str]) -> List[Str] {
  values |> sort |> collect()
}

## Join names for a diagnostic, or say that there are none.
export pure listed(values: List[Str]) -> Str {
  if values.len() == 0 { "none" } else { values.join(separator: ", ") }
}

## Compare two JSON values structurally.
export pure json_same(left: Any, right: Any) -> Bool {
  (json.encode(left) ?? "!") == (json.encode(right) ?? "?")
}

## Render a Python list of strings for a record detail.
export pure python_str_list(values: List[Str]) -> Str {
  "[" + [targets.quoted(value) for value in values].join(separator: ", ") + "]"
}

proc byte_repr(data: Bytes) -> Result[Str, Error] {
  var text = "b'"
  for index in range(data.len()) {
    let value = data.byte_at(index) ?? 0
    if value == 39 {
      text = text + "\\'"
    } else if value == 92 {
      text = text + "\\\\"
    } else if value == 10 {
      text = text + "\\n"
    } else if value == 13 {
      text = text + "\\r"
    } else if value == 9 {
      text = text + "\\t"
    } else if value >= 32 and value < 127 {
      text = text + bytes.from_ints([value])?.utf8()?
    } else {
      let hex = "0123456789abcdef"
      text = text + "\\x" + hex[value / 16..value / 16 + 1] + hex[value % 16..value % 16 + 1]
    }
  }
  text + "'"
}

## Render a Python list of bytes for a record detail.
export proc python_bytes_list(values: List[Bytes]) -> Result[Str, Error] {
  var parts: List[Str] = []
  for value in values {
    parts += [byte_repr(value)?]
  }
  Ok("[" + parts.join(separator: ", ") + "]")
}

## Count non-overlapping occurrences of a substring.
export proc count_text(text: Str, needle: Str) -> Int {
  if needle == "" {
    return text.count_chars() + 1
  }
  var count = 0
  var remaining = text
  loop {
    let found = remaining.find(needle)
    if found == null {
      break
    }
    let index = found ?? 0
    count += 1
    remaining = remaining.byte_slice(index + needle.byte_len())
  }
  count
}

## Truncate text to a number of characters.
export pure truncate(value: Str, limit: Int) -> Str {
  if value.count_chars() <= limit {
    value
  } else {
    value[0..limit]
  }
}

## Convert one path or string command word to text.
export pure command_text(item: Any) -> Str {
  match item {
    value is Path => value.display()
    value is Str => value
    else => json.encode(item) ?? "?"
  }
}

## Convert command words to strings.
export pure command_words(command: List[Any]) -> List[Str] {
  [command_text(item) for item in command]
}

## Read every environment variable into a raw-byte map.
export proc current_environment() [env, error] -> Result[Map[Bytes], Error] {
  var kept: Map[Bytes] = {}
  for entry in env.entries()? {
    kept = kept.set(entry.name.utf8()?, entry.value)
  }
  Ok(kept)
}

## Add or replace a UTF-8 variable in a raw-byte environment map.
export pure environment_set(environment: Map[Bytes], name: Str, value: Str) -> Map[Bytes] {
  environment.set(name, bytes.from_text(value))
}

## Remove a variable from a raw-byte environment map.
export pure environment_remove(environment: Map[Bytes], name: Str) -> Map[Bytes] {
  if name in environment {
    environment.remove(name)
  } else {
    environment
  }
}

## Read a UTF-8 environment variable from a raw-byte map.
export pure environment_text(environment: Map[Bytes], name: Str, fallback: Str = "") -> Str {
  if name in environment {
    let value = environment.get(name) ?? bytes.from_text("")
    match value.utf8() {
      Ok(text) => text
      Err(_) => fallback
    }
  } else {
    fallback
  }
}

proc status_code(status: Status) -> Result[Int, Error] {
  if status.signaled() {
    return Ok(0 - status.signal_number()?)
  }
  if status.exited() {
    return Ok(status.exit_code()?)
  }
  Err(error.failure("command could not be started"))
}

proc wait_child(child: ProcessHandle, timeout_ms: Int?) -> Result[Status, Error] {
  if let limit = timeout_ms {
    let started = time.monotonic()?
    loop {
      let done = process.wait_timeout([child], 50ms)?
      if let completed = done {
        return Ok(completed.status)
      }
      let elapsed_ms = (time.monotonic()? - started) / 1000000
      if elapsed_ms >= limit {
        let _ = child.cancel(signal: "TERM", kill_after: 100ms)
        return Err(error.failure(f"command timed out after {limit} ms"))
      }
    }
  }
  loop {
    let done = process.wait_timeout([child], 200ms)?
    if let completed = done {
      return Ok(completed.status)
    }
  }
  Err(error.failure("command wait ended unexpectedly"))
}

proc capture_plan(words: List[Str], cwd: Path, env_map: Map[Bytes]?, out: Path, err: Path) -> Command {
  if let environment = env_map {
    process.command_argv(
      words[0], words, cwd:, env: environment, env_clear: true,
      stdout: out, stderr: err, new_session: true,
    )
  } else {
    process.command_argv(words[0], words, cwd:, stdout: out, stderr: err, new_session: true)
  }
}

proc log_plan(words: List[Str], cwd: Path, env_map: Map[Bytes]?, log: Path) -> Command {
  if let environment = env_map {
    process.command_argv(
      words[0], words, cwd:, env: environment, env_clear: true,
      stdout: log, stderr: log, stdout_append: true, stderr_append: true, new_session: true,
    )
  } else {
    process.command_argv(
      words[0], words, cwd:, stdout: log, stderr: log,
      stdout_append: true, stderr_append: true, new_session: true,
    )
  }
}

proc inherit_plan(words: List[Str], cwd: Path, env_map: Map[Bytes]?) -> Command {
  if let environment = env_map {
    process.command_argv(words[0], words, cwd:, env: environment, env_clear: true, new_session: true)
  } else {
    process.command_argv(words[0], words, cwd:, new_session: true)
  }
}

## Run a command, capturing stdout and stderr and returning its status.
export proc run_capture(
  command: List[Str],
  cwd: Path? = null,
  env_map: Map[Bytes]? = null,
  timeout_ms: Int? = null,
) -> Result[RunStatus, Error] {
  let words = command
  let out_file = fs.tempfile()?
  let err_file = fs.tempfile()?
  let out_path = out_file.root.host_path()? / out_file.path
  let err_path = err_file.root.host_path()? / err_file.path
  let plan = capture_plan(words, cwd ?? Path("."), env_map, out_path, err_path)
  let child = spawn plan ?
  let status = wait_child(child, timeout_ms)?
  let code = status_code(status)?
  Ok(RunStatus(
    code: code,
    stdout: out_path.read_bytes()?.decode_lossy(),
    stderr: err_path.read_bytes()?.decode_lossy(),
  ))
}

## Run a command whose combined output is written to `log`.
export proc run_logged(
  command: List[Str],
  log: Path,
  cwd: Path? = null,
  env_map: Map[Bytes]? = null,
  timeout_ms: Int? = null,
) -> Result[Int, Error] {
  log.parent().mkdir(parents: true)?
  log.write("")?
  let words = command
  let plan = log_plan(words, cwd ?? Path("."), env_map, log)
  let child = spawn plan ?
  let status = wait_child(child, timeout_ms)?
  status_code(status)
}

## Run a command with inherited output.
export proc run_inherited(
  command: List[Str],
  cwd: Path? = null,
  env_map: Map[Bytes]? = null,
  timeout_ms: Int? = null,
) -> Result[Int, Error] {
  let words = command
  let plan = inherit_plan(words, cwd ?? Path("."), env_map)
  let child = spawn plan ?
  let status = wait_child(child, timeout_ms)?
  status_code(status)
}

## Run a command and return its combined stdout and stderr, failing on a nonzero status.
export proc run_output(
  command: List[Str],
  cwd: Path? = null,
  env_map: Map[Bytes]? = null,
  timeout_ms: Int? = null,
) -> Result[Str, Error] {
  let result = run_capture(command, cwd:, env_map:, timeout_ms:)?
  if result.code != 0 {
    let shown = command.join(separator: " ")
    let detail = result.stderr.trim()
    fail f"{shown} failed: {detail}"
  }
  Ok(result.stdout + result.stderr)
}

## True when the path is an executable regular file.
export proc is_executable(path: Path) -> Bool {
  match fs.stat(path, follow_symlinks: true) {
    Ok(info) => info.kind == "file" and info.mode.bit_and(0o111) != 0
    Err(_) => false
  }
}

## Find an executable on PATH, or null.
export proc which(name: Str, path_value: Str? = null) [env, fs, error] -> Result[Str?, Error] {
  if "/" in name {
    let candidate = Path(name)
    return Ok(candidate.display()) when is_executable(candidate)
    return Ok(null)
  }
  let search = if let supplied = path_value { supplied } else { env.get_or("PATH", "")? }
  for entry in search.split(separator: ":") {
    let directory = if entry == "" { "." } else { entry }
    let candidate = Path(directory) / name
    if is_executable(candidate) {
      return Ok(candidate.display())
    }
  }
  Ok(null)
}

## Create a scratch directory under `parent` with `prefix` and a random suffix.
export proc mkdtemp(prefix: Str, parent: Path) [fs, env, error] -> Result[Path, Error] {
  parent.mkdir(parents: true)?
  var attempt = 0
  while attempt < 100 {
    let nonce = hash.sha256(random.bytes(16)?).hex()[0..12]
    let candidate = parent / f"{prefix}{nonce}"
    match candidate.mkdir() {
      Ok(_) => { return Ok(candidate) }
      Err(failure) if failure.errno == 17 => {}
      Err(failure) => { return Err(failure) }
    }
    attempt += 1
  }
  Err(error.failure("could not create a temporary directory"))
}

# Reject archive links and special members before extraction.
proc check_archive_members(archive_path: Path) -> Result[Unit, Error] {
  let magic = archive_path.read_prefix(4)?
  let zip_magic = bytes.from_ints([80, 75, 3, 4])?
  if magic == zip_magic {
    let entries = archive.list(archive_path, .Zip)? |> collect()
    for entry in entries {
      match entry.kind {
        archive.EntryKind.File => {}
        archive.EntryKind.Directory => {}
        archive.EntryKind.Symlink => { fail f"archive contains link: {entry.path.display()}" }
        archive.EntryKind.Hardlink => { fail f"archive contains link: {entry.path.display()}" }
        else => { fail f"unsupported archive member: {entry.path.display()}" }
      }
    }
  } else {
    let entries = archive.list(archive_path, .Tar, compression: .Auto)? |> collect()
    for entry in entries {
      match entry.kind {
        archive.EntryKind.File => {}
        archive.EntryKind.Directory => {}
        archive.EntryKind.Symlink => { fail f"archive contains link: {entry.path.display()}" }
        archive.EntryKind.Hardlink => { fail f"archive contains link: {entry.path.display()}" }
        else => { fail f"unsupported archive member: {entry.path.display()}" }
      }
    }
  }
  Ok(())
}

## Extract a tar or zip archive refusing links and unsafe members.
export proc safe_extract_archive(archive_path: Path, destination: Path) [fs, error] -> Result[Unit, Error] {
  check_archive_members(archive_path)?
  destination.mkdir(parents: true)?
  let magic = archive_path.read_prefix(4)?
  let zip_magic = bytes.from_ints([80, 75, 3, 4])?
  if magic == zip_magic {
    archive.extract(archive_path, destination, .Zip, collision: .Replace, links: .Refuse, special: .Refuse, modes: .Plain)
  } else {
    archive.extract(archive_path, destination, .Tar, compression: .Auto, collision: .Replace, links: .Refuse, special: .Refuse, modes: .Plain)
  }
}

proc trim_trailing_newlines(value: Str) -> Str {
  var text = value
  while text.ends_with("\n") {
    text = text[0..text.count_chars() - 1]
  }
  text
}

proc git_run(root: Path, command: Str, arguments: List[Str]) -> Result[RunStatus, Error] {
  var argv: List[Str] = ["git", command]
  argv += arguments
  match run_capture(argv, cwd: root, timeout_ms: 60000) {
    Ok(result) => Ok(result)
    Err(_) => { fail f"git {command} timed out" }
  }
}

## Read the checkout root and HEAD revision of a Git repository.
export proc git_revision(root: Path) -> Result[Str, Error] {
  let completed = git_run(root, "rev-parse", ["--show-toplevel", "HEAD"])?
  if completed.code != 0 {
    fail "not a git checkout"
  }
  let trimmed = trim_trailing_newlines(completed.stdout)
  let parts = trimmed.split(separator: "\n")
  if parts.len() < 2 {
    fail "not a git checkout"
  }
  let last = parts.len() - 1
  let checkout_text = parts[0..last].join(separator: "\n")
  let revision = parts[last]
  let checkout_stat = match fs.stat(Path(checkout_text), follow_symlinks: true) {
    Ok(info) => info
    Err(_) => { fail "not a git checkout root" }
  }
  let root_stat = match fs.stat(root, follow_symlinks: true) {
    Ok(info) => info
    Err(_) => { fail "not a git checkout root" }
  }
  if checkout_stat.dev != root_stat.dev or checkout_stat.ino != root_stat.ino {
    fail "not a git checkout root"
  }
  Ok(revision)
}

## True when a Git checkout has uncommitted changes or untracked files.
export proc git_dirty(root: Path) -> Result[Bool, Error] {
  let completed = git_run(root, "status", ["--porcelain", "--untracked-files=all"])?
  if completed.code != 0 {
    fail "git status failed"
  }
  Ok(completed.stdout.trim() != "")
}

## The HEAD revision when the checkout is clean, otherwise null.
export proc clean_build_revision(root: Path) -> Result[Str?, Error] {
  let revision = match git_revision(root) {
    Ok(found) => found
    Err(_) => { return Ok(null) }
  }
  match git_dirty(root) {
    Ok(dirty) => if dirty { Ok(null) } else { Ok(revision) }
    Err(_) => Ok(null)
  }
}

## Record a handled signal for the deferred re-raise; a repeat kills this process at once.
export proc record_signal(marker: Path, signal: Str) [fs, process, error] -> Result[Unit, Error] {
  if marker.exists()? {
    process.set_signal_action(signal, "default")?
    unix.exec(process.command_argv("kill", ["kill", "-s", signal, f"{process.current_pid()?}"]))
  }
  marker.write(signal)?
  Ok(())
}

## Print the interruption note and end this process by the recorded signal.
export proc reraise(marker: Path) [fs, process, error] -> Result[Unit, Error] {
  if !(marker.exists() ?? false) {
    return Ok()
  }
  let signal = marker.read_text()?
  marker.remove()?
  eprint $INTERRUPTED
  process.set_signal_action(signal, "default")?
  unix.exec(process.command_argv("kill", ["kill", "-s", signal, f"{process.current_pid()?}"]))
}
