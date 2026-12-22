##! Shared native-test helpers for the node-build suite.

use common
use elf_file
use macho_file

## One captured command result.
export type RunResult = {code: Int, stdout: Str, stderr: Str}

## The repository root of the test run.
export proc repo_root() -> Result[Path, Error] {
  fs.cwd()?.resolve()
}

## A fresh scratch directory owned by a test.
export proc scratch(ctx: TestContext, name: Str) -> Result[Path, Error] {
  let directory = test.temp_dir(ctx, name: name)?
  let nonce = hash.sha256(random.bytes(16)?).hex()[0..8]
  let path = directory / nonce
  path.mkdir(parents: true)?
  Ok(path)
}

## Write a text file, creating parent directories.
export proc write_text(path: Path, text: Str) -> Result[Unit, Error] {
  path.parent().mkdir(parents: true)?
  path.write(text)?
  Ok(())
}

## Repeat text a fixed number of times.
export pure repeated(text: Str, count: Int) -> Str {
  var output = ""
  for _ in range(count) {
    output += text
  }
  output
}

## Build a one-entry JSON object map.
export pure map_one(key: Str, value: Any) -> Map[Any] {
  var result: Map[Any] = {}
  result = result.set(key, value)
  result
}

## Build a two-entry JSON object map.
export pure map_two(first_key: Str, first_value: Any, second_key: Str, second_value: Any) -> Map[Any] {
  var result: Map[Any] = {}
  result = result.set(first_key, first_value)
  result = result.set(second_key, second_value)
  result
}

## Build a three-entry JSON object map.
export pure map_three(first_key: Str, first_value: Any, second_key: Str, second_value: Any, third_key: Str, third_value: Any) -> Map[Any] {
  var result: Map[Any] = {}
  result = result.set(first_key, first_value)
  result = result.set(second_key, second_value)
  result = result.set(third_key, third_value)
  result
}

## Decode a JSON object into a map.
export proc map_json(text: Str) -> Result[Map[Any], Error] {
  Ok(common.decode_json_text(text)?.require(Map[Any])?)
}

## One string-map entry.
export type StrPair = {key: Str, value: Str}

## Build a string map from key/value records.
export pure str_map(pairs: List[StrPair]) -> Map[Str] {
  var result: Map[Str] = {}
  for pair in pairs {
    result = result.set(pair.key, pair.value)
  }
  result
}

## Prefix the current PATH with `bin`.
export proc path_with(bin: Path) -> Result[Str, Error] {
  let current = env.get_or("PATH", "")?
  Ok(f"{bin.display()}:{current}")
}

## Run `sh bootstrap/buildlib-tasks CATALOG ...` and capture its result.
export proc run_cli(
  ctx: TestContext,
  catalog: Str,
  command_args: List[Str],
  cwd: Path,
) -> Result[RunResult, Error] {
  let _ = ctx
  let root = repo_root()?
  let script = root / "bootstrap" / "buildlib-tasks"
  let out = fs.tempfile()?
  let err = fs.tempfile()?
  let out_path = out.root.host_path()? / out.path
  let err_path = err.root.host_path()? / err.path
  var argv = ["sh", script.display(), catalog]
  for arg in command_args {
    argv += [arg]
  }
  let plan = process.command_argv(
    "sh", argv, cwd:, stdout: out_path, stderr: err_path,
  )
  let status = process.run(plan)?
  let code = if status.exited() {
    status.exit_code()?
  } else if status.signaled() {
    128 + status.signal_number()?
  } else {
    127
  }
  Ok(RunResult(code:, stdout: out_path.read_text()?, stderr: err_path.read_text()?))
}

## Run an XSH catalog script through the pinned bootstrap and capture its result.
export proc run_catalog(
  ctx: TestContext,
  script: Path,
  script_args: List[Str],
  cwd: Path,
) -> Result[RunResult, Error] {
  let _ = ctx
  let root = repo_root()?
  let bootstrap = root / "bootstrap" / "buildlib-tasks"
  let out = fs.tempfile()?
  let err = fs.tempfile()?
  let out_path = out.root.host_path()? / out.path
  let err_path = err.root.host_path()? / err.path
  var argv = ["sh", bootstrap.display(), script.display()]
  for arg in script_args {
    argv += [arg]
  }
  let plan = process.command_argv("sh", argv, cwd:, stdout: out_path, stderr: err_path)
  let status = process.run(plan)?
  let code = if status.exited() {
    status.exit_code()?
  } else if status.signaled() {
    128 + status.signal_number()?
  } else {
    127
  }
  Ok(RunResult(code:, stdout: out_path.read_text()?, stderr: err_path.read_text()?))
}

## Run an inline XSH snippet with this repository's scripts available.
export proc run_snippet(
  ctx: TestContext,
  source: Str,
  script_args: List[Str],
) -> Result[RunResult, Error] {
  let repo = repo_root()?
  let dir = scratch(ctx, "snippet")?
  for module in (repo / "scripts").glob("*.xsh")? {
    let link = dir / module.name()
    link.symlink(to: module)?
  }
  let script = dir / "snippet.xsh"
  script.write(source)?
  run_catalog(ctx, script, script_args, repo)
}

## Run the build controller with its arguments.
export proc run_build(
  ctx: TestContext,
  command_args: List[Str],
  cwd: Path,
) -> Result[RunResult, Error] {
  run_cli(ctx, "build.xsh", command_args, cwd)
}

## Build a synthetic ELF image for product-policy tests.
export proc build_image(
  machine: Int,
  etype: Int,
  interp: Str?,
  needed: List[Str],
  rpath: Str?,
  relro: Bool,
  bind_now: Bool,
  stack_flags: Int,
) -> Result[Bytes, Error] {
  let _ = machine
  let base = 4194304
  var strings: List[Str] = []
  strings += needed
  if let value = rpath {
    strings += [value]
  }
  var strtab = bytes.from_text("")
  var offsets: Map[Int] = {}
  var cursor = 0
  for part in strings {
    offsets = offsets.set(part, cursor)
    let encoded = bytes.from_text(part)
    strtab = bytes.concat([strtab, encoded, bytes.from_ints([0])?])
    cursor += encoded.len() + 1
  }
  let phnum = 6
  let header_size = 64 + 56 * phnum
  let interp_blob = if let text = interp {
    bytes.concat([bytes.from_text(text), bytes.from_ints([0])?])
  } else {
    bytes.from_text("")
  }
  var dynamic_count = needed.len() + (if rpath != null { 1 } else { 0 }) + 4
  if !bind_now {
    dynamic_count -= 1
  }
  let dynamic_offset = header_size + interp_blob.len()
  let dynamic_va = base + dynamic_offset
  let strtab_offset = dynamic_offset + 16 * dynamic_count
  let strtab_va = base + strtab_offset
  let note_offset = strtab_offset + strtab.len()
  let note = bytes.concat([
    bytes.pack_le(4, 4)?, bytes.pack_le(20, 4)?, bytes.pack_le(3, 4)?,
    bytes.from_text("GNU"), bytes.from_ints([0])?,
  ])
  var note_bytes = note
  for _ in range(20) {
    note_bytes = bytes.concat([note_bytes, bytes.from_ints([171])?])
  }
  let total = note_offset + note_bytes.len()
  var dynamic_blob = bytes.from_text("")
  for part in needed {
    dynamic_blob = bytes.concat([
      dynamic_blob, bytes.pack_le(elf_file.DT_NEEDED, 8)?, bytes.pack_le(offsets.get(part) ?? 0, 8)?,
    ])
  }
  if let value = rpath {
    dynamic_blob = bytes.concat([
      dynamic_blob, bytes.pack_le(elf_file.DT_RPATH, 8)?, bytes.pack_le(offsets.get(value) ?? 0, 8)?,
    ])
  }
  dynamic_blob = bytes.concat([dynamic_blob, bytes.pack_le(elf_file.DT_STRTAB, 8)?, bytes.pack_le(strtab_va, 8)?])
  dynamic_blob = bytes.concat([dynamic_blob, bytes.pack_le(elf_file.DT_STRSZ, 8)?, bytes.pack_le(strtab.len(), 8)?])
  if bind_now {
    dynamic_blob = bytes.concat([dynamic_blob, bytes.pack_le(elf_file.DT_FLAGS, 8)?, bytes.pack_le(elf_file.DF_BIND_NOW, 8)?])
  }
  dynamic_blob = bytes.concat([dynamic_blob, bytes.pack_le(elf_file.DT_NULL, 8)?, bytes.pack_le(0, 8)?])
  let blobs = bytes.concat([interp_blob, dynamic_blob, strtab, note_bytes])
  let _ = total
  let _ = blobs
  let ehdr = bytes.concat([
    bytes.from_ints([127, 69, 76, 70, 2, 1, 1, 0])?,
    bytes.zero(8)?,
    bytes.pack_le(etype, 2)?, bytes.pack_le(machine, 2)?, bytes.pack_le(1, 4)?,
    bytes.pack_le(4198400, 8)?, bytes.pack_le(64, 8)?, bytes.pack_le(0, 8)?,
    bytes.pack_le(0, 4)?, bytes.pack_le(64, 2)?, bytes.pack_le(56, 2)?,
    bytes.pack_le(phnum, 2)?, bytes.pack_le(0, 2)?, bytes.pack_le(0, 2)?, bytes.pack_le(0, 2)?,
  ])
  let phdrs = bytes.concat([
    elf_phdr(elf_file.PT_LOAD, elf_file.PF_R.bit_or(elf_file.PF_W), 0, base, total)?,
    elf_phdr(elf_file.PT_INTERP, elf_file.PF_R, header_size, base + header_size, interp_blob.len())?,
    elf_phdr(elf_file.PT_DYNAMIC, elf_file.PF_R.bit_or(elf_file.PF_W), dynamic_offset, dynamic_va, dynamic_blob.len())?,
    elf_phdr(elf_file.PT_NOTE, elf_file.PF_R, note_offset, base + note_offset, note_bytes.len())?,
    elf_phdr(
      if relro { elf_file.PT_GNU_RELRO } else { 0 },
      elf_file.PF_R, 0, base, 64,
    )?,
    elf_phdr(elf_file.PT_GNU_STACK, stack_flags, 0, 0, 0)?,
  ])
  Ok(bytes.concat([ehdr, phdrs, blobs]))
}

proc elf_phdr(ptype: Int, flags: Int, offset: Int, vaddr: Int, filesz: Int) -> Result[Bytes, Error] {
  bytes.concat([
    bytes.pack_le(ptype, 4)?, bytes.pack_le(flags, 4)?,
    bytes.pack_le(offset, 8)?, bytes.pack_le(vaddr, 8)?, bytes.pack_le(vaddr, 8)?,
    bytes.pack_le(filesz, 8)?, bytes.pack_le(filesz, 8)?, bytes.pack_le(4096, 8)?,
  ])
}

## The standard ELF fixture image.
export proc standard_image() -> Result[Bytes, Error] {
  build_image(
    elf_file.EM_X86_64, elf_file.ET_DYN, "/lib/ld-musl-x86_64.so.1",
    ["libc.musl-x86_64.so.1"], null, true, true, elf_file.PF_R.bit_or(elf_file.PF_W),
  )
}

## One LC_BUILD_VERSION load command.
export proc build_version_command(platform: Int = 1, minos: Int = 1703936, sdk: Int = 1769472) -> Result[Bytes, Error] {
  bytes.concat([
    bytes.pack_le(50, 4)?, bytes.pack_le(24, 4)?, bytes.pack_le(platform, 4)?,
    bytes.pack_le(minos, 4)?, bytes.pack_le(sdk, 4)?, bytes.pack_le(0, 4)?,
  ])
}

## One named load command.
export proc named_command(cmd: Int, name: Str) -> Result[Bytes, Error] {
  let encoded = bytes.concat([bytes.from_text(name), bytes.from_ints([0])?])
  let size = 12 + encoded.len()
  let padding_len = (8 - size % 8) % 8
  bytes.concat([
    bytes.pack_le(cmd, 4)?, bytes.pack_le(size + padding_len, 4)?, bytes.pack_le(12, 4)?,
    encoded, bytes.zero(padding_len)?,
  ])
}

## A synthetic Mach-O image from load commands.
export proc make_macho(
  commands: List[Bytes],
  cputype: Int = macho_file.CPU_TYPE_ARM64,
  filetype: Int = macho_file.MH_EXECUTE,
  flags: Int = macho_file.MH_PIE,
) -> Result[Bytes, Error] {
  var body = bytes.from_text("")
  for command in commands {
    body = bytes.concat([body, command])
  }
  let header = bytes.concat([
    bytes.pack_le(4277009103, 4)?, bytes.pack_le(cputype, 4)?, bytes.pack_le(3, 4)?,
    bytes.pack_le(filetype, 4)?, bytes.pack_le(commands.len(), 4)?,
    bytes.pack_le(body.len(), 4)?, bytes.pack_le(flags, 4)?, bytes.pack_le(0, 4)?,
  ])
  Ok(bytes.concat([header, body]))
}

## A fixture UUID load command.
export proc uuid_command(uuid: Bytes) -> Result[Bytes, Error] {
  bytes.concat([bytes.pack_le(macho_file.LC_UUID, 4)?, bytes.pack_le(24, 4)?, uuid])
}
