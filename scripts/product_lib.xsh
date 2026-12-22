##! Product validation, ELF/Mach-O policy and relocation checks.

use common
use elf_file
use macho_file
use targets_lib

## One product gate finding.
export type ProductFinding = {name: Str, ok: Bool, detail: Str}

## One relocation verification finding.
export type RelocationFinding = {name: Str, ok: Bool, detail: Str}

const REQUIRED_FILES = ["bin/node", "LICENSE"]
const REQUIRED_HEADERS = ["node_api.h", "node.h"]
const ABSENT_PATHS = ["bin/npm", "bin/npx", "lib/node_modules"]

const ALLOWED_NEEDED = [
  "libc.musl-x86_64.so.1",
  "libc.musl-aarch64.so.1",
  "libstdc++.so.6",
  "libgcc_s.so.1",
  "libatomic.so.1",
  "libm.so.6",
  "libpthread.so.0",
  "libdl.so.2",
]

## The expected musl interpreter for an x86_64 Linux image.
export const EXPECTED_INTERP_X86_64 = "/lib/ld-musl-x86_64.so.1"

pure remove_prefix(text: Str, prefix: Str) -> Str {
  if text.starts_with(prefix) {
    text.byte_slice(prefix.byte_len())
  } else {
    text
  }
}

## The expected ELF interpreter for a Linux machine.
export proc expected_interpreter(machine: Str) -> Result[Str?, Error] {
  for triple in targets_lib.TRIPLES {
    let candidate = targets_lib.target_for_triple(triple)?
    if candidate.is_linux and candidate.machine == machine {
      return Ok(candidate.musl_loader)
    }
  }
  Ok(null)
}

## The musl libc SONAME for a Linux machine.
export proc musl_libc(machine: Str) -> Result[Str?, Error] {
  let loader = expected_interpreter(machine)?
  if let found = loader {
    let name = Path(found).name()
    Ok("libc." + remove_prefix(name, "ld-"))
  } else {
    Ok(null)
  }
}

## True when the machine has a Linux target policy.
export proc is_elf_machine(machine: Str) -> Result[Bool, Error] {
  let target = expected_interpreter(machine)?
  Ok(target != null)
}

## True when an ELF NEEDED entry is allowed.
export pure allowed_dependency(name: Str) -> Bool {
  name in ALLOWED_NEEDED
}

## Lexically normalize a POSIX path.
export pure normpath(value: Str) -> Str {
  let absolute = value.starts_with("/")
  var parts: List[Str] = []
  for part in value.split(separator: "/") {
    if part == "" or part == "." {
      continue
    }
    if part == ".." {
      if parts.len() > 0 and parts[parts.len() - 1] != ".." {
        parts = parts[0..parts.len() - 1]
      } else if !absolute {
        parts += [part]
      }
    } else {
      parts += [part]
    }
  }
  let body = parts.join(separator: "/")
  if absolute {
    if body == "" { "/" } else { "/" + body }
  } else if body == "" {
    "."
  } else {
    body
  }
}

## True when `path` is inside `root` lexically.
export pure path_inside_root(path: Path, root: Path) -> Bool {
  let path_text = path.display()
  let root_text = root.display()
  if !path_text.starts_with("/") or !root_text.starts_with("/") {
    return false
  }
  let normalized_path = normpath(path_text)
  let normalized_root = normpath(root_text)
  if normalized_path == normalized_root {
    return true
  }
  if normalized_root == "/" {
    return normalized_path.starts_with("/")
  }
  normalized_path.starts_with(normalized_root + "/")
}

## Resolve an image path reference inside the install tree.
export proc resolve_image_path(
  value: Str, image: Path, install: Path, executable: Path? = null,
) -> Result[Path?, Error] {
  var candidate: Path? = null
  if value == "@loader_path" {
    candidate = image.parent()
  } else if value.starts_with("@loader_path/") {
    candidate = image.parent() / value.byte_slice("@loader_path/".byte_len())
  } else if value == "@executable_path" {
    if let exe = executable { candidate = exe.parent() } else { return Ok(null) }
  } else if value.starts_with("@executable_path/") {
    if let exe = executable {
      candidate = exe.parent() / value.byte_slice("@executable_path/".byte_len())
    } else {
      return Ok(null)
    }
  } else if value.starts_with("/") {
    candidate = Path(value)
  } else {
    return Ok(null)
  }
  if let start = candidate {
    let resolved = common.resolve_loose(start)?
    if path_inside_root(resolved, install) {
      Ok(resolved)
    } else {
      Ok(null)
    }
  } else {
    Ok(null)
  }
}

## Resolve the directories an rpath searches for one image.
export proc rpath_directories(
  rpath: Str, image: Path, install: Path, executable_images: List[Path],
) -> Result[List[Path?], Error] {
  if rpath == "@loader_path" or rpath.starts_with("@loader_path/") {
    return Ok([resolve_image_path(rpath, image, install)?])
  }
  if rpath == "@executable_path" or rpath.starts_with("@executable_path/") {
    var found: List[Path?] = []
    for executable in executable_images {
      found += [resolve_image_path(rpath, image, install, executable)?]
    }
    return Ok(found)
  }
  Ok([])
}

## True when a load path names a normalized system library location.
export pure system_load_path(value: Str) -> Bool {
  if !value.starts_with("/usr/lib/") and !value.starts_with("/System/Library/") {
    return false
  }
  normpath(value) == value
}

## Validate the required layout entries of an install tree.
export proc validate_layout(install_root: Path) -> Result[List[ProductFinding], Error] {
  var findings: List[ProductFinding] = []
  for relative in REQUIRED_FILES {
    let present = common.is_file(install_root / relative)
    findings += [ProductFinding(name: f"layout-{relative}", ok: present, detail: if present { "present" } else { "missing" })]
  }
  let include = install_root / "include" / "node"
  for header in REQUIRED_HEADERS {
    let present = common.is_file(include / header)
    findings += [ProductFinding(name: f"header-{header}", ok: present, detail: if present { "present" } else { "missing" })]
  }
  for relative in ABSENT_PATHS {
    let absent = !common.lstat_exists(install_root / relative)
    findings += [ProductFinding(name: f"absent-{relative}", ok: absent, detail: if absent { "absent" } else { "must not ship" })]
  }
  Ok(findings)
}

proc is_fat(path: Path) -> Bool {
  match path.read_prefix(4) {
    Ok(magic) => magic in [
      bytes.from_ints([202, 254, 186, 190])?,
      bytes.from_ints([190, 186, 254, 202])?,
      bytes.from_ints([202, 254, 186, 191])?,
      bytes.from_ints([191, 186, 254, 202])?,
    ]
    Err(_) => false
  }
}

pure bucket_detail(entries: List[Str]) -> Str {
  if entries.len() == 0 {
    return "ok"
  }
  let count = if entries.len() > 5 { 5 } else { entries.len() }
  entries[0..count].join(separator: "; ")
}

proc bucket(name: Str, entries: List[Str]) -> ProductFinding {
  ProductFinding(name:, ok: entries.len() == 0, detail: bucket_detail(entries))
}

proc relative_display(path: Path, base: Path) -> Str {
  path.relative_to(base).display()
}

## Check every Mach-O image in a macOS install tree.
export proc macho_tree_checks(
  install: Path, machine: Str, deployment_target: Str,
) [fs, process, time, error] -> Result[List[ProductFinding], Error] {
  let resolved_install = install.resolve()?
  let images = macho_file.find_machos(resolved_install)?
  var universal: List[Path] = []
  let entries = fs.walk(resolved_install, gitignore: false, hidden: true)?.collect()
  for entry in entries {
    if entry.kind == "file" and is_fat(entry.path) {
      universal += [entry.path]
    }
  }
  universal = universal |> sort-by { |path| path.display() } |> collect()
  let universal_names = [relative_display(path, resolved_install) for path in universal]
  var findings: List[ProductFinding] = [
    ProductFinding(name: "macho-image-count", ok: images.len() > 0, detail: f"{images.len()} images"),
    ProductFinding(
      name: "macho-no-universal", ok: universal.len() == 0,
      detail: if universal.len() > 0 { "universal: " + universal_names.join(separator: ", ") } else { "no fat images" },
    ),
  ]
  var executables: List[Path] = []
  for image in images {
    match macho_file.read_header(image) {
      Ok(header) => {
        if macho_file.kind_name(header.filetype) == "execute" {
          executables += [image]
        }
      }
      Err(failure) => {
        findings += [ProductFinding(name: "macho-parse", ok: false, detail: common.truncate(failure.message, 200))]
        return Ok(findings)
      }
    }
  }
  let node_image = resolved_install / "bin" / "node"
  let present = node_image in executables
  findings += [ProductFinding(
    name: "macho-required-images", ok: present,
    detail: if present { "bin/node present" } else { "missing executable: bin/node" },
  )]
  var arch_entries: List[Str] = []
  var platform_entries: List[Str] = []
  var minos_entries: List[Str] = []
  var deps_entries: List[Str] = []
  var unresolved_deps: List[Str] = []
  var rpath_entries: List[Str] = []
  var unresolved_rpaths: List[Str] = []
  var signature_entries: List[Str] = []
  var non_pie_entries: List[Str] = []
  var version_entries: List[Str] = []
  for image in images {
    let name = relative_display(image, resolved_install)
    let header = match macho_file.read_header(image) {
      Ok(found) => found
      Err(failure) => {
        version_entries += [f"{name}: {failure.message}"]
        continue
      }
    }
    let deps = match macho_file.dependencies(image) {
      Ok(found) => found
      Err(failure) => {
        version_entries += [f"{name}: {failure.message}"]
        continue
      }
    }
    let rpaths = match macho_file.rpaths(image) {
      Ok(found) => found
      Err(failure) => {
        version_entries += [f"{name}: {failure.message}"]
        continue
      }
    }
    if macho_file.arch_name(header.cputype) != machine or !header.is_64 {
      arch_entries += [f"{name}: {macho_file.arch_name(header.cputype)}"]
    }
    if macho_file.kind_name(header.filetype) == "execute" and !macho_file.pie(header) {
      non_pie_entries += [name]
    }
    let commands = macho_file.load_commands(image)?
    let version_commands = [
      command for command in commands
      if command.cmd == macho_file.LC_BUILD_VERSION or command.cmd == macho_file.LC_VERSION_MIN_MACOSX
    ]
    var version: macho_file.BuildVersion? = null
    if version_commands.len() != 1 {
      version_entries += [f"{name}: {version_commands.len()} version commands"]
    } else {
      version = macho_file.build_version(image)?
    }
    if let found = version {
      if found.platform != macho_file.PLATFORM_MACOS {
        platform_entries += [f"{name}: {macho_file.platform_name(found.platform)}"]
      }
      if found.minos != deployment_target {
        minos_entries += [f"{name}: expected {deployment_target}, got {found.minos}"]
      }
    }
    for rpath in rpaths {
      if rpath.starts_with("@loader_path") or rpath.starts_with("@executable_path") {
        let directories = rpath_directories(rpath, image, resolved_install, executables)?
        var targets: List[Path] = []
        var has_null = false
        for directory in directories {
          if let found = directory { targets += [found] } else { has_null = true }
        }
        if has_null or targets.len() == 0 {
          rpath_entries += [f"{name}: {rpath}"]
        } else if targets |> any { |target| !common.is_dir(target) } {
          unresolved_rpaths += [f"{name}: {rpath}"]
        }
      } else if system_load_path(rpath) {
        if !common.is_dir(Path(rpath)) {
          unresolved_rpaths += [f"{name}: {rpath}"]
        }
      } else {
        rpath_entries += [f"{name}: {rpath}"]
      }
    }
    for dependency in deps {
      if dependency.starts_with("@rpath/") {
        let suffix = dependency.byte_slice("@rpath/".byte_len())
        let suffix_path = Path(suffix)
        let has_parent = suffix_path.components() |> any { |part| part.display() == ".." }
        if suffix == "" or suffix.starts_with("/") or has_parent {
          deps_entries += [f"{name} -> {dependency}"]
          continue
        }
        var directories: List[Path] = []
        for rpath in rpaths {
          for directory in rpath_directories(rpath, image, resolved_install, executables)? {
            if let found = directory {
              if common.is_dir(found) {
                directories += [found]
              }
            }
          }
        }
        var resolved_any = false
        for directory in directories {
          let candidate = common.resolve_loose(directory / suffix)?
          if path_inside_root(candidate, resolved_install) and common.is_file(candidate) {
            resolved_any = true
            break
          }
        }
        if !resolved_any {
          unresolved_deps += [f"{name} -> {dependency}"]
        }
      } else if dependency.starts_with("@loader_path/") or dependency.starts_with("@executable_path/")
        or dependency == "@loader_path" or dependency == "@executable_path" {
        let resolved = resolve_image_path(dependency, image, resolved_install)?
        if resolved == null {
          deps_entries += [f"{name} -> {dependency}"]
        } else {
          let target = resolved ?? Path(".")
          if !common.is_file(target) {
            unresolved_deps += [f"{name} -> {dependency}"]
          }
        }
      } else if system_load_path(dependency) {
        continue
      } else {
        deps_entries += [f"{name} -> {dependency}"]
      }
    }
    let signature = macho_file.signature_status(image)?
    if !signature.valid {
      signature_entries += [f"{name}: {common.truncate(signature.detail, 120)}"]
    }
  }
  findings += [
    bucket("macho-arch", arch_entries),
    bucket("macho-platform", platform_entries),
    bucket("macho-minos", minos_entries),
    bucket("macho-deps", deps_entries),
    bucket("macho-unresolved-deps", unresolved_deps),
    bucket("macho-rpaths", rpath_entries),
    bucket("macho-unresolved-rpaths", unresolved_rpaths),
    bucket("macho-signatures", signature_entries),
    bucket("macho-non-pie", non_pie_entries),
    bucket("macho-version", version_entries),
  ]
  Ok(findings)
}

## Check every ELF image in a Linux install tree.
export proc elf_tree_checks(install: Path, machine: Str) [fs, error] -> Result[List[ProductFinding], Error] {
  let resolved_install = install.resolve()?
  let required = [resolved_install / "bin" / "node"]
  let images = elf_file.find_elfs(resolved_install)?
  var findings: List[ProductFinding] = [
    ProductFinding(name: "elf-image-count", ok: images.len() > 0, detail: f"{images.len()} images"),
  ]
  var missing: List[Str] = []
  for image in required {
    if !(image in images) {
      missing += [relative_display(image, resolved_install)]
    }
  }
  findings += [ProductFinding(
    name: "elf-required-images", ok: missing.len() == 0,
    detail: if missing.len() > 0 { "missing: " + missing.join(separator: ", ") } else { "bin/node present" },
  )]
  let expected_interp = expected_interpreter(machine)?
  let expected_libc = musl_libc(machine)?
  var arch_entries: List[Str] = []
  var interp_entries: List[Str] = []
  var deps_entries: List[Str] = []
  var node_deps_entries: List[Str] = []
  var rpath_entries: List[Str] = []
  var hardening_entries: List[Str] = []
  for image in images {
    let name = relative_display(image, resolved_install)
    let header = match elf_file.read_header(image) {
      Ok(found) => found
      Err(failure) => {
        arch_entries += [f"{name}: {failure.message}"]
        continue
      }
    }
    let deps = match elf_file.dependencies(image) {
      Ok(found) => found
      Err(failure) => {
        arch_entries += [f"{name}: {failure.message}"]
        continue
      }
    }
    let rpaths = match elf_file.rpaths(image) {
      Ok(found) => found
      Err(failure) => {
        arch_entries += [f"{name}: {failure.message}"]
        continue
      }
    }
    let interp = match elf_file.interpreter(image) {
      Ok(found) => found
      Err(failure) => {
        arch_entries += [f"{name}: {failure.message}"]
        continue
      }
    }
    let hardening = match elf_file.hardening_violations(image) {
      Ok(found) => found
      Err(failure) => {
        arch_entries += [f"{name}: {failure.message}"]
        continue
      }
    }
    let arch = elf_file.machine_name(header.machine)
    if arch != machine {
      arch_entries += [f"{name}: {arch}"]
    }
    let is_required = image in required or name == "bin/node"
    if is_required and interp != expected_interp {
      let shown = if let found = interp { found } else { "None" }
      interp_entries += [f"{name}: {shown}"]
    }
    for dependency in deps {
      if !allowed_dependency(dependency) {
        deps_entries += [f"{name} -> {dependency}"]
      }
      if is_required {
        var matches_libc = false
        if let found = expected_libc {
          matches_libc = dependency == found
        }
        if !matches_libc {
          node_deps_entries += [f"{name} -> {dependency}"]
        }
      }
    }
    if rpaths.len() > 0 {
      let shown = rpaths.join(separator: ", ")
      rpath_entries += [f"{name}: {shown}"]
    }
    for problem in hardening {
      hardening_entries += [f"{name}: {problem}"]
    }
  }
  findings += [
    bucket("elf-arch", arch_entries),
    bucket("elf-interp", interp_entries),
    bucket("elf-deps", deps_entries),
    bucket("elf-node-deps", node_deps_entries),
    bucket("elf-rpaths", rpath_entries),
    bucket("elf-hardening", hardening_entries),
  ]
  Ok(findings)
}

## Scan an image for forbidden byte prefixes.
export proc scan_forbidden_refs(binary: Path, forbidden: List[Bytes]) -> Result[List[Bytes], Error] {
  let data = binary.read_bytes()?
  var hits: List[Bytes] = []
  for prefix in forbidden {
    if prefix in data {
      hits += [prefix]
    }
  }
  Ok(hits)
}

proc source_refs_finding(hits: List[Bytes]) -> ProductFinding {
  if hits.len() > 0 {
    ProductFinding(name: "info-source-refs", ok: true, detail: f"{hits.len()} upstream-inert config strings")
  } else {
    ProductFinding(name: "info-source-refs", ok: true, detail: "none")
  }
}

## Validate a full install tree against layout, native and relocation checks.
export proc validate_install_tree(
  install_root: Path,
  machine: Str,
  deployment_target: Str,
  stage_prefixes: List[Bytes],
  source_prefixes: List[Bytes],
  family: Str,
) [fs, process, time, error] -> Result[List[ProductFinding], Error] {
  var findings = validate_layout(install_root)?
  if family == "linux-musl" {
    findings += elf_tree_checks(install_root, machine)?
  } else if family == "macos" {
    findings += macho_tree_checks(install_root, machine, deployment_target)?
  } else {
    fail f"unknown product family: {family}"
  }
  let node = install_root / "bin" / "node"
  let stage_hits = scan_forbidden_refs(node, stage_prefixes)?
  if stage_hits.len() > 0 {
    let shown = [hit.decode_lossy() for hit in stage_hits].join(separator: ", ")
    findings += [ProductFinding(name: "no-stage-refs", ok: false, detail: f"stage prefixes: {shown}")]
  } else {
    findings += [ProductFinding(name: "no-stage-refs", ok: true, detail: "no stage path leaks")]
  }
  let source_hits = scan_forbidden_refs(node, source_prefixes)?
  findings += [source_refs_finding(source_hits)]
  Ok(findings)
}

## Fail when any product finding is not ok.
export proc gate(findings: List[ProductFinding]) -> Result[Unit, Error] {
  var failed: List[Str] = []
  for finding in findings {
    if !finding.ok {
      failed += [finding.name]
    }
  }
  if failed.len() > 0 {
    let names = failed.join(separator: ", ")
    fail f"product gate failed: {names}"
  }
  Ok(())
}

## Copy a tree resolving symlinks, refusing an existing destination.
export proc copy_tree(source: Path, destination: Path) [fs, error] -> Result[Path, Error] {
  if common.exists(destination) {
    fail f"refusing to overwrite existing directory: {destination}"
  }
  let _ = fs.copy_tree(source, destination, follow_symlinks: true)?
  Ok(destination)
}

## Run an installed node's version command.
export proc run_version(node: Path, timeout_ms: Int = 60000) -> Result[Str, Error] {
  let result = common.run_capture([node.display(), "--version"], timeout_ms:)?
  if result.code != 0 {
    fail f"{node} --version failed: {result.stderr}"
  }
  Ok(result.stdout.trim())
}

## Verify relocation by running copies of the installed node.
export proc verify_relocation(
  install_root: Path,
  first: Path,
  second: Path,
  stage_prefixes: List[Bytes],
  source_prefixes: List[Bytes],
) [fs, process, time, error] -> Result[List[RelocationFinding], Error] {
  var findings: List[RelocationFinding] = []
  let binary = install_root / "bin" / "node"
  let stage_hits = scan_forbidden_refs(binary, stage_prefixes)?
  if stage_hits.len() > 0 {
    let shown = [hit.decode_lossy() for hit in stage_hits].join(separator: ", ")
    findings += [RelocationFinding(name: "no-stage-refs", ok: false, detail: f"stage prefixes: {shown}")]
  } else {
    findings += [RelocationFinding(name: "no-stage-refs", ok: true, detail: "no stage path leaks")]
  }
  let source_hits = scan_forbidden_refs(binary, source_prefixes)?
  if source_hits.len() > 0 {
    findings += [RelocationFinding(
      name: "info-source-refs", ok: true, detail: f"{source_hits.len()} upstream-inert config strings",
    )]
  } else {
    findings += [RelocationFinding(name: "info-source-refs", ok: true, detail: "none")]
  }
  let destinations = [{label: "plain", path: first}, {label: "with spaces", path: second}]
  for item in destinations {
    let copied = copy_tree(install_root, item.path)
    match copied {
      Ok(target) => {
        match run_version(target / "bin" / "node") {
          Ok(version) => {
            findings += [RelocationFinding(name: f"relocate-{item.label}", ok: true, detail: version)]
          }
          Err(failure) => {
            findings += [RelocationFinding(
              name: f"relocate-{item.label}", ok: false, detail: common.truncate(failure.message, 300),
            )]
          }
        }
      }
      Err(failure) => {
        findings += [RelocationFinding(
          name: f"relocate-{item.label}", ok: false, detail: common.truncate(failure.message, 300),
        )]
      }
    }
  }
  Ok(findings)
}
