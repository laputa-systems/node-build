##! Toolchain identity, bootstrap lock validation and doctor findings.

use common
use locks
use targets_lib

## The macOS toolchain identity observed on the host.
export type ToolchainIdentity = {
  xcode_version: Str,
  sdk_version: Str,
  sdk_path: Str,
  clang_version: Str,
  host_machine: Str,
  host_system: Str,
  build_python: Str,
}

## The Linux toolchain identity observed on the host.
export type LinuxToolchainIdentity = {
  gcc_version: Str,
  clang_version: Str,
  musl_version: Str,
  kernel_release: Str,
  host_machine: Str,
  host_system: Str,
  build_python: Str,
}

## One doctor comparison of a host fact against the bootstrap lock.
export type DoctorFinding = {name: Str, ok: Bool, detail: Str}

## Load and validate `bootstrap.lock.json`.
export proc load_bootstrap_lock(path: Path) -> Result[Map[Any], Error] {
  let lock = match locks.load_bootstrap(path) {
    Ok(value) => value
    Err(failure) => { fail failure.message }
  }
  validate_bootstrap_lock(lock)?
  Ok(lock)
}

const LINUX_ARCHES = ["aarch64", "x86_64"]
const LINUX_TOOLCHAIN_FIELDS = ["gcc", "clang", "musl", "host_machine"]
const LINUX_BASELINE_FIELDS = ["cflag", "deployment_target"]

proc require_nonempty_string(value: Any, message: Str) -> Result[Str, Error] {
  match value {
    text is Str if text != "" => Ok(text)
    else => { fail message }
  }
}

## Check the required sections and per-architecture fields of the bootstrap lock.
export proc validate_bootstrap_lock(lock: Map[Any]) -> Result[Unit, Error] {
  for name in ["toolchain", "cpu_baseline", "host_requirements", "linux_requirements"] {
    if !(name in lock) {
      fail f"bootstrap lock missing section: {name}"
    }
  }
  let toolchain = require_object(lock, "toolchain")?
  for key in ["xcode", "sdk", "clang", "host_machine"] {
    if !(key in toolchain) {
      fail f"bootstrap lock toolchain missing: {key}"
    }
    let _ = require_nonempty_string(toolchain.get(key) ?? null, f"bootstrap lock toolchain {key} must be a nonempty string")?
  }
  let baseline = require_object(lock, "cpu_baseline")?
  for key in ["cflag", "deployment_target"] {
    if !(key in baseline) {
      fail f"bootstrap lock cpu_baseline missing: {key}"
    }
    let _ = require_nonempty_string(baseline.get(key) ?? null, f"bootstrap lock cpu_baseline {key} must be a nonempty string")?
  }
  let host_requirements = require_object(lock, "host_requirements")?
  if !("build_python" in host_requirements) {
    fail "bootstrap lock host_requirements missing: build_python"
  }
  let _ = require_nonempty_string(
    host_requirements.get("build_python") ?? null,
    "bootstrap lock host_requirements build_python must be a nonempty string",
  )?
  let linux_requirements = require_object(lock, "linux_requirements")?
  if !("build_python" in linux_requirements) {
    fail "bootstrap lock linux_requirements missing: build_python"
  }
  let _ = require_nonempty_string(
    linux_requirements.get("build_python") ?? null,
    "bootstrap lock linux_requirements build_python must be a nonempty string",
  )?
  for section in ["linux_toolchain", "linux_baseline"] {
    if !(section in lock) {
      fail f"bootstrap lock missing section: {section}"
    }
    let values = require_object(lock, section)?
    let fields = if section == "linux_toolchain" { LINUX_TOOLCHAIN_FIELDS } else { LINUX_BASELINE_FIELDS }
    for arch in LINUX_ARCHES {
      if !(arch in values) {
        fail f"bootstrap lock {section} missing: {arch}"
      }
      let per_arch = match values.get(arch) ?? null {
        object is Map[Any] => object
        else => { fail f"bootstrap lock section must be an object: {section}.{arch}" }
      }
      for key in fields {
        if !(key in per_arch) {
          fail f"bootstrap lock {section} {arch} missing: {key}"
        }
        let _ = require_nonempty_string(
          per_arch.get(key) ?? null,
          f"bootstrap lock {section} {arch} {key} must be a nonempty string",
        )?
      }
    }
  }
  Ok(())
}

proc require_object(lock: Map[Any], section: Str) -> Result[Map[Any], Error] {
  match lock.get(section) ?? null {
    object is Map[Any] => Ok(object)
    else => { fail f"bootstrap lock section must be an object: {section}" }
  }
}

## Read the dated nightly Rust channel pinned in the bootstrap lock.
export proc rust_channel(lock: Map[Any]) -> Result[Str, Error] {
  let section = match lock.get("rust_toolchain") ?? null {
    object is Map[Any] => object
    else => {
      var empty: Map[Any] = {}
      empty
    }
  }
  let channel = match section.get("channel") ?? null {
    value is Str => value
    else => ""
  }
  if !rx"^nightly-[0-9]{4}-[0-9]{2}-[0-9]{2}$".matches(channel) {
    fail "bootstrap lock rust_toolchain.channel must be a dated nightly"
  }
  Ok(channel)
}

proc run_probe(argv: List[Str]) -> Result[Str, Error] {
  let result = common.run_capture(argv, timeout_ms: 60000)?
  if result.code != 0 {
    let shown = argv.join(separator: " ")
    fail f"{shown} failed: {result.stderr.trim()}"
  }
  Ok(result.stdout + result.stderr)
}

proc matched_version(output: Str, pattern: Str, tool: Str) -> Result[Str, Error] {
  let compiled = regex.compile(pattern)?
  let capture = compiled.captures(output)
  if capture.len() < 2 {
    fail f"could not parse {tool} output: {output}"
  }
  Ok(capture[1])
}

## Read the installed Xcode version.
export proc xcode_version() -> Result[Str, Error] {
  matched_version(run_probe(["xcodebuild", "-version"])?, "Xcode[ \\t]+([^ \\t\\r\\n]+)", "xcodebuild")
}

## Read the selected SDK path.
export proc sdk_path() -> Result[Str, Error] {
  Ok(run_probe(["xcrun", "--show-sdk-path"])?.trim())
}

## Read the selected SDK version.
export proc sdk_version() -> Result[Str, Error] {
  Ok(run_probe(["xcrun", "--show-sdk-version"])?.trim())
}

## Read the host Apple clang version.
export proc clang_version() -> Result[Str, Error] {
  matched_version(run_probe(["clang", "--version"])?, "Apple clang version[ \\t]+([^ \\t\\r\\n]+)", "clang")
}

## Read the version of the python3 on PATH.
export proc python3_version() -> Result[Str, Error] {
  let result = common.run_capture(["python3", "--version"], timeout_ms: 60000)?
  if result.code != 0 {
    fail f"python3 --version failed: {result.stderr.trim()}"
  }
  matched_version(result.stdout + result.stderr, "Python[ \\t]+([^ \\t\\r\\n]+)", "python3")
}

## Collect the macOS toolchain identity from the host.
export proc current_identity() -> Result[ToolchainIdentity, Error] {
  let xcode = xcode_version()?
  let sdk = sdk_version()?
  let sdk_dir = sdk_path()?
  let clang = clang_version()?
  let uname = system.uname()?
  let python = python3_version()?
  Ok(ToolchainIdentity(
    xcode_version: xcode, sdk_version: sdk, sdk_path: sdk_dir, clang_version: clang,
    host_machine: uname.machine, host_system: uname.sysname, build_python: python,
  ))
}

## Read the host gcc version.
export proc gcc_version() -> Result[Str, Error] {
  let output = run_probe(["gcc", "-dumpversion"])?
  let fields = output.trim().split(separator: " ")
  if fields.len() == 0 {
    return Ok(output.trim())
  }
  Ok(fields[0])
}

## Read the host Linux clang version.
export proc linux_clang_version() -> Result[Str, Error] {
  matched_version(run_probe(["clang", "--version"])?, "clang version[ \\t]+([^ \\t\\r\\n]+)", "clang")
}

## Read the host musl version.
export proc musl_version() -> Result[Str, Error] {
  let result = common.run_capture(["ldd", "--version"], timeout_ms: 60000)?
  matched_version(result.stdout + result.stderr, "Version[ \\t]+([^ \\t\\r\\n]+)", "musl ldd")
}

## Collect the Linux toolchain identity from the host.
export proc linux_current_identity() -> Result[LinuxToolchainIdentity, Error] {
  let gcc = gcc_version()?
  let clang = linux_clang_version()?
  let musl = musl_version()?
  let uname = system.uname()?
  let python = python3_version()?
  Ok(LinuxToolchainIdentity(
    gcc_version: gcc, clang_version: clang, musl_version: musl, kernel_release: uname.release,
    host_machine: uname.machine, host_system: uname.sysname, build_python: python,
  ))
}

## Compare the macOS toolchain identity with the lock.
export proc check_locked_toolchain(lock: Map[Any], identity: ToolchainIdentity) -> Result[List[DoctorFinding], Error] {
  let toolchain = require_object(lock, "toolchain")?
  let host_requirements = require_object(lock, "host_requirements")?
  let xcode = common.field_text(toolchain, "xcode")
  let sdk = common.field_text(toolchain, "sdk")
  let clang = common.field_text(toolchain, "clang")
  let machine = common.field_text(toolchain, "host_machine")
  let locked_python = common.field_text(host_requirements, "build_python")
  Ok([
    DoctorFinding(name: "xcode", ok: identity.xcode_version == xcode, detail: f"host {identity.xcode_version} vs locked {xcode}"),
    DoctorFinding(name: "sdk", ok: identity.sdk_version == sdk, detail: f"host {identity.sdk_version} vs locked {sdk}"),
    DoctorFinding(name: "clang", ok: identity.clang_version == clang, detail: f"host {identity.clang_version} vs locked {clang}"),
    DoctorFinding(name: "machine", ok: identity.host_machine == machine, detail: f"host {identity.host_machine} vs locked {machine}"),
    DoctorFinding(name: "system", ok: identity.host_system == "Darwin", detail: f"host {identity.host_system}"),
    DoctorFinding(name: "python", ok: identity.build_python == locked_python, detail: f"host {identity.build_python} vs locked {locked_python}"),
  ])
}

## Compare the macOS CPU baseline with the lock.
export proc check_locked_baseline(lock: Map[Any]) -> Result[List[DoctorFinding], Error] {
  let baseline = require_object(lock, "cpu_baseline")?
  let cflag = common.field_text(baseline, "cflag")
  let deployment = common.field_text(baseline, "deployment_target")
  Ok([
    DoctorFinding(name: "cpu-baseline", ok: cflag == "-mcpu=apple-m1", detail: f"locked {cflag}"),
    DoctorFinding(name: "deployment-target", ok: deployment == "26.0", detail: f"locked {deployment}"),
  ])
}

## Compare the Linux toolchain identity with one architecture's lock entry.
export proc check_linux_toolchain(
  lock: Map[Any], identity: LinuxToolchainIdentity, machine: Str,
) -> Result[List[DoctorFinding], Error] {
  let section = require_object(lock, "linux_toolchain")?
  let toolchain = match section.get(machine) ?? null {
    object is Map[Any] => object
    else => {
      var empty: Map[Any] = {}
      empty
    }
  }
  let requirements = require_object(lock, "linux_requirements")?
  let gcc = common.field_text(toolchain, "gcc")
  let clang = common.field_text(toolchain, "clang")
  let musl = common.field_text(toolchain, "musl")
  let locked_machine = common.field_text(toolchain, "host_machine")
  let locked_python = common.field_text(requirements, "build_python")
  Ok([
    DoctorFinding(name: "gcc", ok: identity.gcc_version == gcc, detail: f"host {identity.gcc_version} vs locked {gcc}"),
    DoctorFinding(name: "clang", ok: identity.clang_version == clang, detail: f"host {identity.clang_version} vs locked {clang}"),
    DoctorFinding(name: "musl", ok: identity.musl_version == musl, detail: f"host {identity.musl_version} vs locked {musl}"),
    DoctorFinding(name: "machine", ok: identity.host_machine == locked_machine, detail: f"host {identity.host_machine} vs locked {locked_machine}"),
    DoctorFinding(name: "system", ok: identity.host_system == "Linux", detail: f"host {identity.host_system}"),
    DoctorFinding(name: "python", ok: identity.build_python == locked_python, detail: f"host {identity.build_python} vs locked {locked_python}"),
  ])
}

## Compare a Linux target's CPU baseline with the lock.
export proc check_linux_baseline(lock: Map[Any], target: targets_lib.Target) -> Result[List[DoctorFinding], Error] {
  let section = require_object(lock, "linux_baseline")?
  let baseline = match section.get(target.machine) ?? null {
    object is Map[Any] => object
    else => {
      var empty: Map[Any] = {}
      empty
    }
  }
  let cflag = common.field_text(baseline, "cflag")
  let deployment = common.field_text(baseline, "deployment_target")
  Ok([
    DoctorFinding(name: "cpu-baseline", ok: cflag == target.cpu_baseline_cflag, detail: f"locked {cflag}"),
    DoctorFinding(name: "deployment-target", ok: deployment == target.deployment_target, detail: f"locked {deployment}"),
  ])
}
