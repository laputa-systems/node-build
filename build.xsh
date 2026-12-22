##! Build, fetch, check, package, qualify and assemble the locked Node.js releases.

use scripts.bench_lib
use scripts.common
use scripts.compare_lib
use scripts.icu4x_lib
use scripts.node_lib
use scripts.package_lib
use scripts.qualify_lib
use scripts.release_lib
use scripts.targets_lib
use scripts.toolchain_lib

let root = common.root()?
let tmp_root = root / ".work" / "tmp"
let interrupted = fs.temp_sibling(tmp_root / "build-interrupted")?
defer common.reraise(interrupted)

on SIGINT [fs, process, error] {
  tmp_root.mkdir(parents: true)?
  common.record_signal(interrupted, "INT")?
  exit 130
}

on SIGHUP [fs, process, error] {
  tmp_root.mkdir(parents: true)?
  common.record_signal(interrupted, "HUP")?
  exit 129
}

on SIGQUIT [fs, process, error] {
  tmp_root.mkdir(parents: true)?
  common.record_signal(interrupted, "QUIT")?
  exit 131
}

on SIGTERM [fs, process, error] {
  tmp_root.mkdir(parents: true)?
  common.record_signal(interrupted, "TERM")?
  exit 143
}

const COMMANDS = [
  "doctor", "fetch", "build", "qualify", "package", "reproduce", "compare-reference",
  "controller-test", "assemble", "published-smoke", "check-budgets", "icu4x-archive", "bench",
]

proc print_usage() {
  print "usage: build.xsh [-h] {doctor,fetch,build,qualify,package,reproduce,compare-reference,controller-test,assemble,published-smoke,check-budgets,icu4x-archive} ..."
  print "Build, fetch, check, package and qualify the locked Node.js sources."
  print ""
  print "commands:"
  print "  doctor             check the host toolchain against bootstrap.lock.json"
  print "  fetch              fetch the locked sources into the build cache"
  print "  build              build one target"
  print "  qualify            qualify a packaged archive"
  print "  package            package a built target into dist/"
  print "  reproduce          build twice and compare the resulting node binaries"
  print "  compare-reference  compare runtime timings against a reference node"
  print "  controller-test    run the native xsht suite"
  print "  assemble           assemble validated target artifacts into dist/release"
  print "  published-smoke    smoke the assembled release bytes"
  print "  check-budgets      check archive size budgets"
  print "  icu4x-archive      build the ICU4X producer archive"
}

proc usage_text(command: Str) -> Str {
  if command == "" {
    "usage: build.xsh [-h] {doctor,fetch,build,qualify,package,reproduce,compare-reference,controller-test,assemble,published-smoke,check-budgets,icu4x-archive} ..."
  } else if command == "doctor" {
    "usage: build.xsh doctor [-h] [--target TARGET]"
  } else if command == "fetch" {
    "usage: build.xsh fetch [-h] [--target TARGET] [--icu4x]"
  } else if command == "build" {
    "usage: build.xsh build [-h] [--target TARGET] [--jobs JOBS] [--cc-cache {none,kache}]"
  } else if command == "reproduce" or command == "icu4x-archive" {
    f"usage: build.xsh {command} [-h] [--target TARGET] [--jobs JOBS]"
  } else if command == "compare-reference" {
    "usage: build.xsh compare-reference [-h] [--target TARGET] [--reference REFERENCE]"
  } else if command == "assemble" {
    "usage: build.xsh assemble [-h] [--target TARGET]"
  } else if command == "published-smoke" or command == "check-budgets" {
    f"usage: build.xsh {command} [-h] [--target TARGET]"
  } else {
    f"usage: build.xsh {command} [-h]"
  }
}

proc print_command_usage(command: Str) {
  print (usage_text(command))
}

proc parser_error(command: Str, message: Str) {
  eprint (usage_text(command))
  if command == "" {
    eprint f"build.xsh: error: {message}"
  } else {
    eprint f"build.xsh {command}: error: {message}"
  }
  exit 2
}

proc option_value(argv: List[Str], index: Int, name: Str, command: Str) -> Str {
  if index + 1 >= argv.len() {
    parser_error(command, f"argument {name}: expected one argument")
  }
  argv[index + 1]
}

proc resolve_target(command: Str, raw: Str?) -> Result[Str, Error] {
  if let value = raw {
    match targets_lib.target_for_triple(value) {
      Ok(found) => { return Ok(found.triple) }
      Err(failure) => {
        fail f"{command} --target: {failure.message}. See build.xsh {command} --help"
      }
    }
  }
  match targets_lib.native_target() {
    Ok(found) => Ok(found.triple)
    Err(_) => {
      let supported = targets_lib.TRIPLES.join(separator: ", ")
      fail f"no --target given and this machine has no target description (supported: {supported})"
    }
  }
}

proc run_doctor(target: Str) -> Result[Int, Error] {
  let lock = toolchain_lib.load_bootstrap_lock(root / "bootstrap.lock.json")?
  let wanted = targets_lib.target_for_triple(target)?
  if wanted.is_linux {
    let identity = match toolchain_lib.linux_current_identity() {
      Ok(value) => value
      Err(failure) => { fail f"toolchain inspection failed: {failure.message}" }
    }
    print f"target: {wanted.triple}"
    print f"family: {wanted.family}"
    print f"cpu baseline: {wanted.cpu_baseline_cflag}"
    print f"deployment target: {wanted.deployment_target}"
    print f"gcc: {identity.gcc_version}"
    print f"clang: {identity.clang_version}"
    print f"musl: {identity.musl_version}"
    print f"kernel: {identity.kernel_release}"
    print f"host: {identity.host_machine} {identity.host_system}"
    print f"python: {identity.build_python}"
    var findings = toolchain_lib.check_linux_toolchain(lock, identity, wanted.machine)?
    findings += toolchain_lib.check_linux_baseline(lock, wanted)?
    var failed = false
    for finding in findings {
      let status = if finding.ok { "ok" } else { "MISMATCH" }
      print f"[{status}] {finding.name}: {finding.detail}"
      if !finding.ok { failed = true }
    }
    if failed {
      fail "toolchain does not match bootstrap.lock.json"
    }
    let recipe = targets_lib.recipe_for_triple(wanted.triple)?
    targets_lib.validate_recipe(recipe)?
    print "[ok] recipe: required flags present, no banned flags"
    return Ok(0)
  }
  let identity = match toolchain_lib.current_identity() {
    Ok(value) => value
    Err(failure) => { fail f"toolchain inspection failed: {failure.message}" }
  }
  print f"target: {wanted.triple}"
  print f"family: {wanted.family}"
  print f"cpu baseline: {wanted.cpu_baseline_cflag}"
  print f"deployment target: {wanted.deployment_target}"
  print f"xcode: {identity.xcode_version}"
  print f"sdk: {identity.sdk_version} ({identity.sdk_path})"
  print f"clang: {identity.clang_version}"
  print f"host: {identity.host_machine} {identity.host_system}"
  print f"python: {identity.build_python}"
  var findings = toolchain_lib.check_locked_toolchain(lock, identity)?
  findings += toolchain_lib.check_locked_baseline(lock)?
  var failed = false
  for finding in findings {
    let status = if finding.ok { "ok" } else { "MISMATCH" }
    print f"[{status}] {finding.name}: {finding.detail}"
    if !finding.ok { failed = true }
  }
  if failed {
    fail "toolchain does not match bootstrap.lock.json"
  }
  targets_lib.validate_recipe(targets_lib.macos_recipe())?
  print "[ok] recipe: required flags present, no banned flags"
  Ok(0)
}

proc run_fetch(target: Str, icu_only: Bool) -> Result[Int, Error] {
  let _ = target
  let cached = if icu_only {
    icu4x_lib.fetch(root)?
  } else {
    node_lib.fetch_sources(root)?
  }
  for path in cached {
    print f"cached: {path.display()} (verified)"
  }
  Ok(0)
}

proc run_icu4x(target: Str, jobs: Int) -> Result[Int, Error] {
  let archive = icu4x_lib.build(root, target, jobs)?
  print f"archive: {archive.display()}"
  Ok(0)
}

proc run_build(target: Str, jobs: Int, cc_cache: Str) -> Result[Int, Error] {
  let binary = node_lib.build(root, target, jobs, cc_cache)?
  print f"built: {binary.display()}"
  Ok(0)
}

proc run_package(target: Str) -> Result[Int, Error] {
  let result = package_lib.package(root, target, common.source_dir(root))?
  let archive_value = common.field_text(result, "archive")
  let sha_value = common.field_text(result, "sha256")
  print f"archive: {archive_value}"
  print f"sha256: {sha_value}"
  Ok(0)
}

proc run_qualify(target: Str) -> Result[Int, Error] {
  let record = qualify_lib.qualify(root, target)?
  let archive_value = common.field_text(record, "archive")
  print f"qualified: {archive_value}"
  let passed = common.field(record, "smoke_passed").require(Int)?
  let total = common.field(record, "smoke_total").require(Int)?
  print f"smoke: {passed}/{total} passed"
  Ok(0)
}

proc run_assemble(raw: Str?) -> Result[Int, Error] {
  var triples: List[Str] = []
  if let value = raw {
    for part in value.split(separator: ",") {
      let text = part.trim()
      if text != "" {
        triples += [text]
      }
    }
    if triples.len() == 0 {
      fail "no --target given"
    }
  } else {
    triples = targets_lib.TRIPLES |> sort |> collect()
  }
  for triple in triples {
    match targets_lib.target_for_triple(triple) {
      Ok(_) => {}
      Err(failure) => {
        fail f"assemble --target: {failure.message}. See build.xsh assemble --help"
      }
    }
  }
  let result = release_lib.assemble_all(root, triples)?
  let release_value = common.field_text(result, "release_dir")
  print f"release: {release_value}"
  let sorted_triples = common.field_strings(result, "targets").join(separator: ", ")
  print f"targets: {sorted_triples}"
  let assets = common.field_strings(result, "assets").join(separator: ", ")
  print f"assets: {assets}"
  Ok(0)
}

proc run_published_smoke(target: Str) -> Result[Int, Error] {
  let record = qualify_lib.published_smoke(root, target)?
  let passed = common.field(record, "passed").require(Int)?
  let total = common.field(record, "total").require(Int)?
  print f"published smoke: {passed}/{total} passed"
  Ok(0)
}

proc run_compare(target: Str, reference: Str?) -> Result[Int, Error] {
  let record = compare_lib.compare(root, target, reference)?
  let probes = common.field_map(record, "probes")
  var names: List[Str] = []
  for name in ["startup", "json"] {
    if name in probes {
      names += [name]
    }
  }
  for name in common.sorted_strings(probes.keys()) {
    if !(name in names) {
      names += [name]
    }
  }
  for name in names {
    let probe = common.field_map(probes, name)
    let verdict_text = common.field_text(probe, "verdict")
    print f"{name}: {verdict_text}"
  }
  Ok(0)
}

proc run_budgets(target: Str) -> Result[Int, Error] {
  let record = package_lib.check_budgets(root, target)?
  let compressed = common.field(record, "compressed").require(Int)?
  let payload = common.field(record, "payload").require(Int)?
  print f"budgets ok: compressed {compressed}, payload {payload}"
  Ok(0)
}

proc run_reproduce(target: Str, jobs: Int) -> Result[Int, Error] {
  let record = compare_lib.reproduce(root, target, jobs, node_lib.build)?
  let verdict_text = common.field_text(record, "verdict")
  print f"reproduce verdict: {verdict_text}"
  Ok(0)
}

proc run_controller_test() -> Result[Int, Error] {
  let code = common.run_inherited(["sh", "bootstrap/xsht", "test"], cwd: root)?
  if code == 0 { Ok(0) } else { Ok(1) }
}

proc run_bench(arguments: List[Str]) -> Result[Int, Error] {
  bench_lib.run_main(arguments)
}

proc build_main(argv: List[Str]) -> Result[Int, Error] {
  if argv.len() == 0 {
    parser_error("", "the following arguments are required: command")
  }
  let command = argv[0]
  if command == "-h" or command == "--help" {
    print_usage()
    exit 0
  }
  if !(command in COMMANDS) {
    parser_error("", f"invalid choice: {command}")
  }
  if command == "bench" {
    return run_bench(argv[1..argv.len()])
  }
  var target: Str? = null
  var reference: Str? = null
  var jobs = 10
  var icu_only = false
  var cc_cache = node_lib.CACHE_NONE
  var unknown: List[Str] = []
  var index = 1
  while index < argv.len() {
    let argument = argv[index]
    if argument == "-h" or argument == "--help" {
      print_command_usage(command)
      exit 0
    }
    if command != "controller-test" and (argument == "--target" or argument.starts_with("--target=")) {
      if argument == "--target" {
        target = option_value(argv, index, "--target", command)
        index += 2
      } else {
        target = argument.byte_slice(9)
        index += 1
      }
    } else if command in ["build", "reproduce", "icu4x-archive"]
      and (argument == "--jobs" or argument.starts_with("--jobs=")) {
      var raw_jobs = ""
      if argument == "--jobs" {
        raw_jobs = option_value(argv, index, "--jobs", command)
        index += 2
      } else {
        raw_jobs = argument.byte_slice(7)
        index += 1
      }
      match raw_jobs.parse_int() {
        Ok(value) => { jobs = value }
        Err(_) => { parser_error(command, f"argument --jobs: invalid int value: {raw_jobs}") }
      }
    } else if command == "fetch" and argument == "--icu4x" {
      icu_only = true
      index += 1
    } else if command == "build" and (argument == "--cc-cache" or argument.starts_with("--cc-cache=")) {
      if argument == "--cc-cache" {
        cc_cache = option_value(argv, index, "--cc-cache", command)
        index += 2
      } else {
        cc_cache = argument.byte_slice(11)
        index += 1
      }
      if cc_cache != node_lib.CACHE_NONE and cc_cache != node_lib.CACHE_KACHE {
        parser_error(command, f"argument --cc-cache: invalid choice: {cc_cache}")
      }
    } else if command == "compare-reference" and (argument == "--reference" or argument.starts_with("--reference=")) {
      if argument == "--reference" {
        reference = option_value(argv, index, "--reference", command)
        index += 2
      } else {
        reference = argument.byte_slice(12)
        index += 1
      }
    } else {
      unknown += [argument]
      index += 1
    }
  }
  if unknown.len() > 0 {
    let listed = unknown.join(separator: " ")
    parser_error(command, f"unrecognized arguments: {listed}")
  }
  if command == "controller-test" {
    return run_controller_test()
  }
  if command == "assemble" {
    return run_assemble(target)
  }
  let chosen_target = resolve_target(command, target)?
  if command == "doctor" {
    return run_doctor(chosen_target)
  }
  if command == "fetch" {
    return run_fetch(chosen_target, icu_only)
  }
  if command == "icu4x-archive" {
    return run_icu4x(chosen_target, jobs)
  }
  if command == "build" {
    return run_build(chosen_target, jobs, cc_cache)
  }
  if command == "package" {
    return run_package(chosen_target)
  }
  if command == "qualify" {
    return run_qualify(chosen_target)
  }
  if command == "published-smoke" {
    return run_published_smoke(chosen_target)
  }
  if command == "compare-reference" {
    return run_compare(chosen_target, reference)
  }
  if command == "check-budgets" {
    return run_budgets(chosen_target)
  }
  if command == "reproduce" {
    return run_reproduce(chosen_target, jobs)
  }
  fail f"unknown command: {command}"
}

match build_main(args) {
  Ok(code) => { exit code }
  Err(failure) => {
    eprint f"error: {failure.message}"
    exit 2
  }
}
