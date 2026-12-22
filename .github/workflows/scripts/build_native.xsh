##! Native build entry for the release workflow and its pinned tool setup.

use archive
use common
use env
use hashing
use net
use toolchain_lib

const RELEASE = "https://github.com/joshuarli/kache/releases/download/release-1757c99e3ca8a3b1c0adda7d9cf1d9df11f9fb67"
const RUSTUP = "https://static.rust-lang.org/rustup/archive/1.29.3"
const MIRROR = "https://mirror.17166969.xyz/current/alpine"
const APK_KEY = "stuff-078fd572.rsa.pub"
const APK_PACKAGES = [
  "curl=8.23.0-r0", "python3=3.14.11-r0", "build-base=0.5-r4", "clang22=22.1.3-r2",
  "linux-headers=7.0.0-r1", "perl=5.42.3-r0", "pkgconf=2.5.1-r0",
]
const MOLD_RELEASE = "https://github.com/joshuarli/mold/releases/download/mold-musl-3.0.0-967cac2"

type BuildPin = {rustup: Str, kache: Str, engine: Str}
type MoldPin = {digest: Str, directory: Str}

const PINS: Map[BuildPin] = {
  "aarch64-apple-darwin": BuildPin(
    rustup: "63752a1919a3a4793173ec70f8f212621a7ce38ba6a246095984482f4de20f9f",
    kache: "cabc67be98ef7a5fdfd513f5e5bc3ce196f5e8cc4e3ce6856cde9d75a8897210",
    engine: "e750a3d7871b78cb2a813727cde3aeb5b78d8634a6907d883c699d4f12262cca",
  ),
  "aarch64-unknown-linux-musl": BuildPin(
    rustup: "956deacdc27ab82ae7ac821d5d3e9e95e4795d476d17efe99743bb8531ca1031",
    kache: "3e655b332805f53604336c125d37c05e61d79087013e358e4bc444afec1cbce7",
    engine: "80b86bbb379681a53c2dcc1de80097126d3a0069f0629f72690eea097ac2e333",
  ),
  "x86_64-unknown-linux-musl": BuildPin(
    rustup: "1552169aba2836777136ccff7a381e95c17233b5d8250cd5e10ae3cb971bfcfc",
    kache: "08ac844c30fff2020ba483fc8b745c4d820bb556c89219d282111f3947db7813",
    engine: "4105db5d74d581f8035a3318d8576219fb0186c2c413a59479aa59e448658e80",
  ),
}

const MOLD_PINS: Map[MoldPin] = {
  "aarch64-unknown-linux-musl": MoldPin(
    digest: "aa5f79f53724025e158e500f01bdabe08b7ecbf61672a7fb34aa8d43f42c80b9",
    directory: "mold-3.0.0-aarch64-linux-musl",
  ),
  "x86_64-unknown-linux-musl": MoldPin(
    digest: "906086a5a1ee4243685a06d8f3a74eeda870e05eb5e4b0b527e4accd58dfaf57",
    directory: "mold-3.0.0-x86_64-linux-musl",
  ),
}

proc fetch(url: Str, dest: Path, digest: Str) -> Result[Unit, Error] {
  dest.parent().mkdir(parents: true)?
  let _ = net.download({url: url, dest: dest, timeout: 60s, redirects: 10, overwrite: true})?
  if hashing.sha256_file(dest)? != digest {
    fail f"SHA-256 mismatch: {dest}"
  }
  print f"{dest}: OK"
  Ok(())
}

proc build_in_container(root: Path, target: Str, environment: Map[Bytes]) -> Result[Int, Error] {
  let platform = if target == "x86_64-unknown-linux-musl" { "amd64" } else { "arm64" }
  let image_key = if platform == "amd64" { "ALPINE_AMD64" } else { "ALPINE_AARCH64" }
  let image = common.environment_text(environment, image_key)
  if image == "" {
    fail f"missing {image_key}"
  }
  let tools_text = common.environment_text(environment, "TOOLS_DIR")
  if tools_text == "" {
    fail "missing TOOLS_DIR"
  }
  let tools = Path(tools_text)
  let raw_path = common.environment_text(environment, "PATH")
  var owned: List[Str] = []
  let tools_prefix = tools.display() + "/"
  for entry in raw_path.split(separator: ":") {
    if entry != "" and (entry == tools.display() or entry.starts_with(tools_prefix)) {
      owned += [entry]
    }
  }
  let owned_path = owned.join(separator: ":")
  let shell_command = "wget -q -O \"$1\" \"$2\"; printf \"%s  %s\\n\" \"$3\" \"$1\" | sha256sum -c -; shift 3; apk add --no-cache \"$@\"; exec sh bootstrap/buildlib-tasks .github/workflows/scripts/build_native.xsh"
  var command: List[Str] = [
    "docker", "run", "--rm", "--platform", f"linux/{platform}", "--workdir", "/work",
    "--volume", f"{root.display()}:/work",
    "--volume", f"{tools.display()}:{tools.display()}:ro",
    "--env", "TMPDIR=/work/.work/tmp",
    "--env", f"TARGET={target}",
    "--env", f"OWNED_TOOLS_PATH={owned_path}",
    "--env", "NODE_BUILD_IN_ALPINE=1",
    image, "sh", "-ec", shell_command,
    "bootstrap", f"/etc/apk/keys/{APK_KEY}", f"{MIRROR}/keys/{APK_KEY}",
    "720a05ea4b6dbac75d19bb8fd9540e5083a429f0023aeb2bb08f19f97a1eb8dd",
    f"--repository={MIRROR}/v3.24/main", f"--repository={MIRROR}/v3.24/community",
  ]
  command += APK_PACKAGES
  common.run_inherited(command, cwd: root)
}

proc setup_icu4x(
  root: Path, target: Str, dest: Path, environment: Map[Bytes],
) -> Result[Map[Bytes], Error] {
  let pin = PINS.get(target) ?? BuildPin(rustup: "", kache: "", engine: "")
  if pin.rustup == "" {
    fail f"unsupported target: {target}"
  }
  dest.mkdir(parents: true)?
  let rustup = dest / "rustup-init"
  fetch(f"{RUSTUP}/{target}/rustup-init", rustup, pin.rustup)?
  rustup.chmod(0o755)?
  let lock = toolchain_lib.load_bootstrap_lock(root / "bootstrap.lock.json")?
  let channel = toolchain_lib.rust_channel(lock)?
  var updated = common.environment_set(environment, "RUSTUP_HOME", (dest / "rustup").display())
  let cargo = dest / "cargo"
  let rustup_env = common.environment_set(updated, "CARGO_HOME", cargo.display())
  let rustup_args = [
    rustup.display(), "-y", "--no-modify-path", "--profile", "minimal",
    "--default-toolchain", channel,
  ]
  let rustup_code = common.run_inherited(rustup_args, env_map: rustup_env)?
  if rustup_code != 0 {
    fail f"rustup-init failed ({rustup_code})"
  }
  let suffix = if target.ends_with("-musl") { f"{target}-static" } else { target }
  for item in [
    {tool: "kache", digest: pin.kache},
    {tool: "kache-engine", digest: pin.engine},
  ] {
    let member = f"{item.tool}-{suffix}"
    let asset = f"{member}.tar.xz"
    let asset_path = dest / asset
    fetch(f"{RELEASE}/{asset}", asset_path, item.digest)?
    let binary = dest / item.tool
    let scratch = common.mkdtemp(".kache-", dest)?
    defer scratch.remove(missing_ok: true)
    archive.extract(asset_path, scratch, .Tar, compression: .Xz, members: [Path(member)])?
    let extracted = scratch / member
    let _ = fs.copy_file(extracted, binary, overwrite: true)?
    binary.chmod(0o755)?
  }
  if target in MOLD_PINS {
    let mold = MOLD_PINS.get(target) ?? MoldPin(digest: "", directory: "")
    let directory = mold.directory
    let asset = f"{directory}.tar.xz"
    fetch(f"{MOLD_RELEASE}/{asset}", dest / asset, mold.digest)?
    (dest / directory).remove(missing_ok: true)?
    archive.extract(dest / asset, dest, .Tar, compression: .Xz, links: .Contained)?
    let old_path = common.environment_text(updated, "PATH")
    let mold_bin = dest / directory / "bin"
    updated = common.environment_set(updated, "PATH", f"{mold_bin.display()}:{old_path}")
  }
  let old_path = common.environment_text(updated, "PATH")
  let cargo_bin = cargo / "bin"
  updated = common.environment_set(
    updated, "PATH", f"{dest.display()}:{cargo_bin.display()}:{old_path}",
  )
  Ok(updated)
}

proc build(root: Path, target: Str) -> Result[Int, Error] {
  if !(target in PINS) {
    fail f"unsupported target: {target}"
  }
  var environment = common.current_environment()?
  if target.ends_with("-musl") {
    if common.environment_text(environment, "NODE_BUILD_IN_ALPINE") != "1" {
      return build_in_container(root, target, environment)
    }
    environment = common.environment_set(environment, "GIT_CONFIG_COUNT", "1")
    environment = common.environment_set(environment, "GIT_CONFIG_KEY_0", "safe.directory")
    environment = common.environment_set(environment, "GIT_CONFIG_VALUE_0", root.display())
    let owned_path = common.environment_text(environment, "OWNED_TOOLS_PATH")
    let old_path = common.environment_text(environment, "PATH")
    environment = common.environment_set(environment, "PATH", f"{owned_path}:{old_path}")
  }
  let tmpdir = common.environment_text(environment, "TMPDIR")
  if tmpdir == "" {
    fail "TMPDIR is required"
  }
  environment = setup_icu4x(root, target, Path(tmpdir) / "icu4x-tools", environment)?
  let count = cpu.count()
  let jobs = if count < 1 { 1 } else { count }
  common.run_inherited(
    ["make", "doctor", "build", "verify", f"TARGET={target}", f"JOBS={jobs}"],
    cwd: root, env_map: environment,
  )
}

let target = env.get_or("TARGET", "")?
if target == "" {
  eprint "unsupported target: "
  exit 1
}
let root = fs.cwd()?.resolve()?
match build(root, target) {
  Ok(code) => { exit code }
  Err(failure) => {
    eprint $failure.message
    exit 1
  }
}
