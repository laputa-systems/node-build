##! Supported targets, product names and configure recipes.

use release_assets

## The product name used in asset names.
export const PRODUCT = "node"
## The locked Node.js version.
export const NODE_VERSION = "26.14.0"
## The top-level directory of the installed product.
export const INSTALL_DIRNAME = "node"
## The directory holding assembled release assets.
export const RELEASE_DIRNAME = "release"

## Every supported target triple in sorted order.
export const TRIPLES = ["aarch64-apple-darwin", "aarch64-unknown-linux-musl", "x86_64-unknown-linux-musl"]

## One supported target and its build baselines.
export type Target = {
  triple: Str,
  machine: Str,
  family: Str,
  is_linux: Bool,
  is_macos: Bool,
  cpu_baseline_cflag: Str,
  deployment_target: Str,
  musl_loader: Str?,
  elf_machine: Int?,
}

const DARWIN_ARM64 = Target(
  triple: "aarch64-apple-darwin", machine: "arm64", family: "macos",
  is_linux: false, is_macos: true, cpu_baseline_cflag: "-mcpu=apple-m1",
  deployment_target: "26.0", musl_loader: null, elf_machine: null,
)
const LINUX_X64 = Target(
  triple: "x86_64-unknown-linux-musl", machine: "x86_64", family: "linux-musl",
  is_linux: true, is_macos: false, cpu_baseline_cflag: "-march=x86-64-v3 -madx -maes -mpclmul",
  deployment_target: "1.2.6", musl_loader: "/lib/ld-musl-x86_64.so.1", elf_machine: 62,
)
const LINUX_ARM64 = Target(
  triple: "aarch64-unknown-linux-musl", machine: "aarch64", family: "linux-musl",
  is_linux: true, is_macos: false, cpu_baseline_cflag: "-march=armv8-a+crypto",
  deployment_target: "1.2.6", musl_loader: "/lib/ld-musl-aarch64.so.1", elf_machine: 183,
)

## Describe a supported triple.
export proc target_for_triple(triple: Str) -> Result[Target, Error] {
  if triple == DARWIN_ARM64.triple { return Ok(DARWIN_ARM64) }
  if triple == LINUX_X64.triple { return Ok(LINUX_X64) }
  if triple == LINUX_ARM64.triple { return Ok(LINUX_ARM64) }
  let supported = TRIPLES.join(separator: ", ")
  fail f"target not implemented: {triple} (supported: {supported})"
}

## Return the target matching this host.
export proc native_target() -> Result[Target, Error] {
  let host = system.uname()?
  if host.sysname == "Darwin" and host.machine in ["arm64", "aarch64"] {
    return Ok(DARWIN_ARM64)
  }
  if host.sysname == "Linux" and host.machine == "x86_64" {
    return Ok(LINUX_X64)
  }
  if host.sysname == "Linux" and host.machine in ["aarch64", "arm64"] {
    return Ok(LINUX_ARM64)
  }
  let supported = TRIPLES.join(separator: ", ")
  fail f"no target for host {host.sysname} {host.machine}; supported: {supported}"
}

## The archive name for a version and target.
export proc archive_name(version: Str, triple: Str) -> Result[Str, Error] {
  release_assets.archive_name(PRODUCT, version, triple)
}

## The manifest name for a version and target.
export proc manifest_name(version: Str, triple: Str) -> Result[Str, Error] {
  release_assets.manifest_name(PRODUCT, version, triple)
}

## The sorted release assets for a version and target set.
export proc expected_release_assets(version: Str, triples: List[Str]) -> Result[List[Str], Error] {
  var assets: List[Str] = []
  for triple in triples {
    assets += [archive_name(version, triple)?]
  }
  for triple in triples {
    assets += [manifest_name(version, triple)?]
  }
  assets += [release_assets.CHECKSUMS_NAME]
  Ok(assets |> sort |> collect())
}

## Configure or compiler tokens that a recipe may not contain.
export const BANNED_SUBSTRINGS = ["-march=native", "-ffast-math", "--fully-static", "--enable-thin-lto"]

## Configure arguments every recipe must pass.
export const REQUIRED_CONFIGURE_ARGS = ["--without-npm", "--with-intl=small-icu"]

pure string_items(items: List[Any]) -> List[Str] {
  var result: List[Str] = []
  for item in items {
    match item {
      value is Str => { result += [value] }
      else => {}
    }
  }
  result
}

## The macOS configure recipe.
export pure macos_recipe() -> Map[Any] {
  var recipe: Map[Any] = {}
  recipe = recipe.set("configure", ["--dest-os=mac", "--dest-cpu=arm64", "--without-npm", "--with-intl=small-icu"])
  recipe = recipe.set("cflags", ["-mcpu=apple-m1"])
  recipe = recipe.set("optimization", "-O3")
  recipe = recipe.set("deployment_target", "26.0")
  recipe
}

pure linux_recipe(dest_cpu: Str, target: Target) -> Map[Any] {
  var recipe: Map[Any] = {}
  recipe = recipe.set("configure", ["--dest-os=linux", f"--dest-cpu={dest_cpu}", "--without-npm", "--with-intl=small-icu"])
  recipe = recipe.set("cflags", target.cpu_baseline_cflag.split(separator: " "))
  recipe = recipe.set("ldflags", ["-static-libstdc++", "-static-libgcc", "-fuse-ld=mold", "-Wl,--strip-all"])
  recipe = recipe.set("optimization", "-O3")
  recipe = recipe.set("deployment_target", "1.2.6")
  recipe
}

## The Linux x64 configure recipe.
export pure linux_x64_recipe() -> Map[Any] {
  linux_recipe("x64", LINUX_X64)
}

## The Linux arm64 configure recipe.
export pure linux_arm64_recipe() -> Map[Any] {
  linux_recipe("arm64", LINUX_ARM64)
}

## The configure recipe for a target triple.
export proc recipe_for_triple(triple: Str) -> Result[Map[Any], Error] {
  if triple == "aarch64-apple-darwin" { return Ok(macos_recipe()) }
  if triple == "x86_64-unknown-linux-musl" { return Ok(linux_x64_recipe()) }
  if triple == "aarch64-unknown-linux-musl" { return Ok(linux_arm64_recipe()) }
  fail f"no recipe for target: {triple}"
}

## Validate a recipe's required and banned flags.
export proc validate_recipe(recipe: Map[Any]) -> Result[Unit, Error] {
  for key in ["configure", "cflags", "optimization", "deployment_target"] {
    if !(key in recipe) {
      fail f"recipe missing required key: {key}"
    }
  }
  let configure = string_items(recipe.get("configure")?.require(List[Any])?)
  let cflags = string_items(recipe.get("cflags")?.require(List[Any])?)
  for required in REQUIRED_CONFIGURE_ARGS {
    if !(required in configure) {
      fail f"recipe missing required configure argument: {required}"
    }
  }
  var tokens: List[Str] = []
  tokens += configure
  tokens += cflags
  if "ldflags" in recipe {
    tokens += string_items(recipe.get("ldflags")?.require(List[Any])?)
  }
  let optimization = recipe.get("optimization")?.require(Str)?
  tokens += [optimization]
  for token in tokens {
    for banned in BANNED_SUBSTRINGS {
      if banned in token {
        fail f"recipe contains banned flag: {banned}"
      }
    }
  }
  Ok(())
}

## The configure command line for a recipe.
export proc configure_command(recipe: Map[Any]) -> Result[List[Str], Error] {
  validate_recipe(recipe)?
  let configure = string_items(recipe.get("configure")?.require(List[Any])?)
  var command: List[Str] = ["./configure"]
  command += configure
  Ok(command)
}
