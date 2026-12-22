# Buildlib adoption

The controller (`build.xsh`), its `scripts/*_lib.xsh` modules, the native tests and the
`.github/workflows/scripts/` helpers run on the pinned XSH runtime and import Buildlib's XSH
modules. Buildlib owns lock parsing and verified fetch, SHA-256 helpers, release names, manifest
rendering, the deterministic `.tar.xz` writer, safe extraction, archive listing and `SHA256SUMS`,
ELF and Mach-O inspection, and target descriptions.

## Bootstrap

`bootstrap/buildlib-tasks` is Buildlib's consumer entry copied verbatim, and
`bootstrap/buildlib-tasks.lock` pins:

- the per-target XSH runtime URL, byte count, SHA-256 and source revision;
- the Buildlib `buildlib-xsh.zip` URL, byte count and SHA-256;
- every extracted module's name and SHA-256.

`bootstrap/xsht` reuses that entry's acquisition and `bootstrap/xsht-runtime.lock` pins the
matching `xsht` binary used by `make lint` and `make test`. Both verify the cached runtime and
extracted modules before use, cache under `${XDG_CACHE_HOME:-$HOME/.cache}/buildlib-xsh` (or
`$RUNNER_TEMP/buildlib-xsh`), and need no network on a warm cache. Never vendor or edit the
module files.

## What this repository owns

The repository owns the target baselines and configure recipes (`scripts/targets_lib.xsh`),
toolchain doctor checks (`scripts/toolchain_lib.xsh`), the Node patch series and build
environment (`scripts/node_lib.xsh`), the ICU4X/CLDR data generators and workspace
(`scripts/icu4x_lib.xsh`), packaging, size budgets and hardening records
(`scripts/package_lib.xsh`), product validation and relocation (`scripts/product_lib.xsh`),
smoke/qualification contracts (`scripts/qualify_lib.xsh`), release assembly
(`scripts/release_lib.xsh`), comparison/reproduction (`scripts/compare_lib.xsh`) and the
benchmark harness (`scripts/bench_lib.xsh`). Shared helpers live in `scripts/common.xsh`.

Upstream Node's `./configure`, gyp and `tools/install.py` are not ported; they run with the
`python3` on `PATH`, and `doctor` and the build receipt report that version.

## Updating the pin

To update the bootstrap, copy Buildlib's `bootstrap/buildlib-tasks` verbatim, replace the
runtime, archive and module rows in `bootstrap/buildlib-tasks.lock` with the released lock rows,
and replace `bootstrap/xsht-runtime.lock` with the matching `xsht` rows. Change the runtime
revision on every row together, and verify the digests against the release's `SHA256SUMS` before
committing. Run `make lint test`, then a native `make doctor build verify` on the supported
targets.
