# node-build

`make clean` removes the root build and release outputs and the benchmark output.
It preserves installed dependencies and unrelated scratch files.

Independent build system for the locked Node.js 26.14.0 source. It produces
relocatable, PIE-hardened installations for `aarch64-apple-darwin`,
`x86_64-unknown-linux-musl`, and `aarch64-unknown-linux-musl`.

The roadmap, [docs/roadmap.md](docs/roadmap.md), holds all current and future work; its Status is the resume point.

## Commands

```text
make fetch|doctor|build|package|verify|repro TARGET=<triple>
make test
make lint
make clean
```

`build` fetches, compiles, and packages one target; `CC_CACHE=kache` (`--cc-cache kache`)
caches C/C++ compiles for development builds (see [Reproduction](docs/REPRODUCE.md#compiler-cache));
`verify` qualifies the archive and checks its size budgets. The steps are also available directly
through the pinned XSH runtime:

```text
sh bootstrap/buildlib-tasks build.xsh doctor --target <triple>
sh bootstrap/buildlib-tasks build.xsh fetch --target <triple>
sh bootstrap/buildlib-tasks build.xsh build --target <triple> [--cc-cache kache]
sh bootstrap/buildlib-tasks build.xsh qualify --target <triple>
sh bootstrap/buildlib-tasks build.xsh package --target <triple>
sh bootstrap/buildlib-tasks build.xsh reproduce --target <triple>
sh bootstrap/buildlib-tasks build.xsh compare-reference --target <triple>
sh bootstrap/buildlib-tasks build.xsh assemble
sh bootstrap/buildlib-tasks build.xsh published-smoke --target <triple>
sh bootstrap/buildlib-tasks build.xsh check-budgets --target <triple>
```

`assemble` defaults to all supported triples and refuses dirty checkouts
and unqualified archives. Acquisition (`fetch`) may use the network; compilation runs
from verified cached inputs only. The controller runs under the pinned XSH runtime. The only
remaining Python use is upstream Node's own `./configure`, gyp and `tools/install.py`, which run
with the `python3` on `PATH`.

## Verification

- `make test` runs the native `xsht` suite under `tests/*_test.xsh`; `make coverage` runs it with
  line coverage and writes `.work/tmp/coverage/coverage.json`.
- `make lint` runs `xsht check` over `build.xsh` and the script and test directories.
- `tests/controller_test.xsh` checks target selection, configure recipes, toolchain and source locks, input handling, and patch application. The macOS host probe requires the Xcode and SDK versions in `bootstrap.lock.json`.
- `tests/release_test.xsh` checks assembly, checksums and clean-checkout requirements for the release workflow. The workflow checks built archives and published-asset layout.
- `tests/product_test.xsh` and `tests/elf_test.xsh` cover Mach-O and ELF identity, relocation, and hardening checks. `make verify` checks the actual artifact. `tests/smoke_test.xsh` covers the owned help footer and smoke probes.
- `tests/cli_test.xsh` covers the controller CLI argument and exit contract through the process boundary. `tests/compare_test.xsh` exercises comparison, reproduction and record logic. The native runtime comparison workload is described in [Performance](docs/PERFORMANCE.md).
- `make build verify` and `make repro` are separate native artifact checks. The sealed controller checks need neither a complete Node build nor publication.

## Invariants

The controller and release scripts run on the pinned XSH runtime and import Buildlib's XSH modules.
The vendored `bootstrap/buildlib-tasks` verifies the pinned XSH runtime and `buildlib-xsh.zip`
archive and every extracted module against `bootstrap/buildlib-tasks.lock`; never vendor or edit
those modules. `bootstrap/xsht` runs the matching pinned `xsht` runtime for `make lint` and
`make test`. No floating tags or unpinned downloads in a reproducible path. Every shipped claim is
proven by a test that fails when the claim is wrong. Worktrees and scratch live under `.work/`,
never `/tmp`. Commits use Conventional Commit format with the area as scope.

`scripts/targets_lib.xsh` owns the supported set and the product names. `scripts/node_lib.xsh` owns
the per-target configure recipe and rejects banned flags (`-march=native`, `-ffast-math`,
`--fully-static`, `--enable-thin-lto`). Locks verify bytes before use. `sources.lock.json`,
`bootstrap.lock.json`, and `release-budgets.json` carry `schema_version` 1; they record the upstream
inputs, the toolchain `doctor` checks, and the per-target size ceilings.

## Map

- `docs/DEVELOPMENT.md` — setup, bootstrap hosts, development tools.
- `docs/RELEASE.md` — release workflow, `release-<sha>` tag, asset layout, installation.
- `docs/SECURITY.md` — hardening gates and threat-model limits.
- `docs/REPRODUCE.md` — locked builds, reference revisions, reproduction.
- `docs/COMPATIBILITY.md` — inclusions, deliberate differences, runtime floors.
- `docs/PERFORMANCE.md` — comparison methodology and measured results.
- `docs/buildlib-adoption.md` — what this repository uses from Buildlib and how to repin.
