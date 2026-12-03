# node-build

`make clean` removes the root build and release outputs and the Ruff cache.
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

`build` fetches, compiles, and packages one target; `CC_CACHE=kache` (`--cc-cache kache`) caches C/C++ compiles for development builds (see [Reproduction](docs/REPRODUCE.md#compiler-cache)); `verify` qualifies the archive and checks
its size budgets. The steps are also available directly:

```text
sh bootstrap/buildlib-run -- build.py doctor
sh bootstrap/buildlib-run -- build.py fetch --target <triple>
sh bootstrap/buildlib-run -- build.py build --target <triple> [--cc-cache kache]
sh bootstrap/buildlib-run -- build.py qualify --target <triple>
sh bootstrap/buildlib-run -- build.py package --target <triple>
sh bootstrap/buildlib-run -- build.py reproduce --target <triple>
sh bootstrap/buildlib-run -- build.py compare-reference --target <triple>
sh bootstrap/buildlib-run -- build.py assemble
sh bootstrap/buildlib-run -- build.py published-smoke --target <triple>
sh bootstrap/buildlib-run -- build.py check-budgets --target <triple>
sh bootstrap/buildlib-run -- build.py controller-test
```

`assemble` defaults to all supported triples and refuses dirty checkouts
and unqualified archives. Acquisition (`fetch`) may use the
network; compilation runs from verified cached inputs only.

## Verification

- `make test` calls `make controller-test`. The pinned x86_64 Alpine release environment, with Git for fixture repositories, passed all 74 tests on both runs. Under local x86_64 emulation the runs took 0.81 s and 0.85 s after provisioning.
- `make coverage` runs the controller suite with branch instrumentation across the 21 first-party Python files and writes `.work/coverage/report.json`. Use the ordinary Ubuntu controller environment or a host that satisfies the local lock check.
- The hosted Ubuntu ARM64 test job ran 76 cases and skipped the host lock check in the coverage trial, which requires musl on Linux. The pinned Alpine runs exercise that check.
- `make lint` runs Ruff and ty. It passed in 0.67 s on the first macOS ARM64 run and 0.08 s warm.
- `tests/test_controller.py` checks target selection, configure recipes, toolchain and source locks, input handling, and patch application. The macOS host probe requires the Xcode and SDK versions in `bootstrap.lock.json`.
- `tests/test_release.py` checks assembly, checksums and clean-checkout requirements for the release workflow and `dl` consumer. The workflow checks built archives and published-asset layout.
- `tests/test_product.py` and `tests/test_elf.py` cover Mach-O and ELF identity, relocation, and hardening checks. `make verify` checks the actual artifact. `tests/test_help_footer.py` covers the owned help footer.
- The full controller CLI argument and exit contract has no process-level test in `make test`. `tests/test_compare.py` exercises the result comparison logic. The native runtime comparison workload is described in [Performance](docs/PERFORMANCE.md).
- `make build verify` and `make repro` are separate native artifact checks. The sealed controller checks need neither a complete Node build nor publication.

## Invariants

The controller's only Python dependency is `laputa-buildlib`, pinned to one version in
`pyproject.toml`/`uv.lock`, `sources.lock.json`, and `bootstrap/python.lock`. The vendored
`bootstrap/buildlib-run` verifies the pinned interpreter and wheel before running the controller with
the wheel on `PYTHONPATH`; `buildsys/__init__.py` fails loudly when `buildlib` is absent.
No floating tags or unpinned downloads in a reproducible path. Every shipped claim is proven by a
test that fails when the claim is wrong. Worktrees and scratch live under
`.work/`, never `/tmp`. Commits use Conventional Commit format with the area
as scope.

`buildsys/targets.py` owns the supported set, layered on `buildlib.targets`. `buildsys/product.py` owns
archive and metadata naming. `buildsys/recipes.py` owns the per-target
configure recipe and rejects banned flags (`-march=native`, `-ffast-math`,
`--fully-static`, `--enable-thin-lto`). Locks verify bytes before use. Every lock file carries `schema_version` 1; `sources.lock.json` records the upstream inputs, `bootstrap.lock.json` the toolchain `doctor` checks, and `release-budgets.json` the per-target size ceilings.

## Map

- `docs/RELEASE.md` — release workflow, `release-<sha>` tag, asset layout, `dl` hook.
- `docs/DIAGNOSE.md` — assembly fixture reproductions.
- `docs/SECURITY.md` — hardening gates and threat-model limits.
- `docs/REPRODUCE.md` — locked builds, reference revisions, reproduction.
- `docs/COMPATIBILITY.md` — inclusions, deliberate differences, runtime floors.
- `docs/PERFORMANCE.md` — comparison methodology and measured results.
