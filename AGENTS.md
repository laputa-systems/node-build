# node-build

The controller, test suite and release scripts run on the pinned XSH runtime and import
Buildlib's XSH modules through `bootstrap/buildlib-tasks`; never vendor or edit the extracted
modules. The repository refuses a tracked `.py` file, the old Python bootstrap
(`bootstrap/buildlib-run`, `bootstrap/python.lock`) and `uv.lock`.

The only Python on the build path is upstream Node's own `./configure`, gyp and
`tools/install.py`. They run with the `python3` on `PATH`; `doctor` and the build receipt report
that version, and `bootstrap.lock.json` records the per-platform version the release workflow
provides (Linux: the pinned Alpine `python3` package; macOS: what `actions/setup-python` installs).

Keep every behavioural invariant: target set and baselines, configure flags and banned-flag
checks, environment handling, patch sets and their order, lock formats, the bytes of every JSON
record written, archive names and metadata, checksums, refusals (dirty checkout, unqualified
archive, unsafe archive member, forbidden path references, wrong hardening), exit codes (130 after
Ctrl-C, 143 after SIGTERM), and `make` targets and variables.

Locks verify bytes before use. `sources.lock.json` pins every upstream input; `bootstrap.lock.json`
pins the toolchain checks and `build_python`; `release-budgets.json` pins size ceilings;
`bootstrap/buildlib-tasks.lock` pins the XSH runtime, Buildlib archive and every module; and
`bootstrap/xsht-runtime.lock` pins the matching `xsht` runtime. Scratch lives under `.work/tmp`
and never `/tmp`. Run heavy work through `agent-admit` when the host requires it, use `rg` and
`fd` for search, and keep shell POSIX.

Do not remove or weaken a check, guard or test to make a gate pass. Use ordinary XSH error
messages; do not imitate Python exception text. Work only in the assigned worktree and push the
lane branch. Do not run formatters over files you did not write.

## Layout

- `build.xsh` — argument parsing and command dispatch only.
- `scripts/common.xsh` — shared paths, JSON, process and string helpers.
- `scripts/targets_lib.xsh` — targets, product names, configure recipes and flag policy.
- `scripts/toolchain_lib.xsh` — bootstrap lock validation, toolchain probes and doctor findings.
- `scripts/node_lib.xsh` — source extraction, patch series, configure, make, build receipt.
- `scripts/icu4x_lib.xsh` — ICU4X producer workspace, data generators and Temporal data staging.
- `scripts/package_lib.xsh` — installer invocation, pruning, hardening report, archives, budgets.
- `scripts/product_lib.xsh` — product validation, ELF/Mach-O policy and relocation.
- `scripts/qualify_lib.xsh` — smoke probes, ICU contract checks, qualification and published smoke.
- `scripts/release_lib.xsh` — record validation, release assembly and checksums.
- `scripts/compare_lib.xsh` — runtime comparison and reproduction records.
- `scripts/bench_lib.xsh` — tiered benchmark selection and preflight.
- `scripts/icu4x_reference.xsh` — segmenter UTF-16 witness generator.
- `.github/workflows/scripts/` — native build entry and locked Xcode selector.
- `tests/` — native `xsht` tests, frozen contract data and fixtures.

`make clean` removes root build and release outputs and the benchmark directory, refusing symlinks.
The roadmap, [docs/roadmap.md](docs/roadmap.md), holds future work.
