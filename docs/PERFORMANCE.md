# Performance methodology

Compare against the trustworthy contemporary reference on the same native
machine: the official `node-v26.14.0-darwin-arm64` binary, same Node
version, workload, environment, and warmup. Control CPU baseline and
report the machine. On a busy host, interleave paired sides (AB/BA) and say so.

```sh
sh bootstrap/buildlib-tasks build.xsh compare-reference --target aarch64-apple-darwin [--reference /path/to/node]
```

Defaults to `node` on `PATH`; refuses version mismatches. Minimum 5 runs
per side, alternating which runs first within each pair. Startup starts with
the reference and JSON with the candidate, so the two five-pair probes give
each side five first positions. Reports per-probe samples, median, spread, and one
verdict: faster, slower, no-measurable-difference, or inconclusive. A gap
inside the run-to-run spread is no measurable difference. Error counts and
output correctness are always checked; a fast wrong answer proves nothing.

## Measured results (2026-10-26, arm64, host-shared timing)

| Probe | Reference (median of 5) | Candidate (median of 5) | Verdict |
| --- | --- | --- | --- |
| Cold startup | ~30.1 ms | ~30.9 ms | no-measurable-difference |
| JSON parse/stringify (60× 500-item docs) | 2 ms | 2–3 ms | no-measurable-difference |

First-sample startup is dominated by page cache on both sides; steady-state
samples converge. No optimization is claimed and none gates the release:
PIE-vs-non-PIE stays an experimental comparison only, and non-PIE is never
published. Production PGO is deferred until it can be qualified.

## Measured results (2026-10-26, x86_64 musl, host-shared timing)

Reference is the system `node` v26.12.1 (musl-linked) on the same Alpine
host; candidate is the freshly packaged `bin/node`, 5 alternating runs.

| Probe | Reference (median of 5) | Candidate (median of 5) | Verdict |
| --- | --- | --- | --- |
| Cold startup | 15.3 ms (first sample 86.3 ms cold page cache) | 15.2 ms | no-measurable-difference |
| JSON parse/stringify (60× 500-item docs) | 7 ms | 7 ms | no-measurable-difference |

## Size

The ceilings in `release-budgets.json` (keyed by target under `targets`) are the authority for
each target's measured artifact, byte counts, digest, and provenance. The measured values include
about 15% headroom. The single `node` binary dominates each payload. The release build fails when
a ceiling is exceeded, and a human reviews whether the growth is justified.

## Benchmark entrypoint

`make bench` runs the full selected suite and is manual-only. It includes native
builds that take an estimated two hours per target. Use the locked environment
and select a smaller tier for iteration:

```sh
make bench-list
make bench-check
make bench BENCH_ARGS='--tier edit --dry-run'
make bench BENCH_ARGS='--tier edit'
make bench-check BENCH_ARGS='--tier change --area size'
```

`--tier` is a ceiling: `edit`, `change`, `scenario`, or `full`. Repeat
`--workload NAME`, `--area AREA`, or `--skip NAME` to select or exclude names.
Name and area filters intersect. Unknown and empty selections fail. Unsupported
platforms and other exclusions are printed and recorded. `bench-check` defaults
to Edit; `bench` defaults to Full. Dry runs do not preflight or write files.

| Workloads | Tier and area | Purpose and estimated cost | Requirements | Output |
| --- | --- | --- | --- | --- |
| `harness-tests` | Edit, harness | Comparison and budget correctness, seconds | Pinned XSH runtime | Run log |
| `size-darwin`, `size-musl`, `size-musl-arm64` | Change, size | Compressed and installed size, seconds | Target archive in `dist/` | Run log and size verdict |
| `compare-darwin`, `compare-musl`, `compare-musl-arm64` | Scenario, runtime | Five interleaved startup and JSON pairs, minutes | Native candidate and reference Node 26.14.0, `perf-gate-ready` | Run log and comparison record |
| `build-darwin`, `build-musl`, `build-musl-arm64` | Full, build | Native build and packaging elapsed time, two hours | Locked native toolchain, cached inputs, disk space, `perf-gate-ready` | Run log and build outputs |

`make bench-list` prints each command (runtime comparisons add a run ID at
dispatch). A run writes logs and `summary.json`
to a dated directory in `.work/benchmark/`. A successful size check means the
archive is within the existing ceilings. Other completions are not performance
verdicts. The driver checks selected inputs before running any workload:
size and runtime workloads require a build receipt matching the current clean
checkout, target, Node version and source lock. Size checks also require the
package record to match the receipt and archive bytes; runtime checks require
the candidate binary digest to match the receipt before executing it. A direct
`compare-reference` invocation remains an exploratory comparison without this
benchmark-driver provenance gate. The driver checks the timing gate before
and after timed workloads. A failed post-check makes timing inconclusive.
Each comparison reserves a new directory under
`build/<target>/compare-work/run-<id>/`, where its probes run and its
`compare-record.json` is retained. An explicit `--run-id` must be 16 lowercase
hexadecimal digits and refuses an existing directory; without it the harness
generates an ID. The historical `compare-work/compare-record.json` remains an
atomic copy of the latest completed result. The benchmark driver supplies
its own unique ID and copies only its invocation's record into its dated,
unique run directory; a missing record is an error. It never uses the shared
latest file. Each invocation also writes a sibling `compare-inputs.json`
that binds the exact comparison-record SHA-256 to the reference and candidate
executable paths, sizes and SHA-256 values. The driver copies the sibling
receipt with the matching record and refuses a missing or mismatched pair.
The existing comparison JSON and latest-record payload are unchanged.

The comparison snapshots file metadata before the version checks and samples,
then requires unchanged identity/size/timestamps while hashing both executable
files after the probes. This catches ordinary mutations without reading binary
contents into cache before startup samples. Hashing is included in the whole
command duration, not in individual probe timings. It is not a guarantee
against concurrent mutations restored between checks, changes before the
invocation, or changes to dynamic dependencies. Direct exploratory comparisons
still do not require a build receipt. Build outputs stay in `build/` and
`dist/`. Preflight does not verify free disk or stale processes, nor does it
isolate inputs from concurrent edits after the check. Inspect those before a
long run.

The JSON probe uses monotonic `process.hrtime.bigint()` converted to fractional
milliseconds and validates 30,000 parsed items; startup
checks the process exit. Neither represents a complete application. The runtime
comparison uses an upstream reference rather than an accepted prior build. It
has no release timing gate. The size gate uses the archived file length and sum
of regular file sizes, not RAM. Build time has no budget or accepted baseline.
For diagnosis, use separate untimed `node --cpu-prof` runs and platform process,
memory, and I/O tools; their overhead and process coverage must be recorded.
