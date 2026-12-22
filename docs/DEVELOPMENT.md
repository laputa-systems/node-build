# Development environment

node-build runs its controller, tests and release scripts on the pinned XSH runtime with
Buildlib's XSH modules, provisioned by the vendored
[buildlib bootstrap](https://github.com/laputa-systems/buildlib/blob/main/docs/bootstrap.md).
No distribution Python, `uv`, or `pip` is required for this repository's code. The shim verifies
the XSH runtime and `buildlib-xsh.zip` archive by size and SHA-256 and every extracted module by
SHA-256 before executing the controller. Upstream Node's `./configure`, gyp and
`tools/install.py` still need the `python3` on `PATH`.

```sh
sh bootstrap/buildlib-tasks build.xsh controller-test
sh bootstrap/xsht test
```

Arguments after the catalog go to the controller. The bootstrap targets Apple Silicon macOS and
Linux x86_64 or arm64. The pinned XSH runtimes are static binaries; no host musl loader is needed.

## One-command setup

```sh
make setup          # or: sh scripts/setup-dev
make lint test
```

`scripts/setup-dev` is idempotent. It installs the distribution packages below on a verified
Linux distribution and checks that the bootstrap brings up the pinned XSH runtime. It fails
clearly on an unverified distribution.

| Package (Linux) | Consumer |
| --- | --- |
| `curl`, `ca-certificates` | bootstrap downloads |
| `tar`, `xz-utils` | archive handling |
| `git` | release provenance, the controller tests |
| `make` | the documented `make` gates |

On macOS, install the Xcode command line tools (`xcode-select --install`) for the native
toolchain; everything else comes from the bootstrap.

## Development tools

`make lint` runs `xsht check` over `build.xsh`, `scripts/`, `tests/` and
`.github/workflows/scripts/`. `make test` runs the native `xsht` suite. Both run on the pinned
`xsht` runtime from `bootstrap/xsht-runtime.lock`.

## Optional tools

- `perf-gate-ready` gates benchmark timings; without it the benchmark harness reports the timing as
  deferred and non-gating.
- A native toolchain matching `bootstrap.lock.json` is required for `make build|verify|repro`; it
  is not needed for `make lint test`.

See [buildlib-adoption.md](buildlib-adoption.md) for what this repository uses from Buildlib, and
[REPRODUCE.md](REPRODUCE.md) for the locked build chain.
