# Development environment

node-build runs its controller on a pinned Python 3.15 with the pinned
`laputa-buildlib` wheel, provisioned by the vendored
[buildlib bootstrap](https://github.com/laputa-systems/buildlib/blob/main/docs/bootstrap.md).
No distribution Python, `uv`, or `pip` is required on the build path. The shim
verifies the interpreter archive by size and SHA-256 and the wheel by SHA-256.

```sh
sh bootstrap/buildlib-run -- build.py controller-test
sh bootstrap/buildlib-run -- -c 'import sys, buildlib; print(sys.version, buildlib.__file__)'
```

Arguments after `--` go to Python. The shim targets Apple Silicon macOS and
Linux x86_64 or arm64. Linux needs the musl loader and musl >= 1.2.5. This
vendored copy has no uv fallback: without a compatible loader, it fails before
running the pinned interpreter.

## One-command setup

```sh
make setup          # or: sh scripts/setup-dev
make lint test
```

`scripts/setup-dev` is idempotent. It installs the distribution packages below
on a verified Linux distribution, installs the pinned `uv` for development
tooling, syncs the locked development dependencies, and checks that the
bootstrap brings up Python and the wheel. It fails clearly on an unverified
distribution.

| Package (Linux) | Consumer |
| --- | --- |
| `curl`, `ca-certificates` | `buildlib-run` and `scripts/setup-dev` downloads |
| `tar`, `xz-utils` | archive extraction (`buildlib-run`, `setup-dev`) |
| `git` | release provenance, the controller tests |
| `make` | the documented `make` gates |
| `musl` (Ubuntu 26.04, Debian 13) | the Linux loader required by `buildlib-run` |

On macOS, install the Xcode command line tools (`xcode-select --install`) for
the native toolchain; everything else comes from the bootstrap.

## Development tools

`make lint` runs Ruff and ty, pinned in `uv.lock` and installed by `make setup`.
They are development-only, not controller runtime dependencies.

## Optional tools

- `perf-gate-ready` gates benchmark timings; without it the benchmark harness
  reports the timing as deferred and non-gating.
- A native toolchain matching `bootstrap.lock.json` is required for `make
  build|verify|repro`; it is not needed for `make lint test`.

See [buildlib-adoption.md](buildlib-adoption.md) for how the bootstrap and shared
helpers were adopted, and [REPRODUCE.md](REPRODUCE.md) for the locked build chain.
