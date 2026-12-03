# Reproduce the build

`bootstrap.lock.json` pins the build toolchain: the macOS sections pin the Apple toolchain,
the `linux_*` sections pin the per-architecture Alpine musl toolchain, and `doctor` verifies the section
matching the requested target's machine. `sources.lock.json` pins every upstream input by
SHA-256 and size; downloaded bytes are verified before use.

Run the locked chain for each supported triple (`doctor` refuses a toolchain that
does not match `bootstrap.lock.json`; `fetch` verifies downloaded bytes
against `sources.lock.json` before caching; compilation uses only verified
cached inputs, no network). The controller runs through the vendored buildlib
bootstrap, which supplies a pinned Python 3.15 and the pinned wheel, so no
distribution Python is required (see [DEVELOPMENT.md](DEVELOPMENT.md)):

```sh
sh bootstrap/buildlib-run -- build.py doctor --target <triple>
sh bootstrap/buildlib-run -- build.py fetch --target <triple>
sh bootstrap/buildlib-run -- build.py build --target <triple>
```

## Reference revisions consulted

- Design conventions: `../python-build` at `cde895aee64148cbee11adf5ad57c2fcb1d04941`
  (`main`, 2026-10-25).
- Hardening machinery: the Mach-O parser and signature checks (now
  `buildlib.macho`) and the dependency resolution in `buildsys/macho_paths.py` follow `../python-build` at
  `5227de3f57d0f93b49b09c3559c4a2b01e9df5e`
  (`fix(hardening): enforce final binary protections`, 2026-10-25).
  Install-name edit helpers were deliberately not carried over: this product
  ships no private dylibs. The ELF parser (now `buildlib.elf`) is original to this repo — a
  dependency-free ELF64 parser implementing the same gate categories
  (PIE, arch, interpreter/dependency closure, RELRO, BIND_NOW, NX) for
  musl targets.

## Vendored-source patches

The help footer patch applies on both targets. The macOS deployment floor is
hardcoded in `common.gypi`. At extraction an exact-match patch sets that floor
(see `PRODUCT_PATCHES` in `buildsys/node.py`, patch level recorded in the
build receipt):

- `common.gypi`: `MACOSX_DEPLOYMENT_TARGET` `13.5` → `26.0`.

Application is idempotent, fails loudly on unexpected content, and forces
reconfiguration through the recipe fingerprint.

On all targets, `build` also applies `patches/node/0001-graviola-crypto-divert.patch`
with exact context and no fuzz, and copies `rust/include/graviola_shim.h`
into `deps/ncrypto`. A tree that holds a different revision of the patch fails
and needs a clean build. The shim compiles offline with the pinned Rust
toolchain from the crates `fetch` vendored into `build/crypto-shim/vendor`.
The SLH-DSA patch reproduces [the owned fork commit](https://github.com/laputa-systems/signatures/commit/51413d41f980f02a8d907bfd18df2bad2018fc78) against the pinned crate; each modified source file is checked before and after patching.
The same archive includes patched rustls-ffi for the adapter loopback. On Linux, GNU `ld.bfd -r` prelinks the archive and the pinned LLVM tools strip debug data and localize all globals outside the shim and rustls allowlist. The final Node link uses the target-specific mold 3.0.0 archive pinned in `sources.lock.json`: `fetch` verifies and caches it, and the build stages its executable offline. GCC receives `-fuse-ld=mold` and a `-B` path to that verified executable. The build receipt records the final linker input and the separate relocatable prelink. The Rust compiler uses the same CPU floors as the C/C++ recipes.

For a musl builder without Rust, set `RUSTUP_HOME`, `CARGO_HOME`, and `TMPDIR` to writable locations, then run `sh bootstrap/musl-rust` and add `$CARGO_HOME/bin` to `PATH`. This installs the pinned Rust nightly with LLVM tools using a digest-verified rustup installer.
The archive reaches the link through `LDFLAGS` under a stable name, so a
changed shim leaves every link command unchanged. Instead, `build` records the
archive digest in `out/Release/.graviola-shim.sha256` and, when it differs,
deletes the executables in `out/Release` that contain shim symbols; Make
relinks only those. The build receipt records the archive, its digest, and
the patch digest.

## Compiler cache

`build --cc-cache kache` (`make build CC_CACHE=kache`) runs Node's configure
and make with kache's compiler shims first on `PATH` and `KACHE_BASE_DIR` set
to the extracted Node source, so worktrees share cache entries. Install the
shims once with `kache init --shims`. This option also selects kache as the
Rust compiler wrapper for the unified shim. The default build and `reproduce`
disable inherited Cargo compiler wrappers. On a miss kache compiles with
`-ffile-prefix-map` and `SOURCE_DATE_EPOCH=0`, so cached builds are not
byte-identical to uncached ones; use the cache for development iteration
only. The build receipt records `compiler_cache` with kache's version.
Without the option, and always under `reproduce`, `build` removes every
kache shim directory from `PATH` and refuses `CC`/`CXX`-style variables that
name kache or directly select one of its compiler shims.

## Independent reproduction

```sh
sh bootstrap/buildlib-run -- build.py reproduce --target <triple>
```

Builds twice from clean trees and compares raw and normalized bytes (macOS:
UUID and code-signature ranges zeroed; Linux: `NT_GNU_BUILD_ID` zeroed).
The verdict covers the `node` binary: two clean Linux rebuilds linked
bit-for-bit identical binaries (129,786,392 bytes, 2026-10-26). Archives are written by `buildlib.release.create_archive` with sorted
entries, root ownership, normalized modes, and `SOURCE_DATE_EPOCH` (0 when
unset) as every mtime, so identical install trees give identical archive
bytes; the verdict still covers only the `node` binary, and a rebuilt
archive must re-pass package + qualify. The verdict distinguishes bit-for-bit
reproducibility, content identity outside signing metadata, and genuine
divergence. Writes `build/<triple>/reproduce-record.json`. A mismatch is
reported, never hidden.

Node's patch series lives in `patches/node/` and is applied in numbered order. Each hunk must match exactly one location after the preceding hunk. Optional replacement files live under `overlays/node/`; `overlays/node.json` maps each source-relative path to the SHA-256 of its upstream bytes. Overlays apply before the series, and a file cannot be both overlaid and patched. A changed upstream hash or ambiguous hunk stops the build.

After a native build, `python3 build.py openssl-census --target <triple>` compares OpenSSL references in Node objects with `baselines/openssl-census-<triple>.json`. `python3 build.py node-suite --target <triple>` compares failures from Node's crypto, webcrypto, TLS and HTTPS tests with `baselines/node-suite-<triple>.json`. Both fail on new entries; entries may disappear. Use `--record` to print the observed names as JSON when establishing or updating a baseline. The census baseline is a JSON array; the suite baseline is an object mapping each failing test to `retire` or its fixing slice. Review and tag suite failures before committing that object. `node-suite` writes the complete runner stdout and stderr under the printed `.work/node-suite/` directory and prints every raw failing test to stderr. Its usual JSON output lists failures outside the frozen baseline after any reviewed retirements. A reviewed retirement applies only when the exact pinned stock case fails for the reviewed reason and a separate product assertion passes on the same binary. `--record` still prints all raw failures and does not apply retirement qualification.

The bundled GYP make generator retains a stamp for each successful multi-output action. A missing output, changed command or newer input reruns the action. The source patch comes from [the GYP fork](https://github.com/laputa-systems/gyp-next/commit/7efa6cad6196cd3673dbbb1e97ce5ea95787cf65).

The macOS ARM64 PKCS#8 failure regression can run against a built source tree and its prelinked shim. It links a test-only provider double into a temporary executable without changing the build:

```sh
NODE_TEST_PBE_SOURCE="$PWD/build/src/node-v26.14.0" \
NODE_TEST_PBE_SHIM="$PWD/build/crypto-shim/aarch64-apple-darwin/libgraviola_node_shim.a" \
uv run --frozen python -m unittest tests.test_node_pbe_failures
```
