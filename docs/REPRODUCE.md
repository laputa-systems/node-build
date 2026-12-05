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

- Design conventions: `laputa-systems/python-build` at `cde895aee64148cbee11adf5ad57c2fcb1d04941`
  (`main`, 2026-10-25).
- Hardening machinery: the Mach-O parser and signature checks (now
  `buildlib.macho`) and the dependency resolution in `buildsys/macho_paths.py` follow `laputa-systems/python-build` at
  `5227de3f57d0f93b49b09c3559c4a2b01e9df5e`
  (`fix(hardening): enforce final binary protections`, 2026-10-25).
  Install-name edit helpers were deliberately not carried over: this product
  ships no private dylibs. The ELF parser (now `buildlib.elf`) is original to this repo — a
  dependency-free ELF64 parser implementing the same gate categories
  (PIE, arch, interpreter/dependency closure, RELRO, BIND_NOW, NX) for
  musl targets.

## Vendored-source patches

The help footer patch and the ICU patch apply on every target. The macOS
deployment floor is hardcoded in `common.gypi`. At extraction an exact-match
patch sets that floor (see `PRODUCT_PATCHES` in `buildsys/node.py`, patch level
recorded in the build receipt):

- `common.gypi`: `MACOSX_DEPLOYMENT_TARGET` `13.5` → `26.0`.
- `tools/icu/icu_small.json` (`ICU_PATCHES`): keep the break-iterator data that
  the small-ICU filter removes; without it `Intl.Segmenter` crashes. See
  [COMPATIBILITY.md](COMPATIBILITY.md#deliberate-differences-from-upstream-defaults).

Application is idempotent, fails loudly on unexpected content, and forces
reconfiguration through the recipe fingerprint.

## Compiler cache

`build --cc-cache kache` (`make build CC_CACHE=kache`) runs Node's configure
and make with kache's compiler shims first on `PATH` and `KACHE_BASE_DIR` set
to the extracted Node source, so worktrees share cache entries. Install the
shims once with `kache init --shims`. On a miss kache compiles with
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
