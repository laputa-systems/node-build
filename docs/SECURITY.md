# Security policy

## Hardening enforced by the release gate (macOS)

Every shipped Mach-O image is scanned from its own headers and load commands
(`buildlib.macho`, categories in `buildsys/validate_product.py`):

- Thin images are 64-bit arm64; fat/universal images are rejected.
- `bin/node` is present as an `MH_EXECUTE` image; every `MH_EXECUTE` image has `MH_PIE`.
- Exactly one version command; platform is macOS; `minos` equals the locked
  deployment target (26.0), not merely newer-or-equal.
- Every `LC_LOAD_DYLIB` is a normalized `/usr/lib/` or `/System/Library/` path, or an
  `@rpath`/`@loader_path`/`@executable_path` reference that resolves inside the installed tree.
  Every `LC_RPATH` is an existing normalized path below `/usr/lib/` or `/System/Library/`, or an
  `@loader_path`/`@executable_path` directory that resolves inside the installed tree.
- Every image passes `codesign --verify --strict`.
- `bin/node`, `LICENSE`, and the `node_api.h` and `node.h` headers must be present;
  `bin/npm`, `bin/npx`, and `lib/node_modules` must be absent.
- `bin/node` has no stagedir path leaks.

The per-target `hardening-report.json` records every image, its version,
dependencies, and each check. Negative fixtures (non-PIE, wrong arch,
malformed headers, bad rpaths) prove the validator fails when it should.

## Hardening enforced by the release gate (Linux)

Every shipped ELF image is scanned from its own ELF header, program
headers, and dynamic section (`buildlib.elf`, no external tools):

- Every image is 64-bit little-endian and matches the target architecture
  (x86-64 or AArch64); 32-bit files and wrong-arch images are rejected.
- Every image passes the PIE hardening baseline; `ET_EXEC` non-PIE images are rejected.
- The `bin/node` interpreter is exactly the target's musl loader
  (`/lib/ld-musl-x86_64.so.1` or `/lib/ld-musl-aarch64.so.1`).
- Every `DT_NEEDED` entry is in the allowlist
  (`ALLOWED_NEEDED` in `buildsys/elf_policy.py`); absolute paths and `..`
  escapes are rejected. `bin/node` may need only the matching
  `libc.musl-<arch>.so.1`. No `DT_RPATH`/`DT_RUNPATH` may be present.
- `buildlib.elf.hardening_violations` is empty: `PT_GNU_RELRO` present,
  `DF_BIND_NOW`/`DF_1_NOW` set, `PT_GNU_STACK` non-executable, and no
  writable-and-executable `PT_LOAD` segment.
- Same presence/absence and path-leak rules as macOS above.

Negative fixtures (non-PIE, wrong arch, bad interpreter, bad dependency,
RPATH present, missing RELRO/BIND_NOW, executable stack) prove the
validator fails when it should.

## Threat-model limits

- Signatures are ad-hoc on macOS: they prove integrity from packaging to
  install, not Apple notarization or a Developer ID chain. No
  hardened-runtime or notarization claim is made. The Linux binary carries
  no signature; checksums detect byte changes, but do not authenticate an artifact.
- The OpenSSL `__cstring` config block embeds an inert absolute build path
  (literal `$(BUILDTYPE)`, never resolvable). The official nodejs.org binary
  ships the identical pattern. It is reported as informational, not gated:
  it cannot influence loading, and all load paths are still gated.
- Assembly checks the build receipt against the checkout revision and source lock,
  and checks the package and qualification records against the archive. The
  reproducibility command measures bit equality in two rebuilds.
- Network access exists only in acquisition (`fetch`) and the interpreter
  bootstrap (`bootstrap/buildlib-run` fetching the pinned CPython archive and
  `laputa-buildlib` wheel). The interpreter archive is verified by size and SHA-256,
  and the wheel by SHA-256. Compilation runs from verified cached inputs.
