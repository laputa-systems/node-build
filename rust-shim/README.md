# Graviola SHA-256 spike (node-build openssl-spike worktree only)

Proves a Graviola primitive can serve a real `node:crypto` path: Node 26.14.0
`EVPMDCtxPointer` SHA-256 init/update/final is diverted to `graviola::hashing`
through the C ABI in `src/lib.rs`, with `node:crypto` otherwise untouched
(still OpenSSL-linked).

## Layout

- `Cargo.toml` / `Cargo.lock` — `graviola-node-shim` staticlib, path-dep on
  the local `laputa-systems/graviola` fork. Never vendored; spike only.
- `src/lib.rs` — `g_sha256_{init,update,final,clone}` over an opaque
  256-byte context (compile-time size/align asserts). `GRAVIOLA_SHIM_MARKER`
  env names a file that records every served init (proof of service).
- `include/graviola_shim.h` — C header consumed via recipe cflags.
- `ncrypto-sha256-divert.patch` — the `deps/ncrypto` divert (flag + context
  members with move/reset semantics, `digestInit` routing on `NID_sha256`,
  `digestUpdate`/`digestFinalInto`/size/`hasXofFlag`/`getDigest`/`copyTo`
  branches). Applied by hand to the extracted source; `build/src` is ignored.

## Reproduce

```sh
cd rust-shim && cargo build --release
# apply ncrypto-sha256-divert.patch to build/src/node-v26.14.0/deps/ncrypto
# build with the spike recipe (default configure + shim -I/-L), then:
GRAVIOLA_SHIM_MARKER=$PWD/.work/tmp/shim-marker \
  sh bootstrap/buildlib-run -- build.py package --target aarch64-apple-darwin
GRAVIOLA_SHIM_MARKER=$PWD/.work/tmp/shim-marker \
  sh bootstrap/buildlib-run -- build.py qualify --target aarch64-apple-darwin
```

## Proven (2026-12-01, aarch64-apple-darwin)

- `qualify`: 18/18 smoke checks pass; marker file present.
- Streaming multi-update, 100 KB multi-block (matches `shasum -a 256`),
  and mid-stream `hash.copy()` all return correct digests.
- `nm`: zero `SSL_`/`EVP_`/`BIO_` text symbols attributable to OpenSSL in
  the no-SSL baseline (separate build); mbedtls/X.509 hits are LIEF's
  bundled copy for SEA tooling.

## Known gaps (not this prototype)

- No `catch_unwind` across FFI; no zeroization of shim contexts.
- PBKDF2, scrypt, HKDF, MD5/SHA-1 have no Graviola provider (needs
  RustCrypto or a retire decision per modern policy).
- TLS/X.509/QUIC untouched; `getDigest` reports `EVP_sha256()` for diverted
  contexts (sole caller is Hash copy — verified by source audit).
