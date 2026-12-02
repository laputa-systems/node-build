# Graviola crypto spike (node-build openssl-spike worktree only)

Proves Graviola primitives can serve real `node:crypto` paths: Node 26.14.0
`EVPMDCtxPointer` SHA-2 (256/384/512), `HMACCtxPointer` HMAC-SHA-2,
`CSPRNG` randomness, and `CipherCtxPointer` AES-128/256-GCM plus
ChaCha20-Poly1305 are diverted through the C ABI in `src/lib.rs`.
Unserved shapes fail closed instead of falling through to OpenSSL.

## Layout

- `Cargo.toml` / `Cargo.lock` — `graviola-node-shim` staticlib, path-dep on
  the local `laputa-systems/graviola` fork. Never vendored; spike only.
- `src/lib.rs` — per-algorithm families (`g_sha{256,384,512}_*`,
  `g_sha3_{256,512}_*`, `g_hmac_sha{256,384,512}_*`, `g_aesgcm_*`,
  `g_random_fill`, `g_pbkdf2`, `g_scrypt`, `g_hkdf`) over opaque contexts
  (compile-time size/align asserts; the asserts caught SHA-3's 200-byte
  sponge needing 512-byte slots). `GRAVIOLA_SHIM_MARKER` env names a file
  that records every served init (proof of service). SHA-3 contexts are not
  `Clone`, so `hash.copy()` fails closed for them by design. KDFs use
  RustCrypto (`pbkdf2`/`scrypt`/`hkdf` 0.12/0.11/0.12, locked) since
  Graviola ships no KDFs.
- `include/graviola_shim.h` — C header consumed via recipe cflags.
- `graviola-divert.patch` — all C++ diverts, applied by hand to the
  extracted source (`build/src` is ignored):
  - `EVPMDCtxPointer` SHA-2 init/update/final/clone + size/XOF/digest
    branches, dispatched on the stashed NID. Unserved digests return false;
    served shapes never initialize EVP.
  - `HMACCtxPointer` (EVP_MAC backend) HMAC-SHA-2 with validity extended to
    diverted contexts; unserved MACs return false.
  - `CipherCtxPointer` AES-GCM/ChaCha20-Poly1305: two-step init stashes the
    cipher NID (`CipherBase` passes cipher first, key/iv second with a null
    `Cipher`); the keyless first call only establishes the type. Served
    shapes run zero EVP calls with key material; unserved shapes return
    false. `finalOutputSize()` covers the buffered flush.
  - `CipherBase::Final` sizes its output with `finalOutputSize()` instead of
    the block size.
  - `CSPRNG` routes entirely through `g_random_fill`; the OpenSSL DRBG
    polling loop is gone.

## Reproduce

```sh
cd rust-shim && cargo build --release
# apply graviola-divert.patch to the extracted source tree
# build with the spike recipe (default configure + shim -I/-L), then:
GRAVIOLA_SHIM_MARKER=$PWD/.work/tmp/shim-marker \
  sh bootstrap/buildlib-run -- build.py package --target aarch64-apple-darwin
GRAVIOLA_SHIM_MARKER=$PWD/.work/tmp/shim-marker \
  sh bootstrap/buildlib-run -- build.py qualify --target aarch64-apple-darwin
```

## Proven (2026-12-01, aarch64-apple-darwin)

- `qualify`: 18/18 smoke checks pass; marker file confirms the shim served
  both digests.
- Streaming multi-update, 100 KB multi-block (matches `shasum -a 256`),
  and mid-stream `hash.copy()` all return correct digests.
- HMAC-SHA-2: RFC 4231 case 2 plus 384/512 variants, split updates,
  100-byte key (key-hash path), empty key/data all match Python/OpenSSL.
  Node's `Hmac` has no JS `.copy()`, so the shim clone path is
  compile-covered; the digest clone is runtime-verified via `hash.copy()`.
- AES-128/256-GCM and ChaCha20-Poly1305: roundtrip, split updates, AAD,
  tamper rejection, and byte-identical outputs vs the pre-divert OpenSSL
  binary (4164-byte GCM vector; short AES-128/ChaCha vectors). Buffering is
  unbounded (spike limitation); only 12-byte IV / 16-byte tag shapes with
  matching key lengths divert.
- Random: `randomBytes`/`randomUUID` via Graviola SystemRandom; 111 fills
  served in one qualify run.
- Fail closed: unserved digests, MACs, and ciphers return errors instead of
  touching OpenSSL (`digestInit`/HMAC `init`/cipher `init` reject; EVP setup
  runs only the keyless cipher-type call needed by later queries, never with
  key material on a diverted path). Honest red list: 17/18, sole failure
  `https` at `setSecureContext`'s SHA-1 sessionIdContext -- TLS needs its
  own port, no shortcut.
- `nm`: zero `SSL_`/`EVP_`/`BIO_` text symbols attributable to OpenSSL in
  the no-SSL baseline (separate build); mbedtls/X.509 hits are LIEF's
  bundled copy for SEA tooling.

## Known gaps (not this prototype)

- No `catch_unwind` across FFI; no zeroization of shim contexts.
- PBKDF2, scrypt, HKDF, MD5/SHA-1 have no Graviola provider (needs
  RustCrypto or a retire decision per modern policy).
- TLS/X.509/QUIC untouched; `getDigest` reports `EVP_sha256()` for diverted
  contexts (sole caller is Hash copy — verified by source audit).
