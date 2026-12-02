# Roadmap

This is the single plan for this repository: all current and future work, and the handoff for resuming it. Campaigns are sections below, and their items interleave in **Sequence**. "Resume the roadmap" means continue from **Status**.

## Status

Resumed 2026-12-02. Both original foundation lanes stopped and their owners confirmed retirement. Their commits are integrated into the pushed `product/foundations` branch at `50ef86162`. The coordinator retired both worktrees. The native shim relink check failed its unchanged-input control. GYP regenerated libffi and inspector outputs, and 91 objects, archives or executables changed. Repair incremental generation before repeating the control and forcing an archive digest change.

The opt-in kache controller is integrated on main. Full cold and warm macOS builds in separate worktrees both produced runnable Node 26.14.0 binaries. The cold cache held 4,814 unique entries. In the warm Node source tree kache reported 4,813 hits, two misses and 27 passthroughs. Both executables returned the same SHA-256 for a fixed input. Compilation used the candidate at `e82dca1d3e8`; [PR #203](https://github.com/joshuarli/kache/pull/203) merged the CPU and language-standard fixes. [PR #204](https://github.com/joshuarli/kache/pull/204) merged the simdjson header-probe fix at `7c460a875`. Distribution and a check with the installed release remain open. The cold build’s generated Makefile was restored from the matching warm configure output during compilation. These runs establish cache reuse only.

The macOS foundation archive built at `98e495af4` passed 19/19 runtime checks and measured 22,799,412 bytes compressed. The census now includes the linked ncrypto engine object. Stock Node references 633 OpenSSL symbols and the foundation references 631, including 99 SSL symbols. Stock Node with its matching CLI had zero failures and 64 skips across 928 upstream TAP cases. Two foundation suite runs reproduced the same 54 failures. The committed baselines assign each failure to a roadmap item. The suite runner now rejects a missing-crypto skip.

The pushed integration branch `product/crypto-port` at `88866da03c` includes the foundation baselines, rustls client, the pinned Linux mold linker, streaming AEAD encryption, AES-CBC, Argon2, SHA-3 copy, legacy digests, key retirements, dependency notices and partial X.509 inspection through SPKI, extended key usage and CA status. The earlier macOS retirement build passed all 19 runtime checks after the DSA namespace fix. Its census found 619 symbols, including one newly introduced EC_GROUP_cmp reference. The corrected incremental build at retirement patch `42cd9eed5a` referenced 618 symbols with zero additions against the foundation. All 149 retirement vectors and both supported explicit curve imports passed. The later integrated client archive at `33c6abba3` failed the HTTPS qualification. The failing fixture trusts the exact self-signed CA certificate presented as the server leaf. The stock client accepts it and the rustls client rejects it. Preserve the existing fixture and verify the direct-trust fix before promoting the client.

An isolated Node 26.14.0 relink served HTTPS through the rustls client, including strict and relaxed authorization, CA precedence, TLS versions and cipher selection. Unhashed, incorrectly hashed and nonconsecutive CA directory entries now match the stock reference. Server wiring, Node-facing X.509 fields, owned key integration, packaged licenses and the final product gates remain open. The Ed25519 provider change passed independent source review and native ARM64 and x86_64 conformance tests. Keep it out of the release until the consumer and performance gates pass. The parked `openssl-spike` worktree’s generated configure outputs were regenerated during investigation; rebuild them before reusing that checkout as a reference.

Last accepted revision: `product/openssl-free` at `2e6f602` (pushed): policy decisions 1–12, rustls-ffi vendoring, T2a adapter, recording verifier, C1 diverts (qualify 19/19 on aarch64-apple-darwin), `doctor` Rust check. Controller suite green except `test_lock_matches_host` (host Xcode/SDK 27.2 vs lock 27.1/27.0).

Parked branches:
- `product/shim-relink` (`e97b03a`): stable shim archive name; relink only executables containing shim symbols. Unit-tested; native proof (full build, no-op rebuild, forced digest change relinks only node) was stopped for cost. Retry: run that proof, then merge. S0a absorbs it.
- `spike/openssl-graviola` (`.work/wt/openssl-spike`): reference only, never merged.

S0a notes: `buildsys/rustls.py` runs `cargo vendor` during build (breaks the sealed build); `sources.lock.json` pins only top-level crates; make rustls-ffi a non-member path dependency with `default-features = false, features = ["graviola"]` so ring/aws-lc stay out of the lock (check with `cargo tree` first); the unified `lib.rs` needs `use rustls_ffi as _;`; `rustls-platform-verifier` brings `security-framework`, `core-foundation`, `jni` and `openssl-probe`, which need license checks.

S0b notes: move `Hunk`…`apply_patch` from `crypto_shim.py` to `buildsys/node_patches.py`, touching only `patch_node`'s first line and one import; a hunk must match exactly at one position after the previous hunk (zero is drift, two or more is an error); the series stays darwin-only until L1; product patches stay in `buildsys/node.py`; overlays apply before patches and a file both overlaid and patched is rejected.

## Sequence

1. Node build compiler cache, then S0a, S0b — foundations (parallel).
2. L1, T4a, T5a, C2a, C2c, R2 — parallel after S0a/S0b, disjoint files.
3. T2b, then T3a, T3b; C2b1–C2b4 in order; C2d.
4. T4b, T5b, then R1.
5. U1, then U2 and G1–G4.

## OpenSSL-free campaign

Goal: a node product with zero OpenSSL symbols linked (`nm` audit), every crypto and TLS operation served by owned Rust (Graviola, RustCrypto, rustls-ffi) or refused per policy, all three targets qualified and reproducible, with the policy's end-state gates (license record, FFI security review, performance data).

Method (policy decision 8): port in place. `deps/ncrypto` is the seam for non-TLS crypto; TLS and X.509 binding classes become owned overlay files. Two ratchets gate every slice and only go down: the OpenSSL symbol census of node's objects (baseline 634) and the red list over Node's `crypto`, `webcrypto`, `tls` and `https` tests, each entry tagged `retire` or with its fixing slice.

Acceptance shorthand: **MT** is `make test`; **NB** is `make build verify TARGET=aarch64-apple-darwin` plus `build.py openssl-census` and `build.py node-suite` (added by S0b). A native build takes about 24 minutes.

- **S0a.** One Rust staticlib under `rust/`: crypto shim, patched rustls-ffi as a path dependency, RustCrypto; every crate locked in `sources.lock.json`, vendored at `fetch`, one prelink and export list, one closure and license gate. Acceptance: MT; the adapter loopback test links the unified archive; NB 19/19.
- **S0b.** Numbered Node patch series with an exact-context offset applier, overlay files pinned to upstream file hashes, `build.py openssl-census` and `build.py node-suite` with committed baselines. Acceptance: MT; NB records both baselines.
- **L1.** ELF prelink for musl (`ld -r`, global-symbol allowlist, debug strip, path remap), Rust pinned in the musl container, both Linux recipes link the archive, CPU baselines per decision 10. Acceptance: MT ELF gates; `make build verify TARGET=aarch64-unknown-linux-musl`.
- **T2b.** rustls client in TLSWrap/SecureContext; certificate verdicts mapped to `authorizationError` and `checkServerIdentity`. Acceptance: adapter test; NB with a rustls proof-of-service marker on `https`.
- **T4a.** Standalone trust-store builder and CA-source precedence policy. Acceptance: MT contract driver.
- **T5a.** x509-parser 0.16 (no `verify`) plus owned printers matching OpenSSL output. Acceptance: MT golden equality over `test/fixtures/keys`.
- **C2a.** AES-CBC via RustCrypto. **C2b1–4.** Owned key handle with PEM/DER/JWK, sign/verify, ECDH/X25519/keygen, ML-KEM-768. **C2c.** Streaming AEAD encryption, SHA-3 `copy`, Argon2. **C2d.** SHA-1/MD5 via RustCrypto (decision 9). Acceptance: MT vectors and NB per slice.
- **R2.** Crypto retirements per decision 12, each with an error test. Acceptance: NB.
- **T3a.** rustls server: certificate and key, mTLS, ALPN, keylog, tickets; the SHA-1 session ID context goes. **T3b.** Acceptor-based SNI/ALPN callbacks, OCSP stapling, CRL, keying-material export (rustls-ffi patch 0003). Acceptance: NB.
- **T4b.** Trust wired into SecureContext. **T5b.** `crypto_x509.cc` overlay and `getPeerCertificate`. Acceptance: NB.
- **R1.** TLS retirements; OpenSSL branches deleted; TLS files become overlays. Acceptance: NB, census has no `SSL_*`.
- **U1.** Stop linking `deps/openssl`, remove OpenSSL init from `node.cc`, `process.versions` drops `openssl`, stop shipping OpenSSL headers, re-measure budgets. Acceptance: NB with census 0 and an `nm` audit of `bin/node`. **U2.** Owned declarations replace OpenSSL headers.
- **G1–G4.** License record; FFI review plus cargo-fuzz on PEM/DER/X.509/cipher-string parsers; performance (Node's crypto and TLS benchmarks, stock vs product); all three targets qualified and reproducible.

Known risks: OpenSSL-format certificate strings (`checkServerIdentity` parses `subjectaltname`); native addons linking node's exported OpenSSL symbols break at U1; AEAD `update()` returns nothing until C2c.

## Needs environment

- Native qualification of `x86_64-unknown-linux-musl` (emulated on this host; slow).
