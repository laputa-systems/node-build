# Roadmap

This is the single plan for this repository: all current and future work, and the handoff for resuming it. Campaigns are sections below, and their items interleave in **Sequence**. "Resume the roadmap" means continue from **Status**.

## Status

OpenSSL-free campaign, integration branch `product/openssl-free` (pushed), run under run-until-done authority. Landed: the policy with decisions 1–12 (`docs/openssl-free-policy.md`; decision 8 is the architecture, 9–12 amend verdicts from measurement), phase 1 rustls-ffi vendoring, T2a client adapter, the recording verifier (`patches/rustls-ffi/0002-*`), C1 crypto diverts on aarch64-apple-darwin (qualify 19/19), and the `doctor` Rust toolchain check.

**Winding down** (2026-12-02): no new lanes. In flight: `product/shim-relink` (stable shim archive name, relink only shim consumers; native proof build running), **S0a** and **S0b**.

`spike/openssl-graviola` (worktree `.work/wt/openssl-spike`) is reference material and is never merged.

## Sequence

1. S0a, S0b — foundations (parallel).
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
