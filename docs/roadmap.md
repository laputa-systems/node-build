# Roadmap

This is the single plan for this repository: all current and future work, and the handoff for resuming it. Campaigns are sections below, and their items interleave in **Sequence**. "Resume the roadmap" means continue from **Status**.

## Status

Paused 2026-12-02. Resume with “resume the roadmap”. From `main`, first run `git worktree add .work/wt/crypto-port product/crypto-port`.

- Kache is integrated on main. Cold and warm macOS builds produced working Node 26.14.0 executables. The warm build recorded 4,813 hits and two misses. Use the owned kache release at `7c460a8754`.
- The OpenSSL-free development branch is parked locally at `d85effa75dd`. The last standards-reviewed and pushed development revision is `3e413693768`. Neither is release-qualified. The last accepted policy/foundation integration was `product/openssl-free` at `2e6f602`.
- First finish the standards gate for `d85effa75dd` against `3e413693768`. Patch 0120 captures trust when a context takes ownership of a private root store. Seven focused macOS TLS tests, the trust-state test and patch reapplication passed. The development link still references 570 OpenSSL symbols. The fixture for default CA file rotation passed on stock Node and failed before the fix.
- Then reconcile `product/crl-node` at `20248dff44b` and `product/direct-anchor` at `097b4a07472` against current TLS code. Both are unqualified local branches. Reuse the direct-anchor fixtures and verifier work before writing new patches. Explicit CRLs with private CA roots work; active CRLs with default CA paths and exact-leaf revocation still need integration.
- Stock snapshots the default CA file when a private store is created. Directory lookup is lazy. For one issuer, the first matching directory wins; consecutive `<issuer-hash>.r0`, `.r1` entries contribute lists, and a gap stops the scan. Preserve those semantics and compare both TLS roles. The owned name hash matched all 118 stock root names.
- Reconcile `product/ed25519-consumer` at `420659bd296` and `park/argon2-validation` at `55a83a7a2bf` only if the integrated encrypted-key implementation lacks behavior they cover. Both preserve unverified changes. Earlier alternatives `product/owned-keys`, `product/t5a`, `verify/crypto-native` and `spike/openssl-graviola` remain available for key, X.509 and native comparisons.
- Graviola producer branches remain in the owned fork. `feat/mlkem-key-import` at `7224df1b6` still needs native Node integration; `feat/rsa-signatures`, `feat/rsa-oaep`, `feat/streaming-aead` and `fix/node-sha3-384` preserve the earlier provider work. The producer checkout `node-sha3-384` contains `sha3-384-upstream`, whose initialized CAVP submodule has a standalone Git database. Git refused ordinary checkout removal; both remain parked with PR #262 open.
- Linux x86_64 qualification of `5b440eced86` on Lisa stopped during compilation. Container `node-build-musl-x86-ec7138` is stopped with restarts disabled. On resume, inspect the container before restarting the pinned build with `--jobs 4 --cc-cache kache`, then package and qualify. Linux arm64 still needs a writable native builder. macOS release qualification requires the pinned Xcode/SDK.
- The last frozen macOS upstream suite at `0854617899` had 355 failures in 928 cases. Rerun the full suite and census on the integrated product without refreshing baselines. Version-1 RSA TLS identities, TLS 1.2 cross-key-family selection and RSA generation remain open. For earlier measurements and recovery details use `git show 8f3b5cbe320:docs/roadmap.md`.
- `product/s0a`, `product/s0b` and `product/shim-relink` are historical foundation inputs. Separate ICU and release worktrees are outside this campaign: `icu4x-segmenter`, `release-curl` and `fleet-release-preflight`. Leave third-party PR `ctz/graviola#262` open.

## Sequence

1. Node build compiler cache, then S0a, S0b — foundations (parallel).
2. L1, T4a, T5a, C2a, C2c, R2 — parallel after S0a/S0b, disjoint files.
3. T2b, then T3a, T3b; C2b1–C2b4 in order; C2d.
4. T4b, T5b, then R1.
5. U1, then U2 and G1–G4.

## OpenSSL-free campaign

Goal: a node product with zero OpenSSL symbols linked (`nm` audit), every crypto and TLS operation served by owned Rust (Graviola, RustCrypto, rustls-ffi) or refused per policy, all three targets qualified and reproducible, with the policy's end-state gates (license record, FFI security review, performance data).

Method (policy decision 8): port in place. `deps/ncrypto` is the seam for non-TLS crypto; TLS and X.509 binding classes become owned overlay files. Two ratchets gate every slice and only go down: the OpenSSL symbol census of node's objects (stock macOS baseline 633) and the red list over Node's `crypto`, `webcrypto`, `tls` and `https` tests, each entry tagged `retire` or with its fixing slice.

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
