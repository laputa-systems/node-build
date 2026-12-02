# Roadmap

This is the single plan for this repository: all current and future work, and the handoff for resuming it. Campaigns are sections below, and their items interleave in **Sequence**. "Resume the roadmap" means continue from **Status**.

## Status

Both original S0a/S0b worktrees were retired on 2026-12-02 after owner confirmation and integration proof. Their commits remain on `product/foundations`. The first unchanged macOS build reran GYP generators and changed 91 outputs. With persistent action stamps the native trial changed zero outputs. Changing and restoring the shim each rebuilt four executables containing its symbols (`node`, `node_mksnapshot`, `cctest`, `embedtest`) plus the generated snapshot object and `libnode.a`. The landed GYP fork patch is integrated at `cc23108a03`; repeat the native qualification from this tracked source. The clean foundation archive and both committed baselines predate this patch. [GYP fork report](https://github.com/laputa-systems/gyp-next/issues/1)

The opt-in kache controller is integrated on main. Full cold and warm macOS builds in separate worktrees both produced runnable Node 26.14.0 binaries. The cold cache held 4,814 unique entries. In the warm Node source tree kache reported 4,813 hits, two misses and 27 passthroughs. Both executables returned the same SHA-256 for a fixed input. Compilation used the candidate at `e82dca1d3e8`; [PR #203](https://github.com/joshuarli/kache/pull/203) merged the CPU and language-standard fixes. [PR #204](https://github.com/joshuarli/kache/pull/204) merged the simdjson header-probe fix at `7c460a875`. Merged-main CI, lint and all three release builds passed. The release tag points directly to `7c460a875`. Both macOS archive checksums passed. The owned setup-kache installer installed that release. With the installed shims, Node’s simdjson translation unit had one cold miss and one cross-root local hit under its actual compiler flags, with identical object bytes. The crypto-port controller also invokes kache for Rust when the cache option is selected. Its native unified archive built with 78 locked dependencies. [Three-target release](https://github.com/joshuarli/kache/releases/tag/release-7c460a8754a34374e650cb9f2a416bd8142ff161) The cold build’s generated Makefile was restored from the matching warm configure output during compilation. These runs establish cache reuse only.

The macOS foundation archive built at `98e495af4` passed 19/19 runtime checks and measured 22,799,412 bytes compressed. The census now includes the linked ncrypto engine object. Stock Node references 633 OpenSSL symbols and the foundation references 631, including 99 SSL symbols. Stock Node with its matching CLI had zero failures and 64 skips across 928 upstream TAP cases. Two foundation suite runs reproduced the same 54 failures. The committed baselines assign each failure to a roadmap item. The suite runner now rejects a missing-crypto skip.

The integration branch `product/crypto-port` at `b384b2ce8e` included the rustls server, SHA3-384, RSA-OAEP, direct TLS anchor verification, streaming AEAD, AES-CBC, Argon2, legacy digests, key retirements, the dependency notice closure and partial native X.509 getters. A targeted OAEP relink passed 90 successful crypto vectors and 167 expected refusals. A separate relink passed the original HTTPS check after restoring direct trust for the exact self-signed CA server fixture. The adapter rejects an invalid self-signature that stock Node accepts. Native X.509 checks compare both peer modes against stock Node; owned key operations, verification and peer-chain conversion remain open.

The integration branch reached `6ab0213945`. It includes ClientHello ALPN selection, per-context CA state, P-384 and RSA peer certificate details, and explicit TLS refusals for finished-message access, tracing, external PSKs and renegotiation. On a targeted macOS relink, TLS 1.2 and 1.3 sockets on both ends rejected the retired operations and still exchanged application data. Renegotiation returned false and delivered the error asynchronously. The complete patch series applied twice to the locked sources, the second time without changes. The combined build still needs its own native suite and symbol census.

At `363a5bc8c4` all nine native TLS tests passed, including stock Node ALPN and exporter interoperation. This targeted relink rebuilt 20 C++ translation units, the embedded TLS JavaScript and the Rust shim from that revision, and reused older libraries and a snapshot. Its object census found 614 OpenSSL references, 13 fewer than the previous 627-symbol relink. Ten references remain new against the 631-symbol foundation, so the formal gate still fails.

The current candidate `29a6dcbd6a` adds renegotiation refusal, removal of caller-supplied ticket keys and server-side session expiry. A clustered worker served TLS with independent rustls ticket keys. Same-context resumption and different-context rejection passed on a targeted relink. The expiry change passed the upstream timeout test on its development branch. Rustls still advertises a 43,200-second rotation lifetime, and key rotation can shorten long configured timeouts. Run the combined candidate through the native suite and census before promotion.

The earlier macOS retirement archive passed 19/19 runtime checks. Its census introduced EC_GROUP_cmp; the corrected incremental build at retirement patch `42cd9eed5a` referenced 618 symbols with no additions against the foundation. All 149 retirement vectors and both supported explicit curve imports passed. The combined targeted TLS server build at `94a68b13ca` references 627 symbols. It removed 19 foundation references and added 15, so the ratchet fails. The additions belong to RSA key export, TLS identity and cipher policy, and trust-store readback. Native tests pass trusted/untrusted mTLS, same-context ticket resumption and different-context rejection. Upstream WebCrypto discovery initially aborted on the retired FIPS getter. The tracked test-helper patch at `c80fb1cdd8` allowed the runner to enumerate 928 cases. The completed 928-case suite on this binary had 341 failures. Against the 54 foundation failures, 289 were new and both SHA3 WebCrypto digest cases recovered. Among the new failures, 20 mention `getFips`, 16 server certificate callbacks and five server ALPN callbacks. The Argon2 job lost error metadata and the session-timeout test resumed an expired session. Keep the foundation baseline and rerun after repairs. T3b callbacks and R1 OpenSSL removal remain open. Keep Ed25519 and all private-key changes out of release until their consumer, provider and performance gates pass.

Linux x86_64 qualification of `fae6dcec1` is running on Lisa with the pinned mold linker. The local ARM64 ctrs build `cf5708f0b553` was paused for host disk pressure. Neither build has supplied archive qualification. The macOS host has Xcode/SDK 27.2; the lock requires Xcode 27.1 and SDK 27.0. The parked `openssl-spike` worktree’s generated configure outputs were regenerated during investigation; rebuild them before reusing that checkout as a reference.

Last accepted revision: `product/openssl-free` at `2e6f602` (pushed): policy decisions 1–12, rustls-ffi vendoring, T2a adapter, recording verifier, C1 diverts (qualify 19/19 on aarch64-apple-darwin), `doctor` Rust check. Controller suite green except `test_lock_matches_host` (host Xcode/SDK 27.2 vs lock 27.1/27.0).

Parked branches:
- `product/shim-relink` (`e97b03a`): stable shim archive name; relink only executables containing shim symbols. Integrated into foundations. Verify that an unchanged build preserves all native outputs and that a changed archive rebuilds its actual consumers and their dependents.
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
