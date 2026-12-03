# Roadmap

This is the single plan for this repository: all current and future work, and the handoff for resuming it. Campaigns are sections below, and their items interleave in **Sequence**. "Resume the roadmap" means continue from **Status**.

## Status

Active 2026-12-03 on `product/crypto-port`. Use its existing worktree, or recreate it from `main` with `git worktree add .work/wt/crypto-port product/crypto-port`.

- Kache is integrated on main. Cold and warm macOS builds produced working Node 26.14.0 executables. The warm build recorded 4,813 hits and two misses. Use the owned kache release at `7c460a8754`.
- The reviewed development branch is pushed through `875de944960`. The last accepted policy/foundation integration was `product/openssl-free` at `2e6f602`. Release qualification remains open.
- Patch 0120 captures trust when a context takes ownership of a private root store. Its standards gate passed. The preceding development link referenced 570 OpenSSL symbols.
- The adapter now verifies revocation lists for directly trusted peers in both roles. From the development branch, set `NODE_REFERENCE` to pinned stock Node 26.14.0, build the unified archive, and run `sh bootstrap/buildlib-run -- -m unittest tests.test_rustls_crl tests.test_crypto_shim.SymbolTest`. All ten tests passed on macOS. Patch 0121 snapshots file CRLs with their certificates and activates the lists with an explicit CRL. Ten default-file handshake cases passed against stock and the macOS development binary. The archive passed 19/19 runtime checks and the size budgets. Its 570-symbol census still exceeds the frozen allowlist by `PEM_read_bio`, `X509_get0_reject_objects` and `X509_get0_trust_objects`. Hashed directory CRLs passed both-role adapter and native tests on macOS in the subsequent integration.
- On macOS, the development archive at `875de944960` passed 19/19 smoke checks and both budgets (23,042,920 compressed bytes, 184,551,341 payload bytes). Its Node objects reference 548 distinct OpenSSL symbols, down from 561 at `ae5706d19f0`, with zero additions over the frozen allowlist. The complete controller suite passed 356 of 357 tests. Only the host Xcode/SDK lock check failed. This run covered the corrected X.509 ownership markers and TLS 1.2 ALPN fragment sizing. Ruff and ty passed.
- Stock snapshots the default CA file when a private store is created. Directory lookup is lazy. For one issuer, the first matching directory wins; consecutive `<issuer-hash>.r0`, `.r1` entries contribute lists, and a gap stops the scan. The native port retains loaded entries per store, follows regular-file symlinks and discovers newly appended suffixes. Test with `tests.test_node_directory_crl` and `tests.test_rustls_crl` on the development branch. The owned name hash matched all 118 stock root names.
- The integrated native Ed25519 encrypted-identity and Argon2 diagnostics tests passed at `df8cb9956ab`. Keep the earlier `product/ed25519-consumer` and `park/argon2-validation` branches as references if an uncovered behavior is found. Earlier alternatives `product/owned-keys`, `product/t5a`, `verify/crypto-native` and `spike/openssl-graviola` remain available for key, X.509 and native comparisons.
- Graviola producer branches remain in the owned fork. The owned ML-KEM-768 import and operation paths are integrated into Node at `875de944960`. Run `tests.test_node_mlkem_import_native` with `NODE_REFERENCE` set to stock Node 26.14.0 for interoperability checks; `feat/rsa-signatures`, `feat/rsa-oaep`, `feat/streaming-aead` and `fix/node-sha3-384` preserve the earlier provider work. The producer checkout `node-sha3-384` contains `sha3-384-upstream`, whose initialized CAVP submodule has a standalone Git database. Git refused ordinary checkout removal; both remain parked with PR #262 open.
- Linux x86_64 qualification of `5b440eced86` resumed on Lisa in `node-build-musl-x86-ec7138` with four jobs and kache. Check `/work/.work/wt/crypto-port-5b440ec/.work/tmp/resume-qualification.log`. A writable native Linux ARM64 builder is running locally in `node-crypto-port-arm64-59d314d`. Its locked doctor passed and its controller completed 308 tests with 49 skips. Its archive at `59d314d3693` passed 19/19 smoke checks and budgets (29,825,312 compressed bytes, 194,977,643 payload). Native qualification of `ae5706d19f0` runs separately under `/work/node-build-ae5706`. macOS release qualification requires Xcode 27.1 and SDK 27.0. This host has 27.2 for both.
- The frozen macOS upstream suite at `ae5706d19f0` had 338 failures in 928 cases, 286 outside the committed red list. Compared with `27aa394c1dc`, three peer-certificate chain tests recovered and no new failures appeared. Version-1 RSA local identities pass the upstream server setKeyCert test, and TLS 1.2 ALPN cross-family selection, multi-key ordering and resumption pass the stock/native differential at `57a8795a730b`. Strict verification still rejects unsupported v1 peer chains. Run the frozen suite and census on each integrated product without refreshing baselines. Record the raw stock-suite outcome for every case. For a test that directly requires a retired operation, release qualification may separately credit a reviewed, source-pinned conflict only after the product shows the expected retirement diagnostic and passes an independent operation assertion. Unrelated failures and mixed cases still require investigation. Implement the first such proof for the stock asynchronous DSA key-object generation test.
- Generated-key OAEP passes sync, async and WebCrypto native tests. Generation itself still uses EVP. The owned Graviola branch `feat/rsa-keygen-parameters` at `65cf56708` supports 2048–8192 bits and odd 32-bit exponents of at least 3. The producer passed its workspace suite and an independent functional review. Stock Node generated an 8256-bit modulus, above the current producer limit. Odd requested lengths also need Node-compatible rounding. Before product cutover, review prime search, inversion and factor-width-dependent operations during signing and decryption. The producer records the assurance requirements in `docs/rsa-generation-assurance.md`. Joshua confirmed that Graviola must expand to serve generation and delegated the minimum-size choice. At `875de944960` classic RSA and RSA-PSS generation reject smaller moduli with ERR_CRYPTO_UNSUPPORTED_OPERATION, and WebCrypto reports OperationError with that cause. The floor is 2048 bits. Extend Graviola for supported nonstandard sizes above the floor, including odd bit counts, and public exponents other than 65537. This generation policy does not change the existing import or verification contract. Normal Node/API coverage, entropy failures, side-channel review and release qualification gate the cutover.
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

- Locked macOS release environment with Xcode 27.1 and SDK 27.0.
