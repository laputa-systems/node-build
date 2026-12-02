# Roadmap

This is the single plan for this repository: all current and future work, and the handoff for resuming it. Campaigns are sections below, and their items interleave in **Sequence**. "Resume the roadmap" means continue from **Status**.

## Status

OpenSSL-free campaign, product track on `product/openssl-free` (pushed). Landed there: the adopted policy (`docs/openssl-free-policy.md`), phase 1 (`build.py rustls-ffi` builds the pinned rustls-ffi 0.15.7 with the Graviola provider behind closure and symbol gates), and **T2a** (`tls/rustls_client.{h,cc}`, a client adapter over a memory pump; `tests/test_rustls_adapter.py` proves a loopback TLS 1.3 handshake and echo, untrusted-issuer and hostname-mismatch rejection, and truncation reporting on aarch64-apple-darwin).

**C1** landed (`49462e4`, merged `1cd02db`): `crypto-shim/` (Graviola 0.4.4 plus RustCrypto pbkdf2/scrypt/hkdf, pinned in `sources.lock.json`) is prelinked by `buildsys/crypto_shim.py` and linked into node by `patches/node/0001-graviola-crypto-divert.patch` on aarch64-apple-darwin only. Qualify passes 19/19 including `https` and the new `crypto-divert` known-answer check (43 shim-served, 6 legacy OpenSSL, 18 refused). Prelinking with an exported-symbols list and `-S` is required: node's `libnode_crates.a` already carries a Rust std, so a second one collides (`_rust_eh_personality`), and the debug map leaks the cargo path. T2b links rustls-ffi into node and must prelink it the same way. Known gaps: AEAD `update()` returns nothing and `final()` returns the whole message; any shim change relinks every executable and recompiles much of V8; the macOS CI job installs no Rust toolchain and `doctor` does not check for one.

Next: **T2b**. **T2-verifier** landed (`3f7730b`, policy decision 7): `patches/rustls-ffi/0002-recorded-server-cert-verdict.patch` adds `rustls_client_config_builder_set_record_server_cert_verdict` and `rustls_connection_get_server_cert_verdict`; the adapter exposes `ServerVerification::kRecord`, `ServerCertVerdict()` and `PeerCertificates()`. T2b maps the chain verdict to `authorizationError` (rustls 7126 UnknownIssuer splits into `DEPTH_ZERO_SELF_SIGNED_CERT`, `SELF_SIGNED_CERT_IN_CHAIN`, `UNABLE_TO_VERIFY_LEAF_SIGNATURE` or `UNABLE_TO_GET_ISSUER_CERT_LOCALLY` by chain shape) and the name verdict (7128) to `ERR_TLS_CERT_ALTNAME_INVALID` in the default `checkServerIdentity` only. T2b must also decide whether to hold plaintext written before the handshake until the verdict is checked (record mode sends it on handshake completion), and accept that record-mode configs never resume sessions.

T2b must also handle these rustls-ffi differences found in T2a: `rustls.h` is C-only (`tls/rustls_ffi.h` selects its C23 branch for C++); the server name is fixed at connection creation, so session creation moves into `TLSWrap::Start()`; pre-handshake plaintext writes may be partially accepted; SNI can only be disabled per config and a server name is required even for IP hosts; rustls cipher names differ from OpenSSL's (`TLS13_AES_128_GCM_SHA256` vs `TLS_AES_128_GCM_SHA256`). `exportKeyingMaterial`, `getFinished`/`getPeerFinished`, and client session export/import have no rustls-ffi API.

`spike/openssl-graviola` (worktree `.work/wt/openssl-spike`) is reference material for the divert pattern and is never merged. Its `rust-shim/README.md` and `rust-shim/TLS-SCOPE.md` record what the spike proved and the full TLS surface.

## Sequence

1. T2b — `SecureContext` client config builders on rustls; client handshake in Node.
2. C2 — remaining crypto ports.
3. T3–T6 — server handshake, trust policy, X.509, unlink OpenSSL.

## OpenSSL-free campaign

Goal: a Node product build where every crypto and TLS operation is served by owned code (Graviola, RustCrypto, rustls) or fails loudly, ending with zero OpenSSL symbols linked. Contract and verdicts: `docs/openssl-free-policy.md` on `product/openssl-free`.

- **T2b.** Port `SecureContext` and the client config builders in `src/crypto/crypto_context.cc` and `crypto_tls.cc` onto the T2a adapter. Acceptance: the loopback `https` qualify check passes on aarch64-apple-darwin with the client side served by rustls.
- **C2.** AES-CBC via RustCrypto; ECDSA, RSA, ECDH and X25519 via Graviola; SHA-3 `hash.copy` (Clone workaround or keep failing closed).
- **T3–T6.** Server handshake with SNI, ALPN, mTLS, keylog and tickets; webpki trust with the pinned roots bundle and contract tests; the `X509Certificate` decision (vet x509-parser first); no-SSL build with an `nm` audit and the full-suite red list reduced to retired items. QUIC, DTLS, Argon2, CRL/OCSP and ECH server posture are decided at T3–T5 with evidence.

## Needs environment

- The T2a adapter test runs only on Apple-silicon macOS; Linux musl link flags are unproven.
- C1's crypto shim on `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` (not built for them yet).
- Native qualification of each product slice on `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`.
