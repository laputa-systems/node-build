# Roadmap

This is the single plan for this repository: all current and future work, and the handoff for resuming it. Campaigns are sections below, and their items interleave in **Sequence**. "Resume the roadmap" means continue from **Status**.

## Status

OpenSSL-free campaign, product track on `product/openssl-free` (pushed). Landed there: the adopted policy (`docs/openssl-free-policy.md`), phase 1 (`build.py rustls-ffi` builds the pinned rustls-ffi 0.15.7 with the Graviola provider behind closure and symbol gates), and **T2a** (`tls/rustls_client.{h,cc}`, a client adapter over a memory pump; `tests/test_rustls_adapter.py` proves a loopback TLS 1.3 handshake and echo, untrusted-issuer and hostname-mismatch rejection, and truncation reporting on aarch64-apple-darwin).

Next: **T2b**, blocked on an owner decision. rustls-ffi 0.15.7 verifies certificates inside the handshake and aborts on failure, with no way to verify, record the result and continue. That cannot express `rejectUnauthorized: false` (handshake succeeds with `authorized = false` and `authorizationError`) or a JavaScript `checkServerIdentity` that relaxes the hostname check. Options: extend the existing rustls-ffi patch with a verifier that records the webpki result instead of aborting, or retire both relaxations by policy. **C1** does not depend on this and can proceed.

T2b must also handle these rustls-ffi differences found in T2a: `rustls.h` is C-only (`tls/rustls_ffi.h` selects its C23 branch for C++); the server name is fixed at connection creation, so session creation moves into `TLSWrap::Start()`; pre-handshake plaintext writes may be partially accepted; SNI can only be disabled per config and a server name is required even for IP hosts; rustls cipher names differ from OpenSSL's (`TLS13_AES_128_GCM_SHA256` vs `TLS_AES_128_GCM_SHA256`). `exportKeyingMaterial`, `getFinished`/`getPeerFinished`, and client session export/import have no rustls-ffi API.

`spike/openssl-graviola` (worktree `.work/wt/openssl-spike`) is reference material for the divert pattern and is never merged. Its `rust-shim/README.md` and `rust-shim/TLS-SCOPE.md` record what the spike proved and the full TLS surface.

## Sequence

1. C1 — port the spike's proven diverts onto the product branch.
2. T2b — `SecureContext` client config builders on rustls; client handshake in Node (after the verifier decision).
3. C2 — remaining crypto ports.
4. T3–T6 — server handshake, trust policy, X.509, unlink OpenSSL.

## OpenSSL-free campaign

Goal: a Node product build where every crypto and TLS operation is served by owned code (Graviola, RustCrypto, rustls) or fails loudly, ending with zero OpenSSL symbols linked. Contract and verdicts: `docs/openssl-free-policy.md` on `product/openssl-free`.

- **T2b.** Port `SecureContext` and the client config builders in `src/crypto/crypto_context.cc` and `crypto_tls.cc` onto the T2a adapter. Acceptance: the loopback `https` qualify check passes on aarch64-apple-darwin with the client side served by rustls.
- **C1.** Bring the spike's diverts (SHA-2, SHA-3, HMAC-SHA-2, AES-GCM, ChaCha20-Poly1305, randomness, PBKDF2/scrypt/HKDF) onto the product branch as a pinned, vendored shim built by the controller, with the vectors and cross-implementation checks the spike used. SHA-1 retirement lands with T2b, since `setSecureContext` hashes the session ID with SHA-1.
- **C2.** AES-CBC via RustCrypto; ECDSA, RSA, ECDH and X25519 via Graviola; SHA-3 `hash.copy` (Clone workaround or keep failing closed).
- **T3–T6.** Server handshake with SNI, ALPN, mTLS, keylog and tickets; webpki trust with the pinned roots bundle and contract tests; the `X509Certificate` decision (vet x509-parser first); no-SSL build with an `nm` audit and the full-suite red list reduced to retired items. QUIC, DTLS, Argon2, CRL/OCSP and ECH server posture are decided at T3–T5 with evidence.

## Needs environment

- The T2a adapter test runs only on Apple-silicon macOS; Linux musl link flags are unproven.
- Native qualification of each product slice on `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`.
