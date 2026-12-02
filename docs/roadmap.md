# Roadmap

This is the single plan for this repository: all current and future work, and the handoff for resuming it. Campaigns are sections below, and their items interleave in **Sequence**. "Resume the roadmap" means continue from **Status**.

## Status

OpenSSL-free campaign, product track on `product/openssl-free` (pushed). Policy adopted (`docs/openssl-free-policy.md` on that branch) and phase 1 landed there: `build.py rustls-ffi` builds the pinned rustls-ffi 0.15.7 with the Graviola provider behind closure and symbol gates. Next: **T2a**.

`spike/openssl-graviola` (worktree `.work/wt/openssl-spike`) is reference material for the divert pattern and is never merged. Its `rust-shim/README.md` and `rust-shim/TLS-SCOPE.md` record what the spike proved and the full TLS surface.

## Sequence

1. T2a — rustls client over a memory-BIO pump, outside Node.
2. T2b — `SecureContext` client config builders on rustls; client handshake in Node.
3. C1 — port the spike's proven diverts onto the product branch.
4. C2 — remaining crypto ports.
5. T3–T6 — server handshake, trust policy, X.509, unlink OpenSSL.

## OpenSSL-free campaign

Goal: a Node product build where every crypto and TLS operation is served by owned code (Graviola, RustCrypto, rustls) or fails loudly, ending with zero OpenSSL symbols linked. Contract and verdicts: `docs/openssl-free-policy.md` on `product/openssl-free`.

- **T2a.** A C++ adapter that drives a rustls-ffi client connection through Node's I/O model (encrypted bytes in, encrypted bytes out, plaintext both ways), built against `librustls_ffi.a`. Acceptance: a standalone test program completes a TLS 1.3 handshake and an echo over loopback against a local test server with a pinned test CA, and rejects an untrusted server certificate.
- **T2b.** Port `SecureContext` and the client config builders in `src/crypto/crypto_context.cc` and `crypto_tls.cc` onto the T2a adapter. Acceptance: the loopback `https` qualify check passes on aarch64-apple-darwin with the client side served by rustls.
- **C1.** Bring the spike's diverts (SHA-2, SHA-3, HMAC-SHA-2, AES-GCM, ChaCha20-Poly1305, randomness, PBKDF2/scrypt/HKDF) onto the product branch as a pinned, vendored shim built by the controller, with the vectors and cross-implementation checks the spike used. SHA-1 retirement lands with T2b, since `setSecureContext` hashes the session ID with SHA-1.
- **C2.** AES-CBC via RustCrypto; ECDSA, RSA, ECDH and X25519 via Graviola; SHA-3 `hash.copy` (Clone workaround or keep failing closed).
- **T3–T6.** Server handshake with SNI, ALPN, mTLS, keylog and tickets; webpki trust with the pinned roots bundle and contract tests; the `X509Certificate` decision (vet x509-parser first); no-SSL build with an `nm` audit and the full-suite red list reduced to retired items. QUIC, DTLS, Argon2, CRL/OCSP and ECH server posture are decided at T3–T5 with evidence.

## Needs environment

- Native qualification of each product slice on `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`.
