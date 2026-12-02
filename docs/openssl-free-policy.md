# OpenSSL-free product policy (ADOPTED 2026-12-02 via /yea)

> Status: adopted. Open questions below are decided; the decision log
> records each answer. The spike record lives on
> `spike/openssl-graviola` (divert pattern proven for hashes, HMAC,
> AES-GCM, ChaCha20-Poly1305, randomness; 17/18 smoke with only `https`
> red). This file governs the product track.

## Decision log (2026-12-02)

1. SHA-1/MD5 retirement: APPROVED as proposed — `createHash('sha1'/'md5')`
   (and WebCrypto SHA-1) become explicit errors. Rationale: no Graviola
   provider exists, both are legacy, and the only internal use
   (TLS sessionIdContext) dies with the TLS port anyway.
2. AES-CBC: port via RustCrypto (not retire). Rationale: too widely used
   to break; python-build precedent covers RustCrypto vetting.
3. QUIC/DTLS: DEFER (not retire now). Rationale: experimental flags with
   no rustls-ffi API; retiring now kills testing surface for zero removal
   benefit since OpenSSL stays linked until the TLS port lands anyway.
   Revisit at TLS phase with evidence.
4. `X509Certificate`: evaluate x509-parser first; retire getters only if
   vetting fails. Rationale: `getPeerCertificate` detail surface is real
   API; retirement is the fallback, not the default.
5. Argon2, CRL/OCSP, ECH server posture: DEFER to the TLS phase, decided
   with evidence there.
6. Crypto patch discipline: keep spike-style minimal diverts; restructure
   `CipherBase` etc. only when the TLS port forces it. Rationale: smaller
   diffs, easier review, pattern already proven three times over.
7. Relaxed server verification: port, not retire.
   `rejectUnauthorized: false` and a JavaScript `checkServerIdentity`
   are served by a patched rustls-ffi verifier that runs full webpki
   verification, records the chain and name verdicts on the connection,
   and lets the handshake continue. Handshake signatures stay enforced.
   Rationale: `rejectUnauthorized: false` is too widely used to break;
   rustls-ffi 0.15.7 aborts the handshake on any certificate failure.

## Principles (non-negotiable)

1. No silent OpenSSL. Every crypto operation is served by owned code or
   fails loudly at the call site. Fall-through is a defect, not a
   migration strategy.
2. Every shipped claim is proven by a test that fails when the claim is
   wrong (repository rule). Applicability vectors, cross-implementation
   equality, marker proof of service, and the `nm` zero-OpenSSL audit
   carry over from the spike.
3. Retired capabilities are explicit errors with documented rationale,
   never missing behavior discovered by users.

## Support matrix (proposed)

`Port` = implement via Graviola (or named provider) behind the divert
pattern, proven by vectors + cross-implementation + qualify.
`Retire` = explicit error + docs + a test proving the error.
`Defer` = undecided; stays OpenSSL-served (and OpenSSL-linked) until its
own decision. Nothing deferred ships as "openssl-free".

### Digests (`createHash`, `subtle.digest`)

| Primitive | Verdict | Provider / note |
| --- | --- | --- |
| SHA-256/384/512 | Port (proven) | Graviola `hashing` |
| SHA-3 (256/384/512) | Port | Graviola `mid::sha3` (present, unused so far) |
| SHA-1 | Retire* | No Graviola provider; legacy only |
| MD5 | Retire | No Graviola provider; legacy only |
| BLAKE2, SHAKE, SM3, RIPEMD, SHA-512/224/256 | Retire | No provider; niche or legacy |

\* SHA-1 is load-bearing in one place: `setSecureContext` hashes the
session ID with SHA-1. That call site dies with the TLS port anyway, so
SHA-1 retirement and the TLS port must land together, not separately.

### MACs (`createHmac`)

| Primitive | Verdict | Provider / note |
| --- | --- | --- |
| HMAC-SHA-2 (256/384/512) | Port (proven) | Graviola `hashing::hmac` |
| HMAC-SHA-1/MD5 | Retire | Follows the digest verdicts |
| KMAC | Retire | Niche; no consumer evidence |
| Poly1305 one-shot / ChaCha20-Poly1305 MAC use | Defer | AEAD covers the standard need; standalone use undecided |

### Symmetric ciphers (`createCipheriv`)

| Primitive | Verdict | Provider / note |
| --- | --- | --- |
| AES-128/256-GCM (12-byte IV, 16-byte tag) | Port (proven) | Graviola `aead` |
| ChaCha20-Poly1305 | Port (proven) | Graviola `aead` |
| AES-CBC (all key sizes) | Port via RustCrypto | Too widely used to retire; python-build precedent for RustCrypto hashing fills |
| AES-CTR, CFB, OFB, ECB | Retire | Stream-cipher misuse surface; GCM/ChaCha cover the need |
| AES-CCM/OCB/SIV, XTS, wrap, DES/3DES/RC4/BF/IDEA/SEED/ARIA | Retire | Niche or broken; no provider planned |
| Non-12-byte GCM IVs, non-16-byte tags | Retire | Graviola enforces the safe shape; the restriction is the policy |

### KDFs (`pbkdf2`, `scrypt`, `hkdf`, `argon2`)

| Primitive | Verdict | Provider / note |
| --- | --- | --- |
| PBKDF2-HMAC-SHA-2 | Port via RustCrypto | Ubiquitous (passwords, key files); python-build precedent |
| scrypt | Port via RustCrypto | Same rationale; memory-hard, keep |
| HKDF | Port via RustCrypto (or Graviola HMAC composition, decided at implementation) | Needed by the `node:crypto` API surface |
| Argon2 | Evaluate | Confirm exposure and consumers before verdict |
| EVP_BytesToKey / `createCipher` password path | Retire | Deprecated password-based cipher derivation |

### Asymmetric (`generateKeyPair`, `sign`, `verify`, `diffieHellman`)

| Primitive | Verdict | Provider / note |
| --- | --- | --- |
| RSA, ECDSA (P-256/P-384), Ed25519, ECDH (P-256/P-384/X25519), ML-KEM-768 | Port | Graviola provides all of these |
| Finite-field DH/DHE, DSA | Retire | Campaign direction; small-subgroup and legacy surface |
| X448, Ed448, SM2, GOST | Retire | No Graviola provider; no consumer evidence |
| RSA-PSS / PKCS#1 v1.5 padding options | Port | Part of the RSA surface above |

### Randomness

| Primitive | Verdict | Provider / note |
| --- | --- | --- |
| `randomBytes`, `randomUUID`, `randomInt` | Port (proven) | Graviola SystemRandom |

### Certificates and TLS

| Item | Verdict | Note |
| --- | --- | --- |
| TLS 1.2 + 1.3 client and server | Port via rustls-ffi 0.15.7 + Graviola provider | Scoped in `spike/openssl-graviola:rust-shim/TLS-SCOPE.md`; multi-week port, phased |
| Trust roots | Port | webpki + pinned Mozilla bundle; CA-source precedence becomes explicit policy with contract tests |
| TLS 1.0/1.1, SSLv2/3, renegotiation, compression, static-RSA suites, CBC suites | Retire | With the TLS port |
| Mutual TLS, SNI, ALPN, tickets/resumption, keylog | Port | rustls-ffi covers all five |
| QUIC (`--experimental-quic`), DTLS | Defer | rustls-ffi has no API; retire-or-defer is its own decision |
| ECH | Defer | Client-side API exists; server posture undecided |
| CRL/OCSP | Defer | Verifier options exist; product stance undecided |
| `X509Certificate` field access | Sub-decision | Needs a vetted X.509 parser (new dep) or getter retirement |
| Inspector over TLS contexts | Evaluate | Confirm linkage, not just the configure flag |

## Open questions (decided 2026-12-02; see decision log — kept for rationale)

1. SHA-1/MD5 retirement: accept breaking `createHash('sha1'/'md5')`
   (and WebCrypto SHA-1) with explicit errors?
2. AES-CBC via RustCrypto (new dependency) vs retire?
3. QUIC/DTLS: retire now, or defer (keeping OpenSSL linked longer)?
4. `X509Certificate`: vet an X.509 parser dep, or retire getters?
5. Argon2, CRL/OCSP, ECH server posture: port, retire, or defer?
6. Scope of `finalOutputSize`-style orchestration changes: keep Crypto
   patches minimal like the spike, or restructure `CipherBase`?

## Gates for changing this policy

- A verdict moves Port→shipped only with vectors, cross-implementation
  equality, marker proof, and qualify evidence on the branch.
- A verdict moves to Retire only with the explicit error, docs update,
  and a test proving the error.
- The end state additionally requires: pinned Rust toolchain +
  vendored sources + lockfile entries, offline sealed build, all three
  targets qualified, `nm` zero-OpenSSL audit, license record, security
  review of the FFI boundary, and perf data for hot paths.
