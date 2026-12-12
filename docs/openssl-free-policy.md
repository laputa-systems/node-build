# OpenSSL-free product policy (ADOPTED 2026-12-02; amended by decisions 8–13)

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
8. Architecture: port in place. Node's `lib/` and binding names stay;
   `deps/ncrypto` is the seam for non-TLS crypto; TLS and X.509 binding
   classes become owned overlay files over rustls. One Rust staticlib
   (crypto shim, patched rustls-ffi, x509-parser, RustCrypto) with one
   prelink and export list. Two committed ratchets that only go down: the
   census of OpenSSL symbols node's objects reference (baseline 634) and
   a red list over Node's own `crypto`/`webcrypto`/`tls`/`https` tests,
   each entry tagged `retire` or with its fixing slice. Rejected:
   `--without-ssl` plus a new binding (re-provides 136 binding names and
   ~37K lines, red until complete) and an OpenSSL-shaped facade (634
   functions with OpenSSL semantics; indistinguishable from OpenSSL in an
   `nm` audit).
9. SHA-1/MD5 (amends decision 1): port digests and HMAC via RustCrypto
   `sha1`/`md-5`; SHA-1 signatures stay refused (rustls and webpki reject
   them). Decision 1 assumed the TLS session ID context was the only
   internal use; SHA-1 also carries the global `WebSocket` handshake
   (`deps/undici`), the inspector WebSocket handshake
   (`src/inspector_socket.cc`), and `node inspect`.
10. CPU baselines: x86_64 rises to `broadwell` and aarch64 to
    `armv8-a+crypto`. Graviola requires AVX2/ADX/BMI2 and AES/SHA2/PMULL;
    python-build ships the same floors. This is a breaking runtime floor
    change, documented in `docs/COMPATIBILITY.md`.
11. QUIC and DTLS: retire. Neither is compiled by any recipe today and
    rustls-ffi has no API for either. ECH: not applicable; Node exposes no
    ECH API.
12. Remaining verdicts. Port: CRL (webpki), server OCSP stapling, Argon2
    (RustCrypto), `exportKeyingMaterial` (rustls-ffi patch), session
    tickets via rustls's ticketer, `--use-system-ca`,
    `NODE_EXTRA_CA_CERTS`, `--use-openssl-ca` as `SSL_CERT_FILE` /
    `SSL_CERT_DIR`, `X509Certificate` via x509-parser 0.16 without its
    `verify` feature (which pulls ring), RSA-OAEP only through an owned
    Graviola addition. Client `requestOCSP` ports only if a rustls-ffi
    patch exposes the stapled response; otherwise it retires. Retire:
    TLS PSK, renegotiation, `getFinished`/`getPeerFinished`, client
    session export/import, `ticketKeys`, `enableTrace`, PFX/PKCS#12,
    `setDHParam`; PKCS#1 v1.5 encryption, FFDH, DSA, prime generation,
    X448/Ed448, secp256k1, ML-DSA, ML-KEM-512/1024, KMAC,
    TurboSHAKE/KangarooTwelve, SPKAC, engines, FIPS, the secure heap,
    `--openssl-config`, `--openssl-legacy-provider`. Trust defaults to
    Node's pinned `node_root_certs.h`. LIEF's bundled mbedtls (single
    executable tooling) is recorded as a non-OpenSSL exception.

13. RSA generation uses Graviola. New RSA keys must have a modulus of at
    least 2048 bits. The generation floor applies to both RSA and RSA-PSS
    through Node and WebCrypto. Existing import and verification contracts
    are separate. Before switching generation to the provider, qualify
    supported exponents and odd bit lengths, entropy failure handling and
    side-channel behavior.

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
| SHA-1 | Port via RustCrypto (decision 9) | Load-bearing in WebSocket, inspector and TLS handshakes; signatures stay refused |
| MD5 | Port via RustCrypto (decision 9) | Digest and HMAC only |
| BLAKE2, SHAKE, SM3, RIPEMD, SHA-512/224/256 | Retire | No provider; niche or legacy |


### MACs (`createHmac`)

| Primitive | Verdict | Provider / note |
| --- | --- | --- |
| HMAC-SHA-2 (256/384/512) | Port (proven) | Graviola `hashing::hmac` |
| HMAC-SHA-1/MD5 | Port via RustCrypto (decision 9) | Follows the digest verdicts |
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

HKDF and PBKDF2 construct the historical `ERR_OSSL_EVP_UNSUPPORTED` error
fields in Node for recognized digests outside the owned KDF set. These fields
are compatibility diagnostics; the jobs do not query an OpenSSL error stack.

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
| TLS 1.0/1.1, SSLv2/3, renegotiation, record compression, static-RSA suites, CBC suites | Retire | With the TLS port |
| Mutual TLS, SNI, ALPN, tickets/resumption, keylog | Port | rustls-ffi covers all five |
| QUIC (`--experimental-quic`), DTLS | Retire (decision 11) | Not compiled by any recipe; rustls-ffi has no API |
| ECH | Not applicable (decision 11) | Node exposes no ECH API |
| CRL/OCSP | Defer | Verifier options exist; product stance undecided |
| `X509Certificate` field access | Port | x509-parser 0.16 without `verify`; owned printers and acceptance parity remain in progress |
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

### Trust-store source precedence

An explicit `SecureContext` CA list replaces the defaults, including when the
list is empty. Otherwise a store set by `tls.setDefaultCACertificates()`
replaces all defaults, including extra certificates; an empty user list is an
empty store. An empty store rejects every issuer; relaxed verification may
continue only after recording that verdict and verifying the handshake signature.
Without either override, the store uses the bundled roots, adds
system roots when enabled, or uses OpenSSL's certificate file and directory
instead when `--use-openssl-ca` is selected. Extra certificates are appended
to any of those default combinations. The OpenSSL and system options are
mutually exclusive.

The standalone rustls builder accepts the selected source data as PEM and
the client adapter consumes its resulting store. Node acquires CA sources with
its existing precedence and warnings, then records the selected certificates in
`SecureContext` trust state for rustls. The caller receives any rustls parse
error. The client adapter can omit SNI independently of the name used to verify
the certificate and can restrict protocol versions to
TLS 1.2 or TLS 1.3. The adapter intersects configured cipher suite IDs with
the rustls provider and fails if none are supported. The owned cipher parser
accepts Node's default expression, the supported suite names, `HIGH`, `ALL`,
`DEFAULT` as the first rule, `ECDHE`, `kEECDH`, `AES`, `AESGCM`, `AES128`,
`AES256`, `CHACHA20`,
`aRSA`, `aECDSA`, intersections and the `!`, `-` and `+` operators. It rejects
other expressions, including `@STRENGTH` and `@SECLEVEL`, instead of widening
the configured suites. The `ecdhCurve` option accepts `auto` or
an ordered colon-separated list of X25519, P-256 (including prime256v1 and
secp256r1), P-384 (including secp384r1), and X25519MLKEM768. Other groups,
including P-521 and finite-field groups, are rejected. Names are case-insensitive.
A certificate-bearing SNI context supplies its own
cipher and protocol restrictions; this differs from stock Node when the selected
context conflicts with the original server context. `tls.getCiphers()` reports
the configured suite names available from the rustls provider, lowercased and
sorted as in Node. OpenSSL-only suites, including CBC, PSK, static RSA and
TLS 1.3 CCM suites, are omitted.
TLS 1.3 certificate compression uses Node's existing zlib, Brotli and Zstd
libraries. It follows the configured algorithm list and the 100 KiB certificate
limit; record compression remains disabled. A client with no explicit list
can compress its own certificate when the server requests it, matching stock
Node, but does not advertise decompression for a server certificate.

The client TLSWrap uses rustls for handshakes and records. Supported RSA and EC
certificate selection is retained in SecureContext. Certificate installation,
chain updates and certificate selection still write to SSL_CTX so native addons
can use `node::crypto::GetSSLCtx` and the `_external` pointer. After either
pointer is exposed, new connections read the selected native certificate, chain
and key; existing connections retain their identity. An addon mutation of an
inactive slot is not yet reconciled: a TLS 1.2 ALPN connection can select the
previously captured alternate identity. Exposed contexts send the selected
native chain without adding SecureContext's stored issuer. Ordinary unexposed
contexts retain automatic issuer handling.

During the transition, SecureContext supplies its captured CA state to rustls. Legacy peer details
for byte-identical DER with an SPKI that normalizes to Ed25519, a validated
uncompressed P-256 or P-384 point, or a canonical positive RSA key use owned
inspection. `toLegacyObject()` uses the same path for supported keys. Supported
peer certificates, direct DER and single-certificate PEM inputs use owned
handles. The `X509Certificate.publicKey` getter creates owned public-only keys
for validated uncompressed P-256 and P-384 SPKIs and supported RSA and RSA-PSS
SPKIs. Supported standalone RSA-PSS certificates use owned input and legacy
inspection; their TLS peer-detail admission remains unchanged.
Compressed EC points and other unsupported encodings retain the existing
OpenSSL fallback. Operations that still require OpenSSL restore its object on
demand.
Admitted snapshots retain owned handles across structured cloning and worker transfer.
Ambiguous PEM and unsupported inputs use eager conversion. `checkHost()` and
`checkEmail()` use owned matching for decodable SANs and subject names, including
Node's subject, wildcard and subdomain options; `checkHost()` returns the matched
certificate name. `checkIP()` uses owned matching for decodable IP alternative
names. Ambiguous or unsupported SAN and subject encodings, including email
otherName entries, use the existing OpenSSL fallback rather than guessing. These
methods inspect names; they do not authorize a TLS peer.
Self-issued error classification compares exact subject and issuer encodings
first and uses OpenSSL for other comparisons.
The client refuses auxiliary CA trust restrictions. With `requestOCSP`
enabled, it emits the raw staple or null before `secureConnect`. The caller
validates the staple. Both rustls roles export TLS keying
material. Both roles throw `ERR_CRYPTO_OPERATION_FAILED` from `getFinished()`
and `getPeerFinished()`. TLS trace requests throw `ERR_CRYPTO_UNSUPPORTED_OPERATION`
from socket and server constructors or from a live socket’s `enableTrace()`.
The focused retirement proof checks both methods on the client before its
handshake and on both roles after an authorized loopback handshake. It also
checks a fixed client payload and server response, so this retirement credit
is granted only after the TLS connection and application-data exchange succeed.
Client and server constructors reject external PSK callbacks and identity hints
with the same unsupported-operation code. Server ticket keys are managed by
rustls. Supplying valid 48-byte ticket keys through the constructor or
`setTicketKeys()`, or calling `getTicketKeys()`, throws that code.
Argument type and length validation runs first. Cluster workers establish TLS connections with independent
server contexts and ticket keys. TLS context options `pfx`, `dhparam`,
`privateKeyIdentifier`, `privateKeyEngine` and `clientCertEngine` reject
non-null values with the unsupported-operation code. An update rejected for
one of these options leaves the existing server context in use.
On a live socket, `renegotiate()` returns false and delivers
`ERR_TLS_RENEGOTIATION_UNSUPPORTED` to its callback on the next tick.
`setMaxSendFragment()` controls the rustls record fragmenter on both roles.
A later larger value does not raise a previously reduced record split size,
matching Node's OpenSSL behavior. Server connections share ticket keys when
they use different fragment limits. Retired client session import/export also
reports errors. Detailed JavaScript peer certificates include matching issuers sent by the
peer and issuers from the selected context's current trust store. Store lookup
prefers a currently valid issuer, then the latest expiry; a self-issued last
certificate points to itself. The owned matcher covers RSA PKCS#1 signatures
with SHA-1/224/256/384/512 or SHA3-224/256/384/512, RSA-PSS, ECDSA with
SHA-1/224/256/384/512 or SHA3-224/256/384/512, Ed25519 and Ed448. It also
handles malformed extensions unrelated to issuer matching. `checkIssued()`
uses the owned matcher for recognized pairs and falls back to OpenSSL when it
cannot classify a pair. Peer-chain display uses the corresponding legacy peer
or trust-store issuer lookup in those cases; lookup failures raise an error.
Unsupported signature identifiers, unparseable certificate or name encodings,
proxy certificates and malformed issuer-relevant extensions still need that
fallback in T5b. The Graviola TLS verifier's RSA PKCS#1/PSS, ECDSA and Ed25519
verification identifiers are covered by the matcher; SHA-3 certificate
signatures are not a supported verifier algorithm. Display-chain completion
does not verify or change peer authorization.
`X509Certificate.verify(publicKey)` is a separate cryptographic signature
check. Owned RSA keys use Graviola for PKCS#1 with SHA-256/384/512 or
SHA3-256/384/512 and RSA-PSS with supported SHA-2 parameters; PSS verifies
the encoded MGF1 digest and exact salt length and enforces key restrictions.
P-256 and P-384 keys use Graviola for ECDSA with SHA-256/384/512, and Ed25519
uses the owned verifier. RSA or ECDSA signatures with SHA-1 and RSA with MD5
return false under the retired-digest policy. Unsupported algorithms and
encodings retain the legacy OpenSSL fallback; an owned RSA key may not have a
legacy EVP representation and thus returns false there, including RSA/SHA-224
and SHA3-224 signatures. ECDSA/SHA-224 and ECDSA/SHA-3, other EC curves and
EC key extraction still use OpenSSL. This method does not perform certificate
chain or trust verification.

Reviewed stock-test retirements do not change the frozen suite baseline or
hide raw results. The `node-suite` command records complete runner output and
reports all raw failures. A review qualifies only the exact pinned stock test
and failure, after the same binary also passes a positive product assertion;
source changes, different failures, crashes, timeouts, missing proofs, and a
nonempty `NODE_OPTIONS` stay unresolved. The first reviewed case is
`parallel/test-crypto-keygen-async-dsa-key-object`: stock expects async DSA key
generation to succeed, while the product assertion checks that this operation
throws `ERR_CRYPTO_UNSUPPORTED_OPERATION`. The independently reviewed
`parallel/test-crypto-keygen-dh-classic` requires finite-field DH generation;
its product proof checks the retirement error and a retained ECDH exchange.
The pinned `parallel/test-webcrypto-aes-kw-short-input` requires a working
AES-KW key before it can test short input. Its separate product proof covers
rejection of AES-KW generation, import, wrapping and unwrapping, and checks
that AES-GCM and HMAC still work.
The pinned TLS key-engine and client-certificate-engine tests each assert only
OpenSSL-specific engine errors. Their separate retirement checks require the
exact stock failure and verify that both engine options reject with the owned
unsupported-operation error, including when the native engine methods are
absent. Ordinary secure-context creation remains available.
A stock test that mixes retired and retained behavior qualifies only through
named retired blocks: its exact stock failure lies in one of them, a product
proof checks the retirement error of each, and the pinned stock file with
only those line ranges removed passes cleanly on the same binary.
`parallel/test-crypto-dh-stateless` removes its finite-field DH and X448
blocks, and `parallel/test-crypto-keygen` removes secp256k1 generation and
the unknown finite-field DH group check; their retained ECDH, X25519,
key-type mismatch and parameter validation cases still run. The stock prime
test has no such review and remains unresolved.

The owned TLS verifier enforces the nine pinned Node SPKI distrust entries,
including its public test fixture. A match in the selected chain yields
`CERT_REVOKED`; when verification fails, peer-sent certificates are also
checked and a match takes precedence over the original error. A blocked trust
anchor omitted by the peer is not yet guaranteed to override an earlier
chain-building error because webpki does not expose the failed path. An empty strict
client-auth trust store uses a mandatory, always-rejecting verifier so it can
report the reason without accepting a connection; resumption is disabled for
that configuration. The legacy OpenSSL callback
remains installed on `SecureContext` and in the inactive DTLS and QUIC source
paths. A client using an unsupported v1 certificate may still fail the TLS
handshake before a recorded server-side verdict reaches JavaScript; it is not
accepted on that path.

For required client certificates, the server reports a missing certificate and
an unknown client issuer using Node's corresponding error codes. A client
receives `handshake_failure` in TLS 1.2 and `certificate_required` in TLS 1.3,
matching stock Node.
Owned v1 leaf admission is separately required to classify an untrusted v1
client issuer as unknown.

Both TLS roles check configured CRLs against peer certificates using webpki.
With `--use-openssl-ca`, the context snapshots the default CA file when it
acquires its root store. Adding an explicit CRL activates the file's lists
and the issuer-hashed CRL directories in `SSL_CERT_DIR`. Identical lists
count once. Each store retains the directory entries it has loaded. Later
handshakes check for new consecutive entries starting at the next suffix
(`.r0`, `.r1`, and so on). A missing entry ends the search in that directory.
Revocation checks cover the chain, including a self-issued certificate that
exactly matches a configured trust anchor. The verifier checks CRL signatures
and validity periods. Among applicable lists of the same scope, it uses the
newest valid list. Conflicting scopes, distinct lists with equal issue times,
and invalid signatures fail closed. Lists must be version 2 and carry a
next-update time. Delta and indirect CRLs, some scoped CRLs, and empty root
stores with CRLs remain unsupported. With partial-chain trust enabled, a
non-self-issued, directly trusted leaf can use an issuer-backed CRL when the
issuer certificate is configured in the trust store or is a peer-supplied,
verified self-signed issuer. Issuer usage, validity, name constraints, leaf
signature and CRL checks must pass. The search considers at most 64 subject-matching configured and peer
certificates, with configured entries first. A peer-supplied
non-self-issued issuer without a configured authenticated issuer is rejected
when revocation is enabled; stock can accept it. Missing issuer diagnostics
can also differ from stock.

An exact trusted CA certificate may serve as a peer when it is self-issued,
its signature verifies, and its validity, name constraints and role-specific
key usages pass. Server authentication also checks the hostname. Stock Node
accepts a directly trusted self-signed certificate with a bad self-signature.
The owned verifier rejects it. Webpki also rejects a CA issued by another
trusted CA when presented as a server leaf.

For an untrusted self-signed v1 issuer reached by the verifier, a bounded
diagnostic validates the attempted chain and reports `SELF_SIGNED_CERT_IN_CHAIN`
without trusting the issuer. The diagnostic is inactive with CRLs or custom
path callbacks, and unsupported proofs retain the original error. The older
unknown-issuer display heuristic can still misclassify an unrelated self-issued
certificate at the end of the peer-supplied chain.

The server TLSWrap also uses rustls for the handshake and records. It copies
the configured certificate chain and private key from SecureContext, clears the
transient key encoding, and enforces the configured TLS versions and cipher
suites. Strict and relaxed client certificate authentication are wired. In
relaxed mode rustls records the client certificate verification result and
continues only after verifying the handshake signature. Node exposes the result
through `authorized` and `authorizationError`. A certificate that both has
the wrong purpose and an unknown issuer reports `INVALID_PURPOSE`, whereas
OpenSSL reports the unknown issuer first. Server ALPN callbacks select from the
parsed ClientHello before rustls completes the handshake. Asynchronous SNI
callbacks and `server.addContext()` select the certificate and client trust
before handshake processing continues. Server OCSP stapling invokes the Node
callback only for a peer request; server session callbacks are not wired yet
and fail explicitly. The remaining T3a and T3b gates must pass before the server path is qualified.

Client and server keylog listeners receive NSS-format lines from rustls. They
must be attached before the handshake begins; enabling key logging later
reports an error.

The rustls-ffi Graviola server configuration uses its rotating stateless
ticketer. Node retains a server configuration across connections with matching
certificate, client trust, session context, ALPN, protocol, cipher and keylog
settings. A ticket issued by one SecureContext cannot resume in another.
The default server session context is derived with SHA-256; an explicit
`sessionIdContext` is preserved. The server rejects tickets after the configured
`sessionTimeout`, using the two-hour default when it is unset or zero. The
advertised ticket lifetime remains the provider's key-rotation lifetime, which
can differ from the configured timeout; rotating keys can also invalidate a
longer-lived ticket earlier than Node/OpenSSL would. Relaxed client
authentication disables resumption, because a resumed connection does not rerun
certificate verification and the original verdict is not retained in the ticket.
