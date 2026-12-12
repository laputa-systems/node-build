# Compatibility

## Included and working (proven by the loopback smoke suite)

V8 JIT and optimizing compilers; V8 snapshots; CJS and ESM; `node:test`;
workers; child processes; streams; filesystem and async I/O; DNS/TCP
loopback; HTTP/HTTPS/HTTP2 clients and servers; TLS with configured-trust
acceptance and untrusted-certificate rejection; WebCrypto and `node:crypto`;
zlib and brotli; `fetch`; `Intl` for the bundled small-ICU locales;
inspector over loopback; N-API addons compiled against the shipped headers;
built-in SQLite.

## Deliberate differences from upstream defaults

- **Small ICU** (`--with-intl=small-icu`; upstream default is full-icu).
  `en-US` formatting and weekday names verified; applications needing the
  full locale set must load data through Node's supported mechanisms.
- **No npm/npx/Corepack** (`--without-npm`). Use bun, pnpm, or another
  external package manager.
- **Deployment floor 26.0** (upstream supports 13.5+). Older macOS versions
  are unsupported and untested, never partially claimed.

## Crypto served by the Rust shim (aarch64-apple-darwin)

Prime generation, PKCS#12 parsing, SPKAC, custom engines, and Node's secure
heap controls are unavailable. Their `node:crypto` entry points throw
`ERR_CRYPTO_UNSUPPORTED_OPERATION`. Prime checking remains available.
FIPS mode is unavailable. As in stock Node built without FIPS,
`crypto.getFips()` and the deprecated `crypto.fips` getter return 0, disabling
FIPS mode is a no-op, and workers cannot call `crypto.setFips()`. Enabling FIPS
mode throws `ERR_CRYPTO_UNSUPPORTED_OPERATION`; stock Node without a FIPS
provider instead reports FIPS mode and then fails digests.
While OpenSSL remains linked, a native addon can initialize its secure heap;
internal OpenSSL-backed buffers retain their allocation provenance. V8 sandbox
backing stores copy such buffers into V8-managed memory and clear the original.
KMAC, TurboSHAKE, and KangarooTwelve are unavailable in both `node:crypto`
and WebCrypto.
RSA PKCS#1 v1.5 public encryption and private decryption are unavailable.
RSA-OAEP and PKCS#1 v1.5 signatures remain supported.
Finite-field DH, DSA, Ed448, X448, secp256k1, ML-DSA, and ML-KEM-512 and
ML-KEM-1024 key generation and import are unavailable. SM2 and GOST are also
unavailable. For these retired raw-key JWKs, a private/public mismatch with
correctly sized fields reports `ERR_CRYPTO_UNSUPPORTED_OPERATION` rather than
`ERR_CRYPTO_INVALID_JWK`. EC keys whose curve cannot be determined are rejected.
OpenSSL configuration, legacy provider, FIPS, and secure heap startup options
are rejected; stock Node without a FIPS provider aborts at startup with
`--enable-fips` or `--force-fips`. As in stock Node without FIPS mode,
`--enable-fips-indicator-events` is accepted and publishes no events.
`OPENSSL_CONF` is ignored.
`--use-openssl-ca` remains available.

In the development build the `node:crypto` and WebCrypto entry points below call
`rust` (Graviola 0.4.4 and RustCrypto) through the numbered Node patches.
A diverted call that the shim cannot serve throws; it never falls back to
OpenSSL.
Unsupported `crypto.hash()` digests throw even when `outputLength` is zero or
digest customization options are present.

| Surface | Served by the shim | Throws |
| --- | --- | --- |
| `createHash`, `crypto.hash`, `subtle.digest` | MD5 (Node), SHA-1, SHA-256/384/512, SHA3-256/384/512 | every other digest (`ERR_OSSL_EVP_UNSUPPORTED`) |
| `createHmac`, `createMac('hmac', …)`, WebCrypto HMAC | HMAC-MD5 (Node), HMAC-SHA-1/256/384/512 | every other digest |
| `createCipheriv`/`createDecipheriv`, WebCrypto AES-GCM and ChaCha20-Poly1305 | AES-128/256-GCM and ChaCha20-Poly1305 with a 12-byte nonce and 16-byte tag | AES-192-GCM, any other GCM IV length, any other tag length |
| `createCipheriv`/`createDecipheriv`, WebCrypto AES-CBC | AES-128/192/256-CBC with PKCS#7 padding or disabled padding | invalid padding and incomplete blocks |
| `pbkdf2`, `hkdf`, WebCrypto PBKDF2/HKDF | SHA-1/256/384/512 PRFs | every other PRF |
| `argon2`, WebCrypto Argon2 | Argon2d/i/id with secret and associated data | invalid parameters |
| Classic and WebCrypto RSA-OAEP | RSA keys up to 8192 bits, SHA-1, SHA-256/384/512 and SHA3-256/384/512 | unsupported digests and invalid OAEP ciphertext |
| `scrypt` | parameters OpenSSL's scrypt accepts | parameters OpenSSL rejects (`ERR_CRYPTO_INVALID_SCRYPT_PARAMS`) |
| `randomBytes`, `getRandomValues`, `randomUUID`, V8 entropy | system CSPRNG | — |

Generic HMAC requests for recognized digests outside this set throw `ERR_CRYPTO_UNSUPPORTED_OPERATION`.

RustCrypto provides the SHA-1 and MD5 digests and HMACs, including SHA-1 for
the inspector WebSocket handshake. Signing and verifying with either digest
raises `ERR_CRYPTO_INVALID_DIGEST`. The Rust OAEP provider performs the encryption and decryption. The ncrypto adapter still uses EVP to export its RSA key. The rustls adapter handles supported TLS client and server connections. Several certificate getters and peer fields use the Rust X.509 parser. OpenSSL still handles asymmetric key storage, signatures, parts of X.509 and TLS, other ciphers, and its own internal hashing and randomness. The Linux recipes link the shim; native Linux qualification is pending.

Standalone `X509Certificate` input and legacy-object inspection use the owned
parser for supported certificates, including RSA-PSS and canonical X25519
public keys. Unsupported certificate encodings retain the OpenSSL fallback.
These standalone inputs do not expand TLS peer certificate admission.

Behavior that differs from upstream:

- AEAD decryption `update()` returns an empty buffer; `final()` returns the
  plaintext only after the tag verifies. One decrypted message is limited to
  2 GiB minus one byte.
- `diffieHellman()` with keys of different types, or of a type without key
  agreement, raises `ERR_CRYPTO_INCOMPATIBLE_KEY` for every key encoding.
  Upstream raises it only when both keys are `KeyObject`s and reports
  OpenSSL's `ERR_OSSL_EVP_OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE` for PEM
  and DER keys.
- Rejected scrypt parameters throw `ERR_CRYPTO_INVALID_SCRYPT_PARAMS` without
  OpenSSL's reason text. An allocation failure inside an accepted scrypt
  call aborts the process.
- When `GRAVIOLA_SHIM_MARKER` names a file, each shim service appends its
  name (for example `aes-256-gcm`) to that file. `qualify` uses it to prove
  which primitives the shim served.

## Runtime requirements

macOS 26+ on arm64; Linux x86_64 (Broadwell or newer) or arm64 (ARMv8-A with AES, SHA2, and PMULL) with musl 1.2.6 or later. These CPU floors are higher than earlier releases. The macOS binary links
only system libraries (`/usr/lib/`, `/System/Library/`); the Linux binary
needs only the musl libc shared library. The Linux product gate rejects other
dynamic dependencies for `bin/node`.

In the development build, rustls checks explicit PEM revocation lists from the
TLS `crl` option for server and client certificates. With
`rejectUnauthorized: false`, the socket reports the verification result in
`authorizationError`. Loading a CRL in the default CA file does not enable revocation checking.
An explicit CRL combined with OpenSSL default CA paths still prevents the handshake.
The Rust shim computes the subject-name hashes used for CA directory filenames. Directly trusted leaves require a verifiable
chain when revocation checking is enabled.
For an X.509 v1 peer under DNS name constraints, common names must use ASCII
UTF8String, PrintableString, or IA5String. A partial-label wildcard is checked as a full-label wildcard; this can reject
certificates when its broader set of names falls outside a permitted subtree or
intersects an excluded subtree.
Multiple common names must each satisfy the constraints.

The TLS `sigalgs` option accepts RSA-PSS and RSA PKCS#1 with SHA-256, SHA-384,
or SHA-512, ECDSA with SHA-256 or SHA-384, and Ed25519. Other valid OpenSSL
signature schemes raise `ERR_CRYPTO_UNSUPPORTED_OPERATION` during context creation.
`getSharedSigalgs()` reports the supported intersection for the active handshake.

Rustls handles server ticket resumption. A server requesting a client certificate
with an empty session ID context performs a full handshake on every connection.
A server with a `newSession` or
`resumeSession` listener raises `ERR_CRYPTO_OPERATION_FAILED` when it
accepts a connection. External OpenSSL session caches cannot be imported.
Server-side session import raises `ERR_CRYPTO_OPERATION_FAILED`.

## Unsupported

Intel macOS, macOS below 26, Linux without musl, static
`--fully-static` distributions, and any OpenSSL replacement backend other
than the Graviola divert above.
