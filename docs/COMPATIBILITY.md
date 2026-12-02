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

## Crypto served by Graviola (aarch64-apple-darwin)

Prime generation, PKCS#12 parsing, SPKAC, custom engines, FIPS mode, and the
OpenSSL secure heap are unavailable. Their `node:crypto` entry points throw
`ERR_CRYPTO_UNSUPPORTED_OPERATION`. Prime checking remains available.
KMAC, TurboSHAKE, and KangarooTwelve are unavailable in both `node:crypto`
and WebCrypto.
RSA PKCS#1 v1.5 public encryption and private decryption are unavailable.
RSA-OAEP and PKCS#1 v1.5 signatures remain supported.
Finite-field DH, DSA, Ed448, X448, secp256k1, ML-DSA, and ML-KEM-512 and
ML-KEM-1024 key generation and import are unavailable. SM2 and GOST are also
unavailable. EC keys whose curve
cannot be determined are rejected.
OpenSSL configuration, legacy provider, FIPS, and secure heap startup options
are rejected. `OPENSSL_CONF` is ignored. `--use-openssl-ca` remains available.

On macOS the `node:crypto` and WebCrypto entry points below call
`rust` (Graviola 0.4.4 plus the RustCrypto `pbkdf2`, `scrypt`, and
`hkdf` crates) through `patches/node/0001-graviola-crypto-divert.patch`.
A diverted call that the shim cannot serve throws; it never falls back to
OpenSSL.

| Surface | Served by the shim | Throws |
| --- | --- | --- |
| `createHash`, `crypto.hash`, `subtle.digest`, `createSign` digests | SHA-256/384/512, SHA3-256/512 | every other digest except SHA-1 and MD5 (`ERR_OSSL_EVP_UNSUPPORTED`) |
| `createHmac`, WebCrypto HMAC | HMAC-SHA-256/384/512 | every other digest except SHA-1 and MD5 |
| `createCipheriv`/`createDecipheriv`, WebCrypto AES-GCM and ChaCha20-Poly1305 | AES-128/256-GCM and ChaCha20-Poly1305 with a 12-byte nonce and 16-byte tag | AES-192-GCM, any other GCM IV length, any other tag length |
| `pbkdf2`, `hkdf`, WebCrypto PBKDF2/HKDF | SHA-256/384/512 PRFs | every other PRF except SHA-1 and MD5 |
| `scrypt` | parameters OpenSSL's scrypt accepts | parameters OpenSSL rejects (`ERR_CRYPTO_INVALID_SCRYPT_PARAMS`) |
| `randomBytes`, `getRandomValues`, `randomUUID`, V8 entropy | system CSPRNG | — |

SHA-1 and MD5 stay on OpenSSL in these entry points because
`setSecureContext` hashes TLS session IDs with SHA-1. Everything outside the
table also stays on OpenSSL: TLS, signatures and other asymmetric operations,
X.509, non-GCM ciphers, `crypto.createMac`, KMAC, Argon2, and OpenSSL's
internal hashing and randomness. The Linux targets do not link the shim.

Behavior that differs from upstream:

- AEAD `update()` returns an empty buffer; `final()` returns the whole
  output. Decryption releases no plaintext until the tag verifies. One
  message is limited to 2 GiB minus one byte.
- `hash.copy()` throws for SHA-3; Graviola's SHA-3 state cannot be copied.
- Rejected scrypt parameters throw `ERR_CRYPTO_INVALID_SCRYPT_PARAMS` without
  OpenSSL's reason text. An allocation failure inside an accepted scrypt
  call aborts the process.
- When `GRAVIOLA_SHIM_MARKER` names a file, each shim service appends its
  name (for example `aes-256-gcm`) to that file. `qualify` uses it to prove
  which primitives the shim served.

## Runtime requirements

macOS 26+ on arm64; Linux x86_64 or arm64 with musl 1.2.5 or later. The macOS binary links
only system libraries (`/usr/lib/`, `/System/Library/`); the Linux binary
needs only the musl libc shared library. The Linux product gate rejects other
dynamic dependencies for `bin/node`.

## Unsupported

Intel macOS, macOS below 26, Linux without musl, static
`--fully-static` distributions, and any OpenSSL replacement backend other
than the Graviola divert above.
