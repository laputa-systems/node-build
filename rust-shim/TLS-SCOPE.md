# TLS/X.509 port scope (node-build openssl-spike)

Why this exists: the fail-closed divert leaves exactly one red check,
`https`, failing at `setSecureContext`'s `createHash('sha1')` (session ID
context). Behind that gate stands the entire OpenSSL TLS stack. This port
removes it. It is a multi-week port, not a divert: OpenSSL's `SSL_*` API is
stateful and has no interception point.

## Surface to port (Node 26.14.0, all paths verified in-tree)

- C++: `src/crypto/crypto_tls.cc` (2,580 lines, ~170 OpenSSL symbol uses),
  `crypto_context.cc` (2,821), `crypto_x509.cc` (1,851),
  `crypto_client_hello.cc` (142), `crypto_bio.cc` (505), plus ncrypto
  `SSLCtxPointer` / `SSLPointer` / `X509View` / `X509Pointer` /
  `X509Name` wrappers (`deps/ncrypto/ncrypto.h:1559+`).
- JS: `lib/internal/tls/{common,secure-context,wrap}.js` (~2,479 lines),
  `lib/_tls_wrap.js`, `lib/tls.js`, `lib/https.js`.
- I/O model today: memory-BIO pair (`enc_out_`, `BIO_pending`) pumped by
  `TLSWrap`. rustls-ffi uses `read_tls` / `process_new_packets` /
  `write_tls` callbacks instead -- a BIO pump shim sits between them.

## Vehicle (already proven in-fleet by cmake-build)

- `rustls-ffi-source 0.15.7` (`static.crates.io`, 140,827 bytes,
  sha256 `5caaf001…9953e5d` -- re-verified byte-for-byte this spike).
- `0001-graviola-provider.patch` pattern: adds a `graviola` cargo feature
  (`dep:rustls-graviola`, graviola 0.4.4) to the locked Cargo tree.
- Offline `--frozen --features graviola` staticlib build in a sealed
  container; hard gate rejecting `SSL_*`/`OPENSSL_*` symbols in
  `librustls_ffi.a`. Reuse cmake-build's `buildsys/rust.py` shape.
- Dependency closure gate: require
  {rustls-ffi, rustls-graviola, graviola}, forbid
  {ring, aws-lc-rs, aws-lc-sys, openssl, openssl-sys, native-tls}.

## API coverage (rustls-ffi 0.15.7 `src/rustls.h`, inspected)

Covered: client + server config builders (ALPN, keylog, tickets,
custom verifier, certified keys for mTLS, ECH client), webpki server
and client verifiers + builders, root-cert-store builder, SNI
(`set_hello` + `client_hello_select_certified`), certified-key build
from DER/PEM, connection `read_tls`/`process_new_packets`/`write_tls`,
close-notify, ALPN query, session-ticket controls, provider
`new_custom` / `build_as_default`.

Gaps (retire-or-defer, no API): QUIC (`--experimental-quic` needs a
QUIC-capable TLS; rustls-ffi has none), DTLS (`--experimental-dtls`;
rustls has no DTLS). Both must be explicit policy decisions, not silent
omissions.

Sub-decision: `X509Certificate` field access. rustls gives DER handling,
not general X.509 parsing. Either vet a new `x509-parser` dependency or
retire the affected getters. Do not decide here.

## Trust policy (new product surface)

webpki verification against a pinned Mozilla bundle, with the same
contract shape python-build proved: environment overrides, isolation
flags, fallback suppression, hashed directories, relocation, opt-out.
Node's CA-source precedence (`--use-openssl-ca`, `SSL_CERT_*`,
bundled Mozilla copy) becomes an explicit policy file, tested by
contract drivers, before any adoption claim.

## Acceptance

- `https` smoke check (loopback, trusted accept + untrusted reject)
  green against the port, plus a TLS-version/cipher-suite matrix.
- Differential runs vs the current OpenSSL-linked product build
  (same vectors both sides, as done for AES-GCM with the pre-divert
  binary in this spike).
- Certificate-policy gates (expired/wrong-host/untrusted-issuer/
  missing-AKI equivalents) pass; retired capabilities from the policy
  are rejected loudly.
- Final: no-SSL build with zero OpenSSL symbols (link + `nm` audit),
  full suite green except explicitly retired items.

## Phases

1. Vendor `librustls_ffi.a` + closure/symbol gates (cmake-build pattern).
2. Port `SecureContext`/config builders; client handshake on loopback.
3. Server handshake; SNI/ALPN/mTLS/keylog/tickets parity.
4. webpki trust + roots-bundle policy + contract tests.
5. `X509Certificate` sub-decision; session semantics; ECH decision.
6. Unlink OpenSSL (no-SSL build), audit, full-suite red list to zero
   modulo retired items.
