# Roadmap

This is the single plan for this repository: all current and future work, and the handoff for resuming it. Campaigns are sections below, and their items interleave in **Sequence**. "Resume the roadmap" means continue from **Status**.

## Status

Paused 2026-12-02 in the OpenSSL-free campaign before S0a/S0b wrote code. Resume with "resume the roadmap"; first make native iteration cheap (C/C++ compiler cache for node builds), then start S0a and S0b in parallel.

Last accepted revision: `product/openssl-free` at `2e6f602` (pushed): policy decisions 1–12, rustls-ffi vendoring, T2a adapter, recording verifier, C1 diverts (qualify 19/19 on aarch64-apple-darwin), `doctor` Rust check. Controller suite green except `test_lock_matches_host` (host Xcode/SDK 27.2 vs lock 27.1/27.0).

Parked branches:
- `product/shim-relink` (`e97b03a`): stable shim archive name; relink only executables containing shim symbols. Unit-tested; native proof (full build, no-op rebuild, forced digest change relinks only node) was stopped for cost. Retry: run that proof, then merge. S0a absorbs it.
- `product/s0a` (`1dbdbd7`): S0a start point (integration head merged with shim-relink); no work yet.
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

Method (policy decision 8): port in place. `deps/ncrypto` is the seam for non-TLS crypto; TLS and X.509 binding classes become owned overlay files. Two ratchets gate every slice and only go down: the OpenSSL symbol census of node's objects (baseline 634) and the red list over Node's `crypto`, `webcrypto`, `tls` and `https` tests, each entry tagged `retire` or with its fixing slice.

Acceptance shorthand: **MT** is `make test`; **NB** is `make build verify TARGET=aarch64-apple-darwin` plus `build.py openssl-census` and `build.py node-suite` (added by S0b). A native build takes about 24 minutes.

- **S0a.** One Rust staticlib under `rust/`: crypto shim, patched rustls-ffi as a path dependency, RustCrypto; every crate locked in `sources.lock.json`, vendored at `fetch`, one prelink and export list, one closure and license gate. Acceptance: MT; the adapter loopback test links the unified archive; NB 19/19.
- **S0b.** Numbered Node patch series with an exact-context offset applier, overlay files pinned to upstream file hashes, `build.py openssl-census` and `build.py node-suite` with committed baselines. Acceptance: MT; NB records both baselines.
- **L1.** ELF prelink for musl (`ld -r`, global-symbol allowlist, debug strip, path remap), Rust pinned in the musl container, both Linux recipes link the archive, CPU baselines per decision 10. Acceptance: MT ELF gates; `make build verify TARGET=aarch64-unknown-linux-musl`.
- **T2b.** rustls client in TLSWrap/SecureContext; certificate verdicts mapped to `authorizationError` and `checkServerIdentity`. Acceptance: adapter test; NB with a rustls proof-of-service marker on `https`.
- **T4a.** Standalone trust-store builder and CA-source precedence policy. Acceptance: MT contract driver.
- **T5a.** x509-parser 0.16 (no `verify`) plus owned printers matching OpenSSL output. The prototype covers name, structured subject/issuer and extensions, SAN, AIA, extended key usage, validity, serial, fingerprints, SPKI, signed TBS and outer signature details, partial CA status and raw-DER inspection; The bounded BER reader handles non-minimal and indefinite certificate/name envelopes and constructed signatures; other nested BER encodings and name-encoding edge cases remain open. CA classification returns an explicit error for unsupported or unclassified cached extensions; complete CA parity, Public KeyObjects and signature verification remain open. Compare the C ABI against stock Node 26.14.0 with `NODE_SOURCE=<source> NODE_REFERENCE=<node> cargo test --locked --manifest-path rust/Cargo.toml --lib x509::tests::golden_node_certificate_fields -- --ignored`. Acceptance: golden equality over `test/fixtures/keys` and `test/fixtures/x509-escaping`, including malformed names and extensions.
- **C2a.** AES-CBC via RustCrypto. **C2b1–4.** Owned key handle with PEM/DER/JWK, sign/verify, ECDH/X25519/keygen, ML-KEM-768. **C2c.** Streaming AEAD encryption, SHA-3 `copy`, Argon2. **C2d.** SHA-1/MD5 via RustCrypto (decision 9). Acceptance: MT vectors and NB per slice.

  The RSA owned-key candidate accepts public moduli of 256–1024 bytes, odd
  public exponents from 3 through 2³²−1, and private primes of 128–512 bytes.
  Its planned import rejects inconsistent private components, private exponents
  at least as large as the modulus, and trailing SPKI bytes; stock Node can
  parse these inputs. RSA-PSS PKCS#8 preserves stock acceptance of bytes after
  the outer object, accepts valid optional attributes, and rejects other extra
  fields inside that object. Stock Node also
  accepts 1024-bit RSA keys, which are outside
  this provider range. Its locked source fixture set includes a 512-bit RSA key
  and certificate used by `test-tls-reduced-SECLEVEL-in-cipher.js`; those are
  outside the provider range too. These are open compatibility gaps; no EVP
  fallback is allowed. Owned RSA PEM, DER and JWK imports, projection, signatures and
  OAEP are routed through the candidate. Restricted RSA-PSS containers retain
  their hash, MGF1 and minimum salt constraints across import, projection and
  export; constrained SHA-3 identifiers are rejected. SHA-1-restricted PSS
  keys import and retain their restrictions, but signature operations are
  refused under decision 9. WebCrypto rejects PSS
  key containers as stock Node does. Raw or non-PKCS#1 signature-recovery
  paddings remain unsupported. Unsupported
  encrypted key containers and STORE imports are rejected before any EVP key
  fallback; STORE rejection affects all key algorithms. Encrypted PKCS#8
  currently supports the owned PBES2 subset. Pinned patches clear known KDF
  workspaces; independent review, x86 qualification and compiler-copy limits
  remain open. The native mixed-object contract and
  bidirectional stock interoperability passed; a clean integrated build,
  deployment-floor and cross-architecture qualification remain open.
  RSA generation has an experimental owned path. Its Graviola producer branch
  `feat/rsa-keygen-parameters` at `17c29e5a8` supports 2048–8192-bit moduli and odd `u32`
  public exponents. Node's adapter reproduces the observed exponent-dependent
  rounding for odd requests. Private mixed-object tests compare sync, async,
  WebCrypto, restrictions, invalid exponents, DER, signatures and OAEP with
  Node 26.14. The generation path, and factor-width-dependent signing and
  decryption, require independent side-channel qualification before integration.
  Requests above the producer capacity remain open, including stock's 8256-bit
  key. Increasing capacity requires bounded arithmetic, serialization and shim
  buffers, stack and performance review, and native tests on supported targets.
  The separate SHA3-restricted PSS fixture records the observed stock/product
  difference and checks that owned operations enforce the requested digest.
- **R2.** Crypto retirements per decision 12, each with an error test. Acceptance: NB.
- **T3a.** rustls server: certificate and key, mTLS, ALPN, keylog, tickets; the SHA-1 session ID context goes. **T3b.** Acceptor-based SNI/ALPN callbacks, OCSP stapling, CRL, keying-material export (rustls-ffi patch 0003). Acceptance: NB.
- **T4b.** Trust wired into SecureContext. **T5b.** An isolate-local owned inspection handle is cached alongside the existing OpenSSL certificate handle. The `crypto_x509.cc` overlay routes direct subject, issuer, SAN, AIA, validity, serial, fingerprints, raw bytes and PEM, structured names and extensions, version, signed TBS and signature details, extended key usage and classifiable CA status through owned inspection when available, retaining existing handling for unsupported inputs. Stock Node 26.14 differential and TLS contract tests pass on a privately relinked native binary; a clean integrated build remains required. To include generated malformed and BER inputs in the native differential, set `NODE_X509_NATIVE_CORPUS` to a new `.work/tmp` directory for the T5a golden command, then pass the same directory with `NODE_BUILD_TEST_BINARY`, `NODE_REFERENCE` and `NODE_SOURCE` to `python3 -m unittest tests.test_node_x509_native`. The normal and detailed `getPeerCertificate` objects also use owned subject and issuer names, SAN, AIA, validity strings, serial, fingerprints, raw bytes, extended key usage and classifiable CA status where available; Ed25519, uncompressed validated P-256/P-384, and supported canonical RSA peer details and `toLegacyObject()` are built directly from DER; supported peer X509Certificate handles defer OpenSSL parsing until an unported operation needs it. Supported direct DER and simple single-certificate PEM inputs also use owned handles; ambiguous PEM and unsupported inputs still parse eagerly; owned snapshots remain owned across worker deserialization, while legacy snapshots deserialize eagerly; other key types and issuer-chain completion remain open. `checkIP()` uses owned matching for simple, uniquely decoded SANs. `checkEmail()` uses owned matching for default options and ASCII email SANs in a uniquely decoded simple SAN. `checkHost()` uses owned matching for default options and exact ASCII DNS SANs without wildcards in a uniquely decoded simple SAN. Other host and email forms, key objects and comparisons, and signature verification remain open. Acceptance: NB.
- **R1.** TLS retirements; OpenSSL branches deleted; TLS files become overlays. Acceptance: NB, census has no `SSL_*`.
- **U1.** Stop linking `deps/openssl`, remove OpenSSL init from `node.cc`, `process.versions` drops `openssl`, stop shipping OpenSSL headers, re-measure budgets. Acceptance: NB with census 0 and an `nm` audit of `bin/node`. **U2.** Owned declarations replace OpenSSL headers.
- **G1–G4.** License record; FFI review plus cargo-fuzz on PEM/DER/X.509/cipher-string parsers; performance (Node's crypto and TLS benchmarks, stock vs product); all three targets qualified and reproducible.

Known risks: OpenSSL-format certificate strings (`checkServerIdentity` parses `subjectaltname`); native addons linking node's exported OpenSSL symbols break at U1; AEAD `update()` returns nothing until C2c.

## Needs environment

- Native qualification of `x86_64-unknown-linux-musl` (emulated on this host; slow).
