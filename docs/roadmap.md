# Roadmap

This is the single plan for this repository: all current and future work, and the handoff for resuming it. Campaigns are sections below, and their items interleave in **Sequence**. "Resume the roadmap" means continue from **Status**.

## Status

**Owner direction 2026-12-04: finish Node.** This repository owns the Node completion campaign below, including all ICU work; Stuff keeps its other foundation work and does not touch node-build or ICU. Priorities: P0 ship and propagate the corrected release; P1 finish ICU4X and eliminate ICU4C, resume and finish the OpenSSL-free campaign, strengthen release qualification and performance gates, and publish the fully qualified Rust-backed distribution. Keep the ICU and crypto campaigns independently releasable; qualify their combined artifact at the end.

- **P0 release (published; propagation in progress).** #110 keeps the small-ICU break-iterator data, so `Intl.Segmenter` no longer segfaults (Pi measures grapheme widths with it). Release run 47453247473 failed on macOS before compiling: the `xcode-27-arm64` image installs Xcode 27.0, 27.1 and 27.2 with 27.1 as default, and the lock pins 27.2. #111 (`e82f968`) selects the locked Xcode through `DEVELOPER_DIR` and fails if it is absent. [`release-0d7ecf8`](https://github.com/laputa-systems/node-build/releases/tag/release-0d7ecf8ade21af425f7a2c76b8edf74433f75d33) (Node 26.14.0) was assembled locally from `0d7ecf8`: macOS arm64 built on a native host with Xcode 27.2, arm64 musl in the pinned Alpine image, x86_64 musl from that run's qualified CI artifact. `published-smoke` passed 19/19 for every triple on the assembled bytes, the downloaded assets matched `SHA256SUMS`, and `Intl.Segmenter` returns three graphemes for the ZWJ fixture on each. Pins: Stuff policy [#233](https://github.com/laputa-systems/stuff/pull/233), usr `ad3f3848`. Next: land #233, run the `tools-lock` fixer for the remaining consumers and confirm usr's Pi offline CI. See [P0](#p0-corrected-release).
- **ICU reference (I1).** The [Segmenter corpus](../tests/segmenter-contract.md) freezes stock Node and the corrected small-ICU release. For `今日は天気`, stock returns `["今日","は","天気"]` while small ICU returns `["今日は天気"]`. Product smoke accepts the two exact outcomes and reports the small-ICU result as a known gap; dictionary parity remains in I4.

### OpenSSL-free status (paused 2026-12-03 at T5b/R1)

- From a fresh clone on `main`, set `vault="$HOME/Library/Application Support/node-build-vacation/2026-12-03"`. First run `git bundle verify "$vault/node-build.bundle"`. Then run `git fetch "$vault/node-build.bundle" refs/heads/product/x25519-engine-integration:refs/heads/product/x25519-engine-integration` and `git worktree add .work/wt/crypto-port product/x25519-engine-integration`. The bundle SHA-256 is `c783e60f28254197eac20b47cfc7b0fbfc0a04338ab2d3a059d11f5d9351a52f`.
- Staging is `3de10a2abd2287ad1f69ddf0ee518966e64488fb`. The borrowed BIO reader, removal of unused bignum constructors, and reviewed engine and TLS Finished assertions are integrated. Full staged qualification is open. On a native target run `cd .work/wt/crypto-port`, then `make doctor build verify TARGET=aarch64-apple-darwin` and set `export NODE_SOURCE="$PWD/build/src/node-v26.14.0" NODE_REFERENCE="$vault/private/global-tmp/node26-reference/node/bin/node"` and `export NODE_BUILD_TEST_BINARY="$NODE_SOURCE/out/Release/node"` before `make test`. Use the corresponding musl triple and pinned native environment for Linux with its native reference. Run `sh bootstrap/buildlib-run -- build.py node-suite --target aarch64-apple-darwin` with the pinned stock reference available. Compare raw outcomes and proved retirements separately.
- The last ARM64 archives with complete controllers were at `98a1864c746`. macOS passed 470/470 and the 101-test Rust run with stock. Linux musl passed 465 with five skips. Both archives passed 19/19 smoke tests and size budgets. macOS still referenced 412 distinct OpenSSL symbols and shared 10,002 text symbols with its OpenSSL archive. The newer head still needs sealed native, frozen-suite and x86_64 qualification.
- Frozen macOS `cfc3d5756c9` had 377 raw failures in 928 cases. Reassessment against its matching executable proved six of 331 outside the frozen baseline, leaving 325 unresolved. Linux ARM64 `27c8924f31b` had 373 raw failures in 928, four recoveries and zero new failures vs `e3d3eeed29b`. Six exact retirements were independently proved. The raw results and baselines are intact.
- Two branches await integration review. `product/tls-native-context-exposure` at `9225e27f119` passed its exact private macOS addon/rustls tests; replay it against staging and verify native targets. `product/spki-owned-digest-cleanup` at `394c2d158fd` passed the private blocklist matrix; verify the legacy callback and sealed archive before promotion.
- RSA generation is parked on `spike/rsa-generation-admission` at `6726113200f` and Graviola `spike/rsa-generation-lifetimes` at `8eea897e774`. New keys use the 2048-bit floor. Reconcile the exact producer, re-review transient reservations and fallible paths, then qualify ordinary API/Worker behavior on all targets. `product/owned-slh-classic` at `5c4161aeb9e` holds the non-applied SLH draft. Resolve PBE/JWK/Node allocation and provider fallback and prove stack and performance before integration. `product/slh-fallible-input` is a pointer to the preparatory shim.
- Unverified historical drafts `product/census-aux-verify` at `9edeec40b9a` and `product/owned-ec-integrated` at `1a232a2a359` are preserved on their own branches. The private branch inventory lists all other lane tips and remote dispositions; the three stashes are intact. `archive/node-build-scratch` at `b120dd6ef2f` holds the reviewed text archive. Private native artifacts, raw TAP, replay inputs and manifests are under the vault’s `evidence`, `processes`, and `retained-lane-inputs`.
- GitHub push protection blocks the product history on three public test certificates. The matching branches are recoverable from the verified private bundle. Publishing them requires the owner’s false-positive approval. x86_64 musl qualification, reproducibility, zero linkage, and remaining release gates are open. The private process inventory identifies the independent x86_64 build and its durable log.
- Vacation cleanup on 2026-12-03 retired all 111 OpenSSL campaign checkouts. The separate ICU4X campaign still owns two worktrees. An independent FND4 build also has live scratch and the x86_64 build has a live log. The common scratch directory remains for those jobs. Before reusing a relocated Node source tree, follow `$vault/NODE-SOURCE-RESTORE.md` to restore its exact upstream files from the verified tarball. The private retirement ledgers record deleted tips and relocated inputs. Default-merged branch tips are in `retired-default-merged.tsv`; the three stash IDs are in `stashes.txt`. The combined source rebuild from a new clone has not been run.

## Sequence

1. Node build compiler cache, then S0a, S0b — foundations (parallel).
2. L1, T4a, T5a, C2a, C2c, R2 — parallel after S0a/S0b, disjoint files.
3. T2b, then T3a, T3b; C2b1–C2b4 in order; C2d.
4. T4b, T5b, then R1.
5. U1, then U2 and G1–G4.

## Node completion campaign

Goal: a Node product with zero linked ICU4C and OpenSSL implementation symbols, owned statically linked Rust implementations of the retained capabilities, reproducible releases for `aarch64-apple-darwin` and both musl triples, real consumer acceptance (Pi, pnpm, Vite, Stuff and ctrs where supported) and no unqualified performance regression or silent compatibility failure. Deliberate product decisions, such as Alpine-only Linux support, stay documented exceptions.

### P0: corrected release

1. Build `make doctor build verify` for all three triples at a clean default-branch commit; Linux in the pinned Alpine images.
2. `build.py assemble`, `sha256sum -c SHA256SUMS`, `build.py published-smoke` per triple on the assembled bytes, then publish the `release-<sha>` prerelease.
3. Download the published assets, verify `SHA256SUMS` and run `Intl.Segmenter` on each native architecture.
4. Propagate the pin: Stuff `fleet/policy/tools-lock.toml` (approval), then usr `tools/sync/tools.lock.json`; Buildlib resolves Node from consumer locks and holds no pin. Usr's Pi offline CI must pass on the new pin.

Bind-mounting the checkout into Docker on macOS breaks the ICU data step: Python's fd-based `rmtree` sees `out/Release/obj/gen/icutmp` as a symlink through the file share. Build in the container's own filesystem (clone from a read-only mount) and copy `dist/<triple>`, `build-receipt.json`, `package-record.json` and `qualify/qualify-record.json` out.

### ICU: ICU4X integration and ICU4C elimination (expands FND4)

FND4 grows from a single capability into complete ICU4C elimination from node-build, subject to compatibility qualification. Prefer direct static linking and narrow, purpose-built V8 adapters over recreating the ICU4C ABI in Rust; the `dlopen` loader and the retained ICU4C delegate in `feat/icu4x-adapter` are prototype scaffolding, not the design.

- **I0.** ICU4C segmentation repair: #110 merged; done when P0 publishes and consumers repin.
- **I1. Done.** The [differential corpus](../tests/segmenter-contract.md) captures stock Node 26.14.0 and the corrected small-ICU release (malformed surrogates, emoji, CJK, Thai, Arabic, locale resolution). It records the CJK dictionary gap against stock without failing the shipped artifact.
- **I2. Done.** The [owned ICU4X producer](ICU4X.md) builds the grapheme archive offline from locked Rust inputs and Unicode 17.0.0, matching Node ICU 78.3's Unicode version without taking a CLDR dependency for this locale-invariant marker. Two clean x86_64 musl builds produced identical archives and baked data. The C++ witness linked in pinned amd64 Alpine and passed all 766 Unicode grapheme cases and 10 frozen I1 cases. Node/V8 integration and native product qualification remain in I3; locale resolution stays with V8.
- **I3. x86_64 musl qualified; native and performance gates open.** In pinned amd64 Alpine, `node`, `mksnapshot`, and `node_mksnapshot` define the Rust grapheme symbol and have only musl libc as a shared dependency. Graphemes have no ICU4C fallback; word and sentence still use ICU4C. The I1 corpus matches repaired small ICU exactly, including the known CJK word difference, and matches stock grapheme behavior apart from locale resolution. Fourteen of fifteen V8 Segmenter cases passed; the same `supported-locale.js` assertion fails on the repaired release because small ICU does not report German. With mold, `make verify` passed 20/20 smoke checks and both size budgets (32,916,696 bytes compressed; 200,418,957 bytes installed). Native ARM64 musl and macOS artifact qualification and Pi throughput and allocation measurements against stock Node remain open.
- **I4. x86_64 musl qualified; full parity remains open.** Word and sentence now use the statically linked Rust path without an ICU4C segmentation fallback. The packaged binary matched all 30 frozen stock behavior cases and 27 shipped small-ICU locale resolutions; `今日は天気` now returns `["今日","は","天気"]`. `make verify` passed 20/20 smoke checks and both size budgets (31,571,264 bytes compressed; 175,827,517 bytes installed). Fourteen of fifteen V8 cases passed; the German locale assertion still fails as in I3. The corpus does not cover all dictionary behavior: `ひらがな` still differs from stock, and stock POSIX word tailoring is not implemented. Native ARM64 musl and macOS, and Pi throughput and allocations, remain open.
- **I5 (partial).** The [ICU4C migration inventory](ICU-MIGRATION.md) orders the remaining ports. All four string normalization forms, all four ordinary and locale-aware casing methods, V8's scalar Unicode predicates, and Node's terminal-width properties use static Rust/ICU4X without an ICU4C fallback. Pinned x86_64 musl matched the frozen stock corpora and passed 20,034 Unicode 17 normalization records. The scalar predicates and width property flags matched ICU 78.3 across all 1,114,112 code points. RegExp case closure and property escapes now use static tables, with the frozen stock contract matching in both the interpreter and native compiler. Archive qualification passed 24/24 smoke checks (31,714,556 compressed bytes; 176,795,805 installed). Collation and list formatting are next; other ICU4C users and native ARM64 musl/macOS, Pi throughput, and Pi allocations remain open.
- **I6.** Eliminate ICU4C: remove the library and redundant data; verify symbol closure, compatibility, performance and package size. Decide external ICU data loading explicitly.
- **I7.** Publish all three triples and update consumer pins.

Prototype state: `feat/icu4x-adapter` (`01d7481`) has UTF-16 grapheme, word and sentence segmenters, binary-search `containing()` and a C++ break-iterator adapter. Its FFI exposes only graphemes and neither integrated Node executable has linked.

### Crypto and release gates

- Resume the [OpenSSL-free campaign](#openssl-free-campaign) only after recovering and consolidating the bundle work (see its status): GitHub push protection blocks three public test certificates in that history, and publishing it needs the owner's false-positive approval. Do not commission new crypto lanes before that.
- Strengthen release qualification: consumer workloads (Pi TUI, pnpm, Vite) in `published-smoke`, performance gates against stock Node, and the macOS runner admission check above.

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
