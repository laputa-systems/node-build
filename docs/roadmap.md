# Roadmap

This is the single plan for this repository: all current and future work, and the handoff for resuming it. Campaigns are sections below, and their items interleave in **Sequence**. "Resume the roadmap" means continue from **Status**.

## Status

- **Static musl is a fleet requirement; Node migration is open.** The current
  recipe still excludes `--fully-static` and the release smoke loads a native
  N-API addon. The checksum-pinned Linux x86-64 historical release
  `e82f968b` still used the musl interpreter; an addon built against its shipped
  headers loaded and returned 42. Preserve addon behavior when qualifying a
  static product. Verify final executable and helper ELF headers, pinned link
  provenance, loader-free startup, native addon and real consumer smoke on
  both Linux architectures. Do not change pins, drop the addon smoke, or
  treat ICU4C symbol removal as proof of static musl.
  See [fleet policy](https://github.com/laputa-systems/stuff/blob/main/docs/policy-development.md#static-musl-for-owned-linux-builds).

**Owner direction 2026-12-04: finish Node.** This repository owns the Node completion campaign below, including all ICU work; Stuff keeps its other foundation work and does not touch node-build or ICU. Priorities: P0 ship and propagate the corrected release; P1 finish ICU4X and eliminate ICU4C, resume and finish the OpenSSL-free campaign, strengthen release qualification and performance gates, and publish the fully qualified Rust-backed distribution. Keep the ICU and crypto campaigns independently releasable; qualify their combined artifact at the end.

**Owner direction 2026-12-13: ICU work stops at what Manganese needs.** This replaces the ICU part of P1 above. Manganese retains Blink and V8 with Chromium's own ICU (its decisions 18 and 19), and its JS Intl already matches frozen Hydrogen through that engine, so node-build's V8 Intl ports do not carry over to it. The landed ICU4X capabilities stay and remain qualified by their contracts. ICU4C elimination, its symbol closure and the external ICU data decision are dropped. See [ICU](#icu-icu4x-integration-fnd4-closed).

- **P0 release (published; propagation in progress).** #110 keeps the small-ICU break-iterator data, so `Intl.Segmenter` no longer segfaults (Pi measures grapheme widths with it). Release run 47453247473 failed on macOS before compiling: the `xcode-27-arm64` image installs Xcode 27.0, 27.1 and 27.2 with 27.1 as default, and the lock pins 27.2. #111 (`e82f968`) selects the locked Xcode through `DEVELOPER_DIR` and fails if it is absent. [`release-0d7ecf8`](https://github.com/laputa-systems/node-build/releases/tag/release-0d7ecf8ade21af425f7a2c76b8edf74433f75d33) (Node 26.14.0) was assembled locally from `0d7ecf8`: macOS arm64 built on a native host with Xcode 27.2, arm64 musl in the pinned Alpine image, x86_64 musl from that run's qualified CI artifact. `published-smoke` passed 19/19 for every triple on the assembled bytes, the downloaded assets matched `SHA256SUMS`, and `Intl.Segmenter` returns three graphemes for the ZWJ fixture on each. Pins: Stuff policy [#233](https://github.com/laputa-systems/stuff/pull/233), usr `ad3f3848`. Next: land #233, run the `tools-lock` fixer for the remaining consumers and confirm usr's Pi offline CI. See [P0](#p0-corrected-release).
- **ICU reference (I1).** The [Segmenter corpus](../tests/segmenter-contract.md) freezes stock Node and the corrected small-ICU release. For `今日は天気`, stock returns `["今日","は","天気"]` while small ICU returns `["今日は天気"]`. Product smoke accepts the two exact outcomes and reports the small-ICU result as a known gap; dictionary parity remains in I4.

### OpenSSL-free status (paused 2026-12-03 at T5b/R1)

- The product branches are on origin; they were pushed on 2026-12-12 with the owner's push-protection bypass for three public test certificates. From a clone on `main`, run `git fetch origin product/x25519-engine-integration` and `git worktree add -b product/x25519-engine-integration .work/wt/crypto-port FETCH_HEAD`. The verified private bundle remains a fallback: set `vault="$HOME/Library/Application Support/node-build-vacation/2026-12-03"` and run `git bundle verify "$vault/node-build.bundle"` (SHA-256 `c783e60f28254197eac20b47cfc7b0fbfc0a04338ab2d3a059d11f5d9351a52f`).
- Staging is `ae88a583d0c8efd04828a3b9bdb7153fc7f62d36`. The borrowed BIO reader, removal of unused bignum constructors, reviewed engine and TLS Finished assertions, the x86_64 baselines, the Diffie-Hellman key-type fix, block-scoped retirement proofs, controller tests that need no `openssl` CLI on Linux and stock non-FIPS `crypto.getFips()` and `--enable-fips-indicator-events` are integrated. Full staged qualification is open. On a native target run `cd .work/wt/crypto-port`, then `make doctor build verify TARGET=aarch64-apple-darwin` and set `export NODE_SOURCE="$PWD/build/src/node-v26.14.0" NODE_REFERENCE="$vault/private/global-tmp/node26-reference/node/bin/node"` and `export NODE_BUILD_TEST_BINARY="$NODE_SOURCE/out/Release/node"` before `make test`. Use the corresponding musl triple and pinned native environment for Linux with its native reference. Run `sh bootstrap/buildlib-run -- build.py node-suite --target aarch64-apple-darwin` with the pinned stock reference available. Compare raw outcomes and proved retirements separately.
- The last ARM64 archives with complete controllers were at `98a1864c746`. macOS passed 470/470 and the 101-test Rust run with stock. Linux musl passed 465 with five skips. Both archives passed 19/19 smoke tests and size budgets. macOS still referenced 412 distinct OpenSSL symbols and shared 10,002 text symbols with its OpenSSL archive. The staged head still needs native ARM64 and macOS qualification; x86_64 musl is recorded below.
- Frozen macOS `cfc3d5756c9` had 377 raw failures in 928 cases. Reassessment against its matching executable proved six of 331 outside the frozen baseline, leaving 325 unresolved. Linux ARM64 `27c8924f31b` had 373 raw failures in 928, four recoveries and zero new failures vs `e3d3eeed29b`. Six exact retirements were independently proved. The raw results and baselines are intact.
- **x86_64 musl at staging `3de10a2` (2026-12-12, threadripper).** The pinned amd64 Alpine image `alpine@sha256:d56c381f961d307a21b3ca004cf1e3910f106644aefb1f43e654c8a56c4fd395` received the release workflow's apk pins from the stuff Alpine repository, because Alpine no longer serves `python3=3.14.10-r2`, and Rust `nightly-2026-11-09` through `bootstrap/musl-rust`. `make doctor build verify TARGET=x86_64-unknown-linux-musl JOBS=8` passed with 19/19 smoke checks (crypto divert: 90 successful, 168 refused, as on ARM64 `98a1864c746`) and both budgets: 31,877,052 of 33,000,000 compressed bytes and 202,155,112 of 210,000,000 installed bytes. The archive SHA-256 is `685593f3a224bc8226082d9c51bea7484e63c6ff6c496bb761d2ec76c8de4700`; its `bin/node` is byte-identical to `out/Release/node`.
- `make test` with `NODE_SOURCE`, `NODE_BUILD_TEST_BINARY` and `NODE_REFERENCE` set to the vault's stock x86_64 `1be24` archive (SHA-256 `f8612497b45399fea4ee91b67c84b8681e8378a33c809c4863e7a8d3204e1d67`) passed 477 tests with 12 skips. At `3de10a2` it needed the `openssl` CLI and `llvm-libunwind-dev`, which the pinned apk set omits; without them, fixture setup and rustls adapter linking raise 11 test errors. With the ARM64 controller's other inputs and the older x86_64 product `5b440eced86` as `NODE_FROZEN_REFERENCE`, only the five macOS-only skips that ARM64 had remained. No x86_64 build of `9ed38322ee3` exists to serve as the exact frozen reference.
- `node-suite --record` ran 930 cases with 375 raw failures, and all six reviewed retirements proved. Stock `1be24` passed all 930 cases on the unpatched source in the same container, so every failure comes from the product. All 373 Linux ARM64 `27c8924f31b` failures recur and none recovered. The two extra failures, `parallel/test-crypto-dh-stateless` (finite-field DH private key import) and `parallel/test-crypto-keygen` (secp256k1 generation), are policy decision 12 retirements. Node's `parallel.status` skips both on arm and arm64, which is why the ARM64 and macOS runs have 928 cases. Staging `5815228` proves both. Patch 0240 makes `diffieHellman` report `ERR_CRYPTO_INCOMPATIBLE_KEY` for mismatched key types in every key encoding; `tests/test_node_dh_key_types.py` failed on the earlier binary with `ERR_CRYPTO_OPERATION_FAILED`. The product policy now lets a reviewed retirement name retired line blocks. The ratchet pins the stock file's hash and failure site, runs the stock file with only those blocks removed and requires a clean pass, then requires the product proof's exact output. `test-crypto-dh-stateless` removes lines 242-416 (finite-field DH import, generation and agreement), 436-450 (X448 agreement), 554 (X448 key generation for the error cases) and 604-610 (the X448 and X25519 mismatch). `test-crypto-keygen` removes 522-536 (secp256k1 generation) and 557-565 (the `modp0` group lookup). Both left the baseline.
- **x86_64 baselines (staging `737f0fd`).** `baselines/node-suite-x86_64-unknown-linux-musl.json` maps the 362 unresolved failures to `retire` (260) or a fixing slice. It omits the eight proved retirements so each must keep passing its proof. It held 369 entries and six proofs at `6778d94`, and 367 at `5815228`. `baselines/openssl-census-x86_64-unknown-linux-musl.json` lists the 392 recorded symbols, all in the ARM64 list of 631. On the recorded binary (SHA-256 `0c7e715b971360146b1633fe968030944082183f1b2ccf987929df8d124c1f7d`), `openssl-census` exits 0, and `node-suite` exits 0 with `[]` and six reviewed retirements proved in about 8 minutes. Tags for the 46 tests the ARM64 baseline already carries are copied. The other 323 were assigned by failure signature against the policy decisions and the slice list. A recheck of 40 of them, drawn with `random.Random(20261212).sample(sorted(names), 40)`, found two naming a slice that cannot fix them; both are now `retire`. `parallel/test-crypto-keygen-raw` (was C2b3) fails first on Ed448 and also covers DSA, ML-DSA and ML-KEM-512/1024; its ed25519, x25519 and EC raw sections pass alone. `parallel/test-https-agent-checkserveridentity-reuse` (was T3b) needs agent session reuse, which exports and imports client sessions, retired under decision 12. The other 38 match. `parallel/test-https-selfsigned-no-keycertsign-no-crash` was `retire` only because `crypto.getFips()` threw; it left the baseline with the FIPS change below. The remaining 277 signature-assigned tags need owner review before they count as a reviewed red list.
- **x86_64 reproducibility.** `make repro TARGET=x86_64-unknown-linux-musl JOBS=8` rebuilt the tree twice from clean in 66 minutes under the build slot and exited 0 with the verdict bit-for-bit reproducible. Both attempts produced `out/Release/node` of 139,842,152 bytes with SHA-256 `0c7e715b971360146b1633fe968030944082183f1b2ccf987929df8d124c1f7d`, the qualified build's hash. The record is `.work/qual/reproduce-record.json` in the threadripper worktree.
- **`make test` on the pinned Alpine set.** Implemented on staging. The rustls adapter tests link the pinned nightly's `lib/rustlib/<triple>/lib/self-contained/libunwind.a` instead of `-lunwind`. `test_node_aux_trust` builds its five TRUSTED CERTIFICATE variants and `test_rsa_v1_identity` its PKCS#8 wrapper in standard-library Python, each checked against stock Node through `NODE_REFERENCE`; both were byte-identical to the CLI output before the switch. `ec-owned-tls.cjs` signs its P-256 certificate with `node:crypto`, so `test_node_ec_owned_native` always runs. `test_node_tls_owned_chain` reads the served chain with a raw TLS 1.2 client in Node instead of `s_client`; its results matched `s_client` for stock and product. The only remaining CLI use is `test_node_tls_context_identity`, which runs only on macOS and stays pending there. Installing Alpine `openssl` in ordinary CI remains excluded under Stuff STUF-148, STUF-180 and STUF-183.
- **FIPS mode reports off (staging `098fdec`, owner decision 2026-12-12).** `crypto.getFips()` and the deprecated `crypto.fips` getter return 0, disabling FIPS mode is a no-op, and workers get `ERR_WORKER_UNSUPPORTED_OPERATION` from `crypto.setFips()`, all as stock `1be24` does. Enabling FIPS mode still throws `ERR_CRYPTO_UNSUPPORTED_OPERATION`. Stock without a FIPS provider accepts `setFips(true)`, then reports `getFips()` as 1 while digests fail with `ERR_OSSL_EVP_UNSUPPORTED`; the product does not claim FIPS mode. `--enable-fips` and `--force-fips` stay rejected at startup with exit 9, where stock aborts on a CSPRNG assertion with exit 134. Staging `ae88a58` accepts `--enable-fips-indicator-events` as a no-op, following the coordinator's decision of 2026-12-12. As in stock without FIPS mode, it works on argv, in `NODE_OPTIONS` and negated, appears in `--help` and `process.allowedNodeEnvironmentFlags`, and publishes no `crypto.fips.indicator` events. Patch 0242 registers the option again, and nothing reads it, because the indicator channel binding stays retired. `tests/fixtures/crypto/fips-indicator-events-off.cjs` passes on stock and fails on the `737f0fd` binary. Patch 0090, which only let `test/common` tolerate the throwing `getFips()`, is removed. `tests/fixtures/crypto/fips-mode-off.cjs` passes on stock and fails on the `5815228` binary. Five baseline entries, all tagged `retire` by failure signature, now pass and left the baseline: `parallel/test-crypto-ecb`, `parallel/test-crypto-key-objects-ec-jwk-private`, `parallel/test-crypto-stream`, `parallel/test-https-selfsigned-no-keycertsign-no-crash` and `parallel/test-webcrypto-rsa-exponent-length`. No test newly fails.
- **x86_64 requalification at staging `ae88a58` (2026-12-12, threadripper).** A new container from the pinned image held only the release workflow's apk pins and Rust `nightly-2026-11-09`, with no `openssl` or `llvm-libunwind`. `make doctor build verify TARGET=x86_64-unknown-linux-musl JOBS=8` passed at `ae88a58`, building incrementally over the `737f0fd` tree. It passed 19/19 smoke checks, with 96 crypto divert vectors served and 164 refused, and both budgets, with 31,889,520 compressed and 202,155,824 installed bytes. `out/Release/node` has SHA-256 `a79f042fba510709160c25fabd453aaf5a9d313b1e2dfe0b6537b818d4193889` and the archive `06ec0c4454b03ef0d3cbcd3bac2c32aeb94b60b07832a354736e210cd1bfcf80`. `make test` passed 486 tests with 12 skips and `make lint` passed. Five skips need macOS; the others need frozen or previous product binaries, the upstream fixture directory or webpki v1 leaf admission. No skip is for a missing `openssl`. `node-suite` exited 0 in 471 s with 930 cases and 370 raw failures, the same set as at `737f0fd`. 362 are in the baseline and the other eight are proved retirements. `openssl-census` exited 0 with no new symbols. At `737f0fd` the same gates passed with 485 tests, and at `5815228` with 484 tests and 375 raw failures.
- OpenSSL is still linked, as expected before U1. `openssl-census --record` lists 392 symbols, none new against ARM64 `27c8924f31b` (414); the 22 removed are 16 BIO adapter symbols, `BN_lshift`, `BN_sub`, `BN_secure_new`, `X509_digest`, `OPENSSL_cleanse` and `CRYPTO_realloc`. `out/Release/node` shares 10,026 defined text symbols with `libopenssl.a`, `process.versions.openssl` is 3.5.9, and `bin/node` needs only `libc.musl-x86_64.so.1`. Logs, TAP output and records are in `.work/qual/` of threadripper's `.work/wt/crypto-x86` worktree.
- **TLS native context and owned SPKI digest integrated on staging (`fc9325b3`, 2026-12-16, sentry).** `product/tls-native-context-exposure` (`9225e27f119`) and `product/spki-owned-digest-cleanup` (`394c2d158fd`) are merged on `product/x25519-engine-integration`. The SPKI patch is renumbered `0243-owned-spki-sha256.patch` because staging already uses 0240. The [addendum](https://github.com/laputa-systems/node-build/blob/fc9325b3c069cc0ebf9fdebe5af80b56f9a2829c/docs/qualification-ae88a58-arm64.md) records the requalification of built head `6035093c` on both arm64 targets:
  - Branch checks passed: the native addon and rustls tests (42), the legacy `CertVerifyCallback` blocklist (blocked chains `CERT_REVOKED`, allowed chain ok), the blocklist matrix and the sealed archive.
  - `make doctor build verify` passed with smoke 19/19 on both targets. `make test` ran 488 tests with 7 skipped on macOS and 13 on Linux ARM64.
  - `node-suite` matched the baseline: 368 raw failures in 928 cases, the six reviewed retirements proved, none new and none recovered.
  - `openssl-census` dropped five symbols (`EVP_Digest`, `EVP_md5`, `EVP_sha256`, `EVP_sha384`, `EVP_sha512`) to 388 on macOS and 387 on Linux ARM64, and both baselines were lowered. OpenSSL stays linked; the zero census and the `nm` audit remain open.
- RSA generation is parked on `spike/rsa-generation-admission` at `6726113200f` and Graviola `spike/rsa-generation-lifetimes` at `8eea897e774`. New keys use the 2048-bit floor. Reconcile the exact producer, re-review transient reservations and fallible paths, then qualify ordinary API/Worker behavior on all targets. `product/owned-slh-classic` at `5c4161aeb9e` holds the non-applied SLH draft. Resolve PBE/JWK/Node allocation and provider fallback and prove stack and performance before integration. `product/slh-fallible-input` is a pointer to the preparatory shim.
- Unverified historical drafts `product/census-aux-verify` at `9edeec40b9a` and `product/owned-ec-integrated` at `1a232a2a359` are preserved on their own branches. The private branch inventory lists all other lane tips and remote dispositions; the three stashes are intact. `archive/node-build-scratch` at `b120dd6ef2f` holds the reviewed text archive. Private native artifacts, raw TAP, replay inputs and manifests are under the vault’s `evidence`, `processes`, and `retained-lane-inputs`.
- **Native ARM64 qualification at staging `ae88a58` (2026-12-16, sentry).** The [record](https://github.com/laputa-systems/node-build/blob/c3bd4488d60cb6cc42ebf27076d34b328d61d419/docs/qualification-ae88a58-arm64.md) is on `product/x25519-engine-integration` at `c3bd448`.
  - `aarch64-apple-darwin` and `aarch64-unknown-linux-musl` both passed `make doctor build verify`: 19/19 smoke, crypto divert 96 served and 164 refused, both budgets. Both passed `make test` (486 tests; 7 skips on macOS, 12 on Linux ARM64).
  - Archive SHA-256: macOS `715efae49ed9adb37d9739dfa548b9f23693bb020fd648da3f7a4e8608315a5a`, Linux ARM64 `cb76bc8e259b1108cf391c74e7de96095096c2ed4870cc70a5281e0fa2500092`.
  - Both `node-suite` runs exited 0 with the same 368 raw failures in 928 cases: 362 in the arm64 baselines, plus the six reviewed retirements proved. Against earlier runs, macOS recovered nine with none new (vs `cfc3d5756c9`), and Linux ARM64 recovered five with none new (vs `27c8924f31b`).
  - `openssl-census` exited 0 with no new symbols: 393 on macOS, 392 on Linux ARM64. The arm64 baselines carry the x86_64 tags verbatim, so the 277 signature-assigned tags still need owner review.
- Census zero, the `nm` audit and the remaining release gates are open. Native ARM64 and macOS qualification of the staged head passed (above). The private process inventory identifies the earlier independent x86_64 build of `9ed38322ee3` and its durable log.
- Vacation cleanup on 2026-12-03 retired all 111 OpenSSL campaign checkouts. The separate ICU4X campaign still owns two worktrees. An independent FND4 build also has live scratch and the x86_64 build has a live log. The common scratch directory remains for those jobs. Before reusing a relocated Node source tree, follow `$vault/NODE-SOURCE-RESTORE.md` to restore its exact upstream files from the verified tarball. The private retirement ledgers record deleted tips and relocated inputs. Default-merged branch tips are in `retired-default-merged.tsv`; the three stash IDs are in `stashes.txt`. The combined source rebuild from a new clone has not been run.

## Sequence

1. Node build compiler cache, then S0a, S0b — foundations (parallel).
2. L1, T4a, T5a, C2a, C2c, R2 — parallel after S0a/S0b, disjoint files.
3. T2b, then T3a, T3b; C2b1–C2b4 in order; C2d.
4. T4b, T5b, then R1.
5. U1, then U2 and G1–G4.

## Node completion campaign

Goal: a Node product with zero linked OpenSSL implementation symbols, owned statically linked Rust implementations of the retained crypto capabilities, reproducible releases for `aarch64-apple-darwin` and both musl triples, real consumer acceptance (Pi, pnpm, Vite, Stuff and ctrs where supported) and no unqualified performance regression or silent compatibility failure. Deliberate product decisions, such as Alpine-only Linux support, stay documented exceptions.

### P0: corrected release

1. Build `make doctor build verify` for all three triples at a clean default-branch commit; Linux in the pinned Alpine images.
2. `build.py assemble`, `sha256sum -c SHA256SUMS`, `build.py published-smoke` per triple on the assembled bytes, then publish the `release-<sha>` prerelease.
3. Download the published assets, verify `SHA256SUMS` and run `Intl.Segmenter` on each native architecture.
4. Propagate the pin: Stuff `fleet/policy/tools-lock.toml` (approval), then usr `tools/sync/tools.lock.json`; Buildlib resolves Node from consumer locks and holds no pin. Usr's Pi offline CI must pass on the new pin.

Bind-mounting the checkout into Docker on macOS breaks the ICU data step: Python's fd-based `rmtree` sees `out/Release/obj/gen/icutmp` as a symlink through the file share. Build in the container's own filesystem (clone from a read-only mount) and copy `dist/<triple>`, `build-receipt.json`, `package-record.json` and `qualify/qualify-record.json` out.

### ICU: ICU4X integration (FND4, closed)

FND4 asked for one real Node/V8 Intl capability on an owned in-process Rust implementation that passes differential qualification. `Intl.Segmenter` meets it (I3, I4); the `intl-segmenter-contract` smoke check passes in the current macOS arm64 and x86_64 musl archives. Under the owner direction of 2026-12-13, node-build stops ICU work at its landed state. The capabilities below stay, ICU4C stays linked for everything they do not cover, and their contracts remain regression gates. The open native and Pi measurements listed under I3–I5 are release-qualification gates, not further ports.

Further ICU work here needs a named Manganese consumer (fleet FND5). Manganese keeps Chromium's ICU inside its retained V8, so the candidates are its open Rust-side i18n consumers, which could reuse the `rust/icu4x` producer and its CLDR generation with Manganese's own frozen data profile (ICU 78.2, CLDR 48). Port a capability here only when that consumer needs it and node-build is the cheaper place to qualify it.

- **I0.** ICU4C segmentation repair: #110 merged; done when P0 publishes and consumers repin.
- **I1. Done.** The [differential corpus](../tests/segmenter-contract.md) captures stock Node 26.14.0 and the corrected small-ICU release (malformed surrogates, emoji, CJK, Thai, Arabic, locale resolution). It records the CJK dictionary gap against stock without failing the shipped artifact.
- **I2. Done.** The [owned ICU4X producer](ICU4X.md) builds the grapheme archive offline from locked Rust inputs and Unicode 17.0.0, matching Node ICU 78.3's Unicode version without taking a CLDR dependency for this locale-invariant marker. Two clean x86_64 musl builds produced identical archives and baked data. The C++ witness linked in pinned amd64 Alpine and passed all 766 Unicode grapheme cases and 10 frozen I1 cases. Node/V8 integration and native product qualification remain in I3; locale resolution stays with V8.
- **I3. x86_64 musl qualified; native and performance gates open.** In pinned amd64 Alpine, `node`, `mksnapshot`, and `node_mksnapshot` define the Rust grapheme symbol and have only musl libc as a shared dependency. Graphemes have no ICU4C fallback; word and sentence still use ICU4C. The I1 corpus matches repaired small ICU exactly, including the known CJK word difference, and matches stock grapheme behavior apart from locale resolution. Fourteen of fifteen V8 Segmenter cases passed; the same `supported-locale.js` assertion fails on the repaired release because small ICU does not report German. With mold, `make verify` passed 20/20 smoke checks and both size budgets (32,916,696 bytes compressed; 200,418,957 bytes installed). Native ARM64 musl and macOS artifact qualification and Pi throughput and allocation measurements against stock Node remain open.
- **I4. x86_64 musl qualified; full parity remains open.** Word and sentence now use the statically linked Rust path without an ICU4C segmentation fallback. The packaged binary matched all 30 frozen stock behavior cases and 27 shipped small-ICU locale resolutions; `今日は天気` now returns `["今日","は","天気"]`. `make verify` passed 20/20 smoke checks and both size budgets (31,571,264 bytes compressed; 175,827,517 bytes installed). Fourteen of fifteen V8 cases passed; the German locale assertion still fails as in I3. The corpus does not cover all dictionary behavior: `ひらがな` still differs from stock, and stock POSIX word tailoring is not implemented. Native ARM64 musl and macOS, and Pi throughput and allocations, remain open.
- **I5 (partial).** The [ICU4C migration inventory](ICU-MIGRATION.md) orders the remaining ports. All four string normalization forms, all four ordinary and locale-aware casing methods, V8's scalar Unicode predicates, and Node's terminal-width properties use static Rust/ICU4X without an ICU4C fallback. Pinned x86_64 musl matched the frozen stock corpora and passed 20,034 Unicode 17 normalization records. The scalar predicates and width property flags matched ICU 78.3 across all 1,114,112 code points. RegExp case closure and property escapes use static tables and match the stock contract in both the interpreter and native compiler. `Intl.Collator` and the cached `String.prototype.localeCompare` path use Rust for collation; shared locale resolution and collation enumeration still use ICU4C, and full locale parity is not established. Pinned x86_64 musl matched the [stock collation corpus](../tests/collation-contract.md) and passed 25/25 archive smoke checks (30,735,872 compressed bytes; 178,761,885 installed). `Intl.ListFormat` uses ICU4X list patterns and a stock-derived locale inventory; shared locale resolution still uses ICU4C. Pinned x86_64 musl matched the frozen list corpus and passed 26/26 archive smoke checks (30,769,268 compressed bytes; 179,024,285 installed). Other ICU4C users and native ARM64 musl/macOS, Pi throughput, and Pi allocations remain open.
  `Intl.PluralRules` now uses Rust for cardinal, ordinal and range selection, retaining ICU4C for locale negotiation and rounded number operands. Pinned x86_64 musl matched the [frozen stock corpus](../tests/plural-rules-contract.md) and passed 27/27 archive smoke checks (32,114,844 compressed bytes; 179,130,781 installed). `Intl.RelativeTimeFormat` uses Rust for patterns and localized number parts, retaining ICU4C for locale negotiation and rounded operands. Pinned x86_64 musl matched the [frozen relative-time corpus](../tests/relative-time-contract.md) and passed 28/28 archive smoke checks (30,952,172 compressed bytes; 180,302,461 installed).
  `Intl.NumberFormat` reads standard currency fraction digits from a locked CLDR table in Rust. It renders decimal, percent, currency and unit output in Rust across standard, scientific, engineering and compact notation, including parts and ranges. Constructor validation and locale resolution still use ICU4C. Inputs outside the Rust fixed-decimal magnitude range also use ICU4C. The [stock corpus](../tests/number-format-contract.md) matches for all 17,576 currency codes and 40 option cases. NumberFormat, PluralRules, RelativeTimeFormat and DurationFormat share a Rust rounding decision kernel. Pinned x86_64 musl matched the [stock rounding corpus](../tests/decimal-rounding-contract.md) and passed 30/30 archive smoke checks (30,938,788 compressed bytes; 180,298,365 installed). The [number rendering contract](../tests/number-rendering-contract.md) freezes stock and shipped small-ICU behavior separately. The final macOS archive `51300e540c4cff0f55a7cbf10578c3dff5dc7e8c012b5fec0d105e183540b1ee` passed 42/42 smoke checks, including both number contracts, and both budgets (24,031,100 compressed bytes; 159,771,600 installed). In five interleaved busy-host CPU-time pairs per workload, median candidate/reference ratios were 0.661 for construction, 1.005 for decimal formatting, 1.020 for currency formatting, 0.492 for parts and 0.083 for ranges. The transitional formatter keeps the ICU4C object beside the Rust object. Measured retention rose by about 2.4 KiB per formatter. The pinned x86_64 musl archive `65a5d3374bbe689d2393485d28a59a1b7a5fce9fdb0257d55b3ec5a4ad4e2b2c` passed 42/42 smoke checks, including both number contracts, and both budgets (32,542,588 compressed bytes; 187,917,406 installed).
  `Intl.DurationFormat` now composes unit lists through the Rust ListFormat adapter, without an ICU4C list fallback. Locale resolution, number and unit rendering, and digital separators still use ICU4C. The [dual baseline](../tests/duration-format-contract.md) records the stock differences; pinned x86_64 musl matched all 126 published small-ICU format/parts pairs and all 18 option rows, plus 1,890 supplemental format/parts pairs. Archive qualification passed 31/31 smoke checks (30,937,756 bytes compressed; 180,302,461 installed).
  `Intl.DisplayNames` uses locked CLDR data in Rust for date-time field, region, calendar, script and currency labels without an ICU4C label fallback. Pinned x86_64 musl matched the [frozen field corpus](../tests/display-fields-contract.md) and 26,100 stock field labels with external full ICU data. The [region, calendar, script and currency corpus](../tests/display-region-calendar-contract.md) records stock and small-ICU compatibility separately. Commit `58b525a` matched 624 option rows and 6,708 values against each frozen baseline, using pinned external full ICU data for the stock comparison. The same archive includes static Temporal zoneinfo, static collation keyword enumeration and tracing without ICU4C UTF-8 decoding. It passed 35/35 smoke checks (32,138,592 bytes compressed; 186,940,093 installed; SHA-256 `d78d19284ea5c09af81d00156c3ffae90c255ce93fcc02166168443834922a72`). Locale resolution and language labels still use ICU4C.
  The next grouped build composes DisplayNames language labels in Rust and moves one-shot Buffer transcoding to Rust while retaining the strict simdutf paths. DisplayNames still uses ICU4C for locale resolution, code canonicalization and resource presence. The language corpus matched both shipped small ICU and stock with pinned external ICU data; the [transcode corpus](../tests/transcode-contract.md) matched stock and shipped small ICU. Bundled ICU4C break rules and dictionaries are no longer needed by Node's Rust-backed Segmenter and are omitted. Pinned x86_64 musl passed 37/37 archive smoke checks (31,638,796 bytes compressed; 182,327,997 installed). This does not remove the ICU4C link dependency, the legacy V8 break-iterator implementation or the streaming TextDecoder converter.
  I5 closed at this state on 2026-12-13. NumberFormat keeps its ICU4C formatter beside the Rust formatter for constructor validation, locale resolution and out-of-range inputs, so the measured retention of about 2.4 KiB per formatter stays.
- **I6. Dropped (owner, 2026-12-13).** ICU4C removal, symbol closure and the external ICU data decision serve no Manganese consumer.
- **I7. Dropped as an ICU step.** The landed capabilities ship through the normal release and consumer-pin process.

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

## Static musl feasibility (spike)

### x86_64 baseline

On threadripper, revision `52ec47b75fa7`, the normal Node 26.14.0 archive passed
42/42 smoke checks and both budgets. Stuff's strict verifier exited 1 with
`declares a dynamic library dependency (DT_NEEDED)`. Scanning every regular
tar member by ELF magic found only `node/bin/node` (x86-64 PIE). Its interpreter
was `/lib/ld-musl-x86_64.so.1` and its only needed library was
`libc.musl-x86_64.so.1`. No ELF helper shipped.

- Archive 32,539,936 bytes, SHA-256 `1ac5ff1790ccbb1d01134df8d3e36965339ee79f92e1c5de73b555547ae1b535`.
- Installed payload 187,921,502 bytes. Node 126,741,224 bytes, SHA-256
  `7bc0d83ef94811b72e74f012db7348ebf342924b002b2e27426dc3b6f1876af9`.

`buildsys/recipes.py` selects `./configure --dest-os=linux --dest-cpu=x64 --without-npm --with-intl=small-icu`
and `-march=x86-64-v3 -madx -maes -mpclmul`. With `node_shared=false` and
`node_enable_v8debughelper=false`, `common.gypi` supplies `-fPIE`, `-pie`
and `-rdynamic`. Generated `out/node.target.mk` uses `-pthread`, noexecstack,
RELRO, NOW and whole archives for node_base, v8_base_without_compiler, zlib,
uv, v8_snapshot and openssl. The link group includes Node, ICU, V8, bundled
dependencies, libnode_icu4x.a, `-ldl`, libnode_crates.a and `-lm`.
`out/Makefile` inserts the recipe's `-static-libstdc++ -static-libgcc -fuse-ld=mold -Wl,--strip-all`
after gyp flags. Replaying the saved final link with a map and trace gave
byte-identical Node, using Scrt1.o, libstdc++.a and /usr/lib/libc.so.

The baseline exported 145 `napi_*` symbols. Its 467 strong and four weak
dynamic imports include dlopen, dlsym, dlerror, dlclose, dladdr and
dl_iterate_phdr. The weak imports are __cxa_finalize, copy_file_range,
gettid and renameat2. The sorted type/name inventory below hashes to
`79ec2b24c363769a9b76685430f967eb3eddf57c4872489f416c2c689ae17a6b`.

### Static link

`STATIC_MUSL_SPIKE=1` on x86_64 Linux replaces both partial-static switches
with `-static-pie -Wl,--trace`. This uses the Linux option from
`configure.py:configure_static` without lifting the `--fully-static` ban.
The spike requires absent PT_INTERP and no DT_NEEDED in the product gate.
Other targets and default builds keep their existing linkage.

Configure succeeded. Appending `-static-pie` to the original flags first
produced broken build tools. GCC 15.2's `g++ -###` shows
`-Bstatic -lstdc++ -Bdynamic` before `-lc`. Torque had DT_NEEDED for musl
but no interpreter and segfaulted. icupkg and the bytecode generator also
failed (make exit 2). A small g++ link with and without the partial flags
reproduced and removed that dependency. The corrected build reused the
same object tree.

At `e7a9506afe75` the corrected link and package passed. The only ELF,
`node/bin/node`, is an x86-64 PIE with NOW, no PT_INTERP, no DT_NEEDED and
only the null entry in .dynsym. A byte-identical map replay traced /usr/lib/rcrt1.o,
crtbeginS.o and /usr/lib/libc.a(dlopen.lo). The libc archive SHA-256 was
`157676d6e39d0cee23cb58ef3e0c39192d40c340940c6027f3525e92c8bf8c6a`.
In a chroot containing only Node, the addon and a JS probe, startup printed
`v26.14.0 42` (exit 0). **Stuff still rejected it** with or without
`--trace` (exit 1, `links GCC-built objects: .comment contains GCC: (Alpine 15.2.0) 15.2.0`).
This check precedes trace validation. Keep the provenance and resolve the
compiler requirement before qualification.

- Archive 31,617,156 of 33,000,000 bytes, SHA-256 `be8a0c2a5ef5fc3205d0b666a6c35a387009fb1df85a5324cf5c63652de2ea34`.
- Installed payload 183,567,838 of 210,000,000 bytes. Node 122,387,560 bytes,
  SHA-256 `319850bd779f55186ca28053e7b415e26335bc3c64e8e863cf2ad1af4a3cddf7`.
  There is no separate binary ceiling. The budget command passed independently
  because make stopped at qualification.

### Native addon contract and recommendation

`make verify` exited 2 with 40/42 passing. Only `napi-addon` and the raw V8
`legacy-break-contract` failed. Both load native modules. All product and
relocation checks passed. The identical g++ smoke addon built against each
installation's headers (SHA-256 `8ab95957bf7f38808d2cf07348d752a481500828aa9e83a4f3b6324525bc8e64`)
needs libc.musl-x86_64.so.1 and imports __stack_chk_fail, napi_create_function,
napi_create_int32 and napi_set_named_property plus weak CRT references.

Both `process.dlopen` and `require` populated usable exports with answer 42
on the baseline (exit 0). On static Node both threw `ERR_DLOPEN_FAILED`,
`Dynamic loading not supported` (uncaught exit 1). Neither error had an
own `errno` property, so reading it gave `undefined`. Requiring in the chroot
failed identically. A diagnostic relink with `-Wl,--wrap=dlopen` logged
errno immediately before and after calling __real_dlopen and restored it
after logging. Both calls returned NULL with C errno 0 → 0. Node's
`src/node_binding.cc` reads dlerror on failure. The CommonJS .node handler
calls process.dlopen.

**Keep the migration open.** Preserve runtime loading of independently built
native modules through both APIs, including the raw V8 case. No tested option
satisfies the [fleet policy](https://github.com/laputa-systems/stuff/blob/main/docs/policy-development.md#static-musl-for-owned-linux-builds).

| Approach | Cost and policy consequence |
| --- | --- |
| Static musl dlopen, even with a dependency-free addon | Cheap, fails. Adding `-nostdlib` to the smoke compilation left just the three N-API imports and no needed libraries. Baseline require returned 42, static require still exited 1 with the same error. Exporting symbols alone cannot replace the stub. |
| Link known addons into Node | Small per fixture, rebuild and register every addon. A scratch relink registered the smoke Init before startup. `process._linkedBinding('answer').answer()` printed 42 (exit 0), ordinary require still failed (1). A fixed catalog drops runtime functionality. |
| Implement native module loading inside the static host | High cost. Potentially compatible only if integrated host support preserves both APIs without a packaged loader or host libc. It needs a symbol resolver for Node, V8 and a single libc, ELF relocations, TLS, constructors, lifetime and dependency handling. Prove ABI closure and real consumers on both architectures. If that design counts as bundling a loader, it is prohibited. Seek owner review before pursuing it. |
| WASI or JS port | Per-addon rebuild or rewrite plus bindings. Useful for willing consumers, fails the existing native binary contract as a replacement. |
| Host libc, bundled loader or dynamic helper | Explicitly prohibited, even if it can run the fixture. |

No release or pin change. AArch64, loader-free consumer qualification and a
compiler path accepted by Stuff remain unproved. No third full build was run.

### Reproduction on threadripper

Use the roadmap's Alpine amd64 digest `d56c381f961d307a21b3ca004cf1e3910f106644aefb1f43e654c8a56c4fd395`
(`nb-crypto-x86-bare`, musl-dev 1.2.6-r3, GCC 15.2.0-r5, clang 22.1.3,
nightly-2026-11-09). This container has the roadmap's Python APK 3.14.10-r2,
while the current workflow lists 3.14.11-r0. The controller uses locked
CPython 3.15.1. Put the branch's checksum-verified kache, kache-engine and
mold 3.0.0 from `.github/workflows/scripts/build_native.py` on PATH. Use
the worktree as cwd in the container, with its absolute path mounted unchanged,
TMPDIR set to `$PWD/.work/tmp` and the slot lock taken on the host.

Run the first command at the baseline, inspect before switching, and move
the archive directory aside because packaging refuses overwrites. Run the
second build on this branch. Commands below show make inside the container.
The default exited 0, the spike 2, the standalone budget check 0.

```sh
make doctor build verify TARGET=x86_64-unknown-linux-musl JOBS=16
mv dist "$TMPDIR/base-dist"
make doctor build verify TARGET=x86_64-unknown-linux-musl JOBS=16 STATIC_MUSL_SPIKE=1
sh bootstrap/buildlib-run -- build.py check-budgets --target x86_64-unknown-linux-musl
```

For each build, scan regular archive members for ELF magic and compare with
the qualification extraction. On the host use Stuff's verifier (script SHA-256
`fd5290a86575b23431508282379b174850cbe59aed99b5af2584a31e5801e631`).
Use the corresponding Node digest above for `digest`.

```sh
q=build/x86_64-unknown-linux-musl/qualify
n="$q/extracted/node/bin/node"
a="$PWD/$q/smoke-work/addon.node"
readelf -hWld "$n"
nm -D -u "$n" | awk '{print $1,$2}' | LC_ALL=C sort | sha256sum
"$HOME/repos/laputa-systems/stuff/docker/musl/verify-static-elf" --machine x86_64 --sha256 "$digest" "$n"
"$n" -e 'process.dlopen(module, process.argv[1]); console.log(module.exports.answer())' "$a"
"$n" -p 'require(process.argv[1]).answer()' "$a"
```

For the exact link and symbol map, set `out=$PWD/build/src/node-v26.14.0/out`.
From that directory replay the command after `:=` in
`$out/Release/.deps/${out#/}/Release/node.d` inside the container under
`flock /tmp/stuff-build-slot-3.lock` on the host. Redirect `-o` to a scratch
file, add `-Wl,--trace -Wl,-Map=$TMPDIR/node.map`, capture stdout for
`--trace` and compare the output with the extracted Node using `cmp` (both 0).
For the linked control only, insert an additional object compiled with
`g++ -fPIE -Itests/fixtures/smoke -I"$q/extracted/node/include/node" -c`
from the following source, then evaluate the linked binding and repeat require.

```cpp
#include "addon.cc"
static napi_module binding = {NAPI_MODULE_VERSION, 0, "addon.cc", Init, "answer", nullptr, {}};
__attribute__((constructor)) static void register_answer() {
  napi_module_register(&binding);
}
```
