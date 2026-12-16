# Roadmap

Start at **Status**. The maintenance decision below supersedes the December 4 completion plan.

## Status

**Owner decision, 2026-12-16. Maintain Node as a fleet dependency.** Ship one lean, relocatable, checksum-pinned distribution for macOS arm64 and both Linux musl architectures. Prioritize upstream security fixes, reproducible builds and compatibility with Pi, pnpm, Vite, Extensions and native addons. Use Buildlib, Kache and the owned toolchain where they help ship or qualify that distribution.

Require a named consumer and a demonstrated need before changing runtime internals. Keep the landed ICU4X capabilities under their existing checks. ICU expansion is closed and the [OpenSSL-free campaign](#openssl-free-campaign) is parked. Do not commission further work on either campaign without a new owner decision. Routine security and compatibility fixes remain in scope.

- **Static musl spike parked by owner decision, 2026-12-16.** Retain the existing musl-dynamic Node distribution and native addon ABI. No alternative loader or addon retirement research. The fleet permits a narrow product-contract exception; exact executable enforcement and normal release qualification must be reconciled before any new promotion. Historical spike evidence follows. The current
  recipe still excludes `--fully-static` and the release smoke loads a native
  N-API addon. The checksum-pinned Linux x86-64 historical release
  `e82f968b` still used the musl interpreter; an addon built against its shipped
  headers loaded and returned 42. Preserve addon behavior when qualifying a
  static product. Verify final executable and helper ELF headers, pinned link
  provenance, loader-free startup, native addon and real consumer smoke on
  both Linux architectures. Do not change pins, drop the addon smoke, or
  treat ICU4C symbol removal as proof of static musl.
  See [fleet policy](https://github.com/laputa-systems/stuff/blob/main/docs/policy-development.md#static-musl-for-owned-linux-builds).
  The x86_64 spike (2026-12-16, parked on `lane/static-musl-spike` at
  `7173642f165d`; [findings and reproduction](https://github.com/laputa-systems/node-build/blob/7173642f165d0b5f793a81efbd5a26b2458c538b/docs/roadmap.md#static-musl-feasibility-spike))
  built a `-static-pie` node with no `PT_INTERP` or `DT_NEEDED` that starts
  from an empty chroot and stays within both size budgets. Smoke passed 40/42.
  The two failures are the native addon checks: musl's static `dlopen` returns
  `ERR_DLOPEN_FAILED Dynamic loading not supported` for every addon. A
  statically registered binding works only through `_linkedBinding`, not
  `require()`. Stuff's `verify-static-elf` also rejects the binary because
  its objects are GCC-built (`.comment` names Alpine GCC 15.2.0), so the
  toolchain provenance needs its own migration. The migration is parked; do not pursue any of those incompatible alternatives without explicit owner approval.

- **P0 release (published).** #110 keeps the small-ICU break-iterator data, so `Intl.Segmenter` no longer segfaults (Pi measures grapheme widths with it). Release run 47453247473 failed on macOS before compiling: the `xcode-27-arm64` image installs Xcode 27.0, 27.1 and 27.2 with 27.1 as default, and the lock pins 27.2. #111 (`e82f968`) selects the locked Xcode through `DEVELOPER_DIR` and fails if it is absent. [`release-0d7ecf8`](https://github.com/laputa-systems/node-build/releases/tag/release-0d7ecf8ade21af425f7a2c76b8edf74433f75d33) (Node 26.14.0) was assembled locally from `0d7ecf8`: macOS arm64 built on a native host with Xcode 27.2, arm64 musl in the pinned Alpine image, x86_64 musl from that run's qualified CI artifact. `published-smoke` passed 19/19 for every triple on the assembled bytes, the downloaded assets matched `SHA256SUMS`, and `Intl.Segmenter` returns three graphemes for the ZWJ fixture on each. Pins: Stuff policy [#233](https://github.com/laputa-systems/stuff/pull/233), usr `ad3f3848`.
- **ICU reference (I1).** The [Segmenter corpus](../tests/segmenter-contract.md) freezes stock Node and the corrected small-ICU release. For `今日は天気`, stock returns `["今日","は","天気"]` while small ICU returns `["今日は天気"]`. Product smoke accepts the two exact outcomes and reports the small-ICU result as a known gap.

### OpenSSL-free status

Preserve `product/x25519-engine-integration` at [`9c205eb7`](https://github.com/laputa-systems/node-build/blob/9c205eb7d044bd9910b5c5bd1666a56b79724e97/docs/qualification-ae88a58-arm64.md). The integrated product passed native qualification against its baselines on all three targets. Each still has 362 baseline failures. OpenSSL remains linked, with 388 symbols on macOS and 387 on each Linux target. This branch has no release or promotion scheduled.

The [historical handoff](https://github.com/laputa-systems/node-build/blob/4340838e58ae4d1f76f79963e42d82f147a6b84b/docs/roadmap.md#openssl-free-status) records the parked drafts, review gaps and previous native runs. All 101 saved product tips are on origin or in staging history. For historical comparisons use a detached checkout of `9c205eb7` and the inputs below.

### Frozen controller inputs

On 2026-12-16, macOS arm64 staging `9c205eb7` passed 19/19 smoke checks, both size budgets and 488/488 controller tests with no skips. The seven recovered checks cover HMAC, two KDF comparisons, prime checking, partial chains, v1 certificates and TLS engine retirement. This run did not repeat the upstream Node suite or establish reproducibility.

Private recovery records are under `~/Library/Application Support/node-build/recovery/2026-12-03`. Verify `SHA256SUMS` there before extracting. `zstd -dc records.tar.zst | tar -xf - ./node-build.bundle` recovers the historical refs and three stashes. The bundle SHA-256 is `c783e60f28254197eac20b47cfc7b0fbfc0a04338ab2d3a059d11f5d9351a52f`.

On the Mac, the stock build, the cipher baseline (`31e4e27d`), the frozen product and its raw TAP (`9ed38322`) reproduce the historical comparisons. The same directory holds both Linux stock archives. After `make doctor build verify TARGET=aarch64-apple-darwin` in the staging checkout, run this from its root.

```sh
(
set -eu
inputs="$HOME/Library/Application Support/node-build/qualification/2026-12-03"
(cd "$inputs" && shasum -a 256 -c SHA256SUMS)
refs="$PWD/.work/tmp/controller-references"
mkdir -p "$refs/stock" "$refs/cipher" "$refs/frozen"
tar -xf "$inputs/stock-macos.tar.xz" -C "$refs/stock" node/bin/node
tar -xf "$inputs/31e4e27d-macos.tar.xz" -C "$refs/cipher" node/bin/node
tar -xf "$inputs/9ed38322-macos.tar.xz" -C "$refs/frozen" node/bin/node
gzip -dc "$inputs/9ed38322.tap.gz" > "$refs/frozen/stdout.tap"
export NODE_REFERENCE="$refs/stock/node/bin/node"
export NODE_CIPHER_BASELINE="$refs/cipher/node/bin/node"
export NODE_FROZEN_REFERENCE="$refs/frozen/node/bin/node"
export NODE_FROZEN_TAP="$refs/frozen/stdout.tap"
export NODE_SOURCE="$PWD/build/src/node-v26.14.0"
export NODE_BUILD_TEST_BINARY="$NODE_SOURCE/out/Release/node"
export NODE_TLS_KEY_FIXTURES="$NODE_SOURCE/test/fixtures/keys"
export NODE_TEST_SOURCE="$NODE_SOURCE" NODE_TEST_PBE_SOURCE="$NODE_SOURCE"
NODE_TEST_PBE_SHIM="$(jaq -er .crypto_shim.archive build/aarch64-apple-darwin/build-receipt.json)"
export NODE_TEST_PBE_SHIM
export NODE_BUILD_TEST_V1_ADMISSION=1
make test
)
```

The v1 check applies to staging with `c9dd169f` integrated. The historical TAP supplies the two TLS engine failures. The test reruns the retirement checks against the newly built executable.

## Distribution maintenance

### P0: corrected release

1. Build `make doctor build verify` for all three triples at a clean default-branch commit; Linux in the pinned Alpine images.
2. `build.py assemble`, `sha256sum -c SHA256SUMS`, `build.py published-smoke` per triple on the assembled bytes, then publish the `release-<sha>` prerelease.
3. Download the published assets, verify `SHA256SUMS` and run `Intl.Segmenter` on each native architecture.
4. Propagate the pin: Stuff `fleet/policy/tools-lock.toml` (approval), then usr `tools/sync/tools.lock.json`; Buildlib resolves Node from consumer locks and holds no pin. Usr's Pi offline CI must pass on the new pin.

Bind-mounting the checkout into Docker on macOS breaks the ICU data step: Python's fd-based `rmtree` sees `out/Release/obj/gen/icutmp` as a symlink through the file share. Build in the container's own filesystem (clone from a read-only mount) and copy `dist/<triple>`, `build-receipt.json`, `package-record.json` and `qualify/qualify-record.json` out.

### ICU: ICU4X integration (FND4, closed)

FND4 asked for one real Node/V8 Intl capability on an owned in-process Rust implementation that passes differential qualification. `Intl.Segmenter` meets it (I3, I4); the `intl-segmenter-contract` smoke check passes in the current macOS arm64 and x86_64 musl archives. The December 13 decision closed this work at the landed capabilities. The history below records what was tested and which gaps remain.

Manganese retains Chromium’s ICU inside V8. A named Rust-side consumer can evaluate the standalone `rust/icu4x` producer and CLDR generation against its own frozen profile without expanding Node integration.

- **I0.** The corrected release carries the ICU4C segmentation repair from #110.
- **I1. Done.** The [differential corpus](../tests/segmenter-contract.md) captures stock Node 26.14.0 and the corrected small-ICU release (malformed surrogates, emoji, CJK, Thai, Arabic, locale resolution). It records the CJK dictionary gap against stock without failing the shipped artifact.
- **I2. Done.** The [owned ICU4X producer](ICU4X.md) builds the grapheme archive offline from locked Rust inputs and Unicode 17.0.0, matching Node ICU 78.3's Unicode version without taking a CLDR dependency for this locale-invariant marker. Two clean x86_64 musl builds produced identical archives and baked data. The C++ witness linked in pinned amd64 Alpine and passed all 766 Unicode grapheme cases and 10 frozen I1 cases. Node/V8 integration and native product qualification remain in I3; locale resolution stays with V8.
- **I3. x86_64 musl qualified; native and performance gates open.** In pinned amd64 Alpine, `node`, `mksnapshot`, and `node_mksnapshot` define the Rust grapheme symbol and have only musl libc as a shared dependency. Graphemes have no ICU4C fallback; word and sentence still use ICU4C. The I1 corpus matches repaired small ICU exactly, including the known CJK word difference, and matches stock grapheme behavior apart from locale resolution. Fourteen of fifteen V8 Segmenter cases passed; the same `supported-locale.js` assertion fails on the repaired release because small ICU does not report German. With mold, `make verify` passed 20/20 smoke checks and both size budgets (32,916,696 bytes compressed; 200,418,957 bytes installed). Native ARM64 musl and macOS artifact qualification and Pi throughput and allocation measurements against stock Node remain open.
- **I4. x86_64 musl qualified; full parity remains open.** Word and sentence now use the statically linked Rust path without an ICU4C segmentation fallback. The packaged binary matched all 30 frozen stock behavior cases and 27 shipped small-ICU locale resolutions; `今日は天気` now returns `["今日","は","天気"]`. `make verify` passed 20/20 smoke checks and both size budgets (31,571,264 bytes compressed; 175,827,517 bytes installed). Fourteen of fifteen V8 cases passed; the German locale assertion still fails as in I3. The corpus does not cover all dictionary behavior: `ひらがな` still differs from stock, and stock POSIX word tailoring is not implemented. Native ARM64 musl and macOS, and Pi throughput and allocations, remain open.
- **I5 (closed with partial coverage).** The [ICU4C migration inventory](ICU-MIGRATION.md) orders the remaining ports. All four string normalization forms, all four ordinary and locale-aware casing methods, V8's scalar Unicode predicates, and Node's terminal-width properties use static Rust/ICU4X without an ICU4C fallback. Pinned x86_64 musl matched the frozen stock corpora and passed 20,034 Unicode 17 normalization records. The scalar predicates and width property flags matched ICU 78.3 across all 1,114,112 code points. RegExp case closure and property escapes use static tables and match the stock contract in both the interpreter and native compiler. `Intl.Collator` and the cached `String.prototype.localeCompare` path use Rust for collation; shared locale resolution and collation enumeration still use ICU4C, and full locale parity is not established. Pinned x86_64 musl matched the [stock collation corpus](../tests/collation-contract.md) and passed 25/25 archive smoke checks (30,735,872 compressed bytes; 178,761,885 installed). `Intl.ListFormat` uses ICU4X list patterns and a stock-derived locale inventory; shared locale resolution still uses ICU4C. Pinned x86_64 musl matched the frozen list corpus and passed 26/26 archive smoke checks (30,769,268 compressed bytes; 179,024,285 installed). Other ICU4C users and native ARM64 musl/macOS, Pi throughput, and Pi allocations remain open.
  `Intl.PluralRules` now uses Rust for cardinal, ordinal and range selection, retaining ICU4C for locale negotiation and rounded number operands. Pinned x86_64 musl matched the [frozen stock corpus](../tests/plural-rules-contract.md) and passed 27/27 archive smoke checks (32,114,844 compressed bytes; 179,130,781 installed). `Intl.RelativeTimeFormat` uses Rust for patterns and localized number parts, retaining ICU4C for locale negotiation and rounded operands. Pinned x86_64 musl matched the [frozen relative-time corpus](../tests/relative-time-contract.md) and passed 28/28 archive smoke checks (30,952,172 compressed bytes; 180,302,461 installed).
  `Intl.NumberFormat` reads standard currency fraction digits from a locked CLDR table in Rust. It renders decimal, percent, currency and unit output in Rust across standard, scientific, engineering and compact notation, including parts and ranges. Constructor validation and locale resolution still use ICU4C. Inputs outside the Rust fixed-decimal magnitude range also use ICU4C. The [stock corpus](../tests/number-format-contract.md) matches for all 17,576 currency codes and 40 option cases. NumberFormat, PluralRules, RelativeTimeFormat and DurationFormat share a Rust rounding decision kernel. Pinned x86_64 musl matched the [stock rounding corpus](../tests/decimal-rounding-contract.md) and passed 30/30 archive smoke checks (30,938,788 compressed bytes; 180,298,365 installed). The [number rendering contract](../tests/number-rendering-contract.md) freezes stock and shipped small-ICU behavior separately. The final macOS archive `51300e540c4cff0f55a7cbf10578c3dff5dc7e8c012b5fec0d105e183540b1ee` passed 42/42 smoke checks, including both number contracts, and both budgets (24,031,100 compressed bytes; 159,771,600 installed). In five interleaved busy-host CPU-time pairs per workload, median candidate/reference ratios were 0.661 for construction, 1.005 for decimal formatting, 1.020 for currency formatting, 0.492 for parts and 0.083 for ranges. The transitional formatter keeps the ICU4C object beside the Rust object. Measured retention rose by about 2.4 KiB per formatter. The pinned x86_64 musl archive `65a5d3374bbe689d2393485d28a59a1b7a5fce9fdb0257d55b3ec5a4ad4e2b2c` passed 42/42 smoke checks, including both number contracts, and both budgets (32,542,588 compressed bytes; 187,917,406 installed).
  `Intl.DurationFormat` now composes unit lists through the Rust ListFormat adapter, without an ICU4C list fallback. Locale resolution, number and unit rendering, and digital separators still use ICU4C. The [dual baseline](../tests/duration-format-contract.md) records the stock differences; pinned x86_64 musl matched all 126 published small-ICU format/parts pairs and all 18 option rows, plus 1,890 supplemental format/parts pairs. Archive qualification passed 31/31 smoke checks (30,937,756 bytes compressed; 180,302,461 installed).
  `Intl.DisplayNames` uses locked CLDR data in Rust for date-time field, region, calendar, script and currency labels without an ICU4C label fallback. Pinned x86_64 musl matched the [frozen field corpus](../tests/display-fields-contract.md) and 26,100 stock field labels with external full ICU data. The [region, calendar, script and currency corpus](../tests/display-region-calendar-contract.md) records stock and small-ICU compatibility separately. Commit `58b525a` matched 624 option rows and 6,708 values against each frozen baseline, using pinned external full ICU data for the stock comparison. The same archive includes static Temporal zoneinfo, static collation keyword enumeration and tracing without ICU4C UTF-8 decoding. It passed 35/35 smoke checks (32,138,592 bytes compressed; 186,940,093 installed; SHA-256 `d78d19284ea5c09af81d00156c3ffae90c255ce93fcc02166168443834922a72`). Locale resolution and language labels still use ICU4C.
  The next grouped build composes DisplayNames language labels in Rust and moves one-shot Buffer transcoding to Rust while retaining the strict simdutf paths. DisplayNames still uses ICU4C for locale resolution, code canonicalization and resource presence. The language corpus matched both shipped small ICU and stock with pinned external ICU data; the [transcode corpus](../tests/transcode-contract.md) matched stock and shipped small ICU. Bundled ICU4C break rules and dictionaries are no longer needed by Node's Rust-backed Segmenter and are omitted. Pinned x86_64 musl passed 37/37 archive smoke checks (31,638,796 bytes compressed; 182,327,997 installed). This does not remove the ICU4C link dependency, the legacy V8 break-iterator implementation or the streaming TextDecoder converter.
  I5 closed at this state on 2026-12-13. NumberFormat keeps its ICU4C formatter beside the Rust formatter for constructor validation, locale resolution and out-of-range inputs, so the measured retention of about 2.4 KiB per formatter stays.
- **I6. Dropped (owner, 2026-12-13).** ICU4C removal, symbol closure and the external ICU data decision serve no Manganese consumer.
- **I7. Dropped as an ICU step.** The landed capabilities ship through the normal release and consumer-pin process.

Prototype state: `feat/icu4x-adapter` (`01d7481`) has UTF-16 grapheme, word and sentence segmenters, binary-search `containing()` and a C++ break-iterator adapter. Its FFI exposes only graphemes and neither integrated Node executable has linked.

## OpenSSL-free campaign

**Parked by the owner on 2026-12-16.** The [original plan and acceptance gates](https://github.com/laputa-systems/node-build/blob/4340838e58ae4d1f76f79963e42d82f147a6b84b/docs/roadmap.md#openssl-free-campaign) are historical. A new owner decision must identify the fleet consumer, the problem it encounters and the scope to reopen. Improvements that belong in Graviola or Rustls can proceed independently in their owning repositories.
