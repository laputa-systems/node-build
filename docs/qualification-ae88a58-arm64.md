# ARM64 qualification at staging ae88a58

Qualification run on 2026-12-15 on sentry (macOS arm64, 18 cores). Staging is
`product/x25519-engine-integration` at `ae88a583d0c8efd04828a3b9bdb7153fc7f62d36`.
Both native ARM64 targets passed build, package, smoke, budgets, `make test`, `node-suite`, and
`openssl-census`. Raw logs stayed under `.work/qual/` in the qualification worktree.

## Environment

- macOS: Xcode 27.2, SDK 27.2, clang 21.0.0, Rust `nightly-2026-11-09`.
- Linux: pinned arm64 Alpine image
  `alpine@sha256:260479a1cfaf304c4c20da7f8405d3ce313513dcd534bb743257bdd2fe0f3e2d`
  (Alpine 3.24.2), release workflow apk pins installed from the signed stuff Alpine repository
  (`stuff-078fd572.rsa.pub`, SHA-256
  `720a05ea4b6dbac75d19bb8fd9540e5083a429f0023aeb2bb08f19f97a1eb8dd`), and Rust
  `nightly-2026-11-09` (`rustc 1.102.0-nightly (5b7b37aef 2026-11-08)`) through
  `bootstrap/musl-rust`. The checkout was cloned into the container filesystem from a git bundle;
  the host worktree was mounted read-only only as the source of that bundle and output records.
- Stock references: macOS `node26-reference/node/bin/node` (v26.14.0, darwin arm64, OpenSSL 3.5.9,
  SHA-256 `240e2f64c5d44d621eaab8bd59b1b2a1d4df391aecb11d6f18a22a45d6a0c062`); Linux arm64 stock
  archive `arm64-stock-1be24/node-26.14.0-aarch64-unknown-linux-musl.tar.xz` (SHA-256
  `7dabb1fd4e6e72849a8bfc2cb4c5731933b57a5d20cad9fa0eea0e12a5283dd3`; `bin/node` SHA-256
  `002b7cacc253864928e8af3426fa04292fff24226ea06ba7a42ce526eab95628`, v26.14.0, linux arm64,
  OpenSSL 3.5.9).

## Results

| Gate | aarch64-apple-darwin | aarch64-unknown-linux-musl |
| --- | --- | --- |
| `make doctor build verify` | exit 0 | exit 0 |
| Archive SHA-256 | `715efae49ed9adb37d9739dfa548b9f23693bb020fd648da3f7a4e8608315a5a` | `cb76bc8e259b1108cf391c74e7de96095096c2ed4870cc70a5281e0fa2500092` |
| Archive bytes / ceiling | 23,104,384 / 26,000,000 | 29,889,928 / 31,000,000 |
| Installed payload bytes / ceiling | 184,780,861 / 207,000,000 | 195,111,301 / 206,000,000 |
| `out/Release/node` SHA-256 | `ddc7767e26445dbc165fd8573280f4ccc7b6fa90771db5864f9c54c595cec2d2` | `ef5cd9847eb54f00c1b71e61c662b1e2f2db96d46e58ccab09a46008ba78a450` |
| Packaged `bin/node` SHA-256 | `ddc7767e26445dbc165fd8573280f4ccc7b6fa90771db5864f9c54c595cec2d2` | `ef5cd9847eb54f00c1b71e61c662b1e2f2db96d46e58ccab09a46008ba78a450` |
| Smoke | 19/19 (crypto divert 96 successful, 164 refused) | 19/19 (crypto divert 96 successful, 164 refused) |
| Product checks / relocation | 23/23 / 4/4 | 18/18 / 4/4 |
| `make test` | exit 0, 486 tests, 479 passed, 7 skipped | exit 0, 486 tests, 474 passed, 12 skipped |
| `node-suite` | exit 0, 928 cases, 368 raw failures, `[]` | exit 0, 928 cases, 368 raw failures, `[]` |
| `openssl-census` | exit 0, 393 symbols, `[]` | exit 0, 392 symbols, `[]` |

The macOS `make test` run set `NODE_SOURCE`, `NODE_BUILD_TEST_BINARY`, `NODE_REFERENCE`,
`NODE_TEST_PBE_SOURCE`, and `NODE_TEST_PBE_SHIM` (from the build receipt). That enabled
`test_node_tls_context_identity` and `test_node_pbe_failures`; both passed. Its seven skips need
a previous or frozen product binary, an upstream fixture directory, frozen TAP, or separately
integrated webpki v1 leaf admission. The Linux skips are those seven plus the five macOS-only
tests (`test_node_tls_context_identity`, `test_node_pbe_failures`,
`test_node_prime_owned.test_entropy_failure_is_reported`,
`test_node_random_native.test_startup_rejects_unavailable_entropy`, and
`test_node_mlkem_import_native.test_generation_surfaces_entropy_failure`).

## Suite comparison and baselines

Both targets produced the same 368 raw failures. Six are the reviewed retirements proved by
`node-suite` on each target: DSA async keygen, DH classic keygen, AES-KW short input, TLS
finished, TLS key engine, and TLS client-certificate engine. The other 362 are the entries of the
committed `baselines/node-suite-x86_64-unknown-linux-musl.json`; no new failure appeared.

- macOS raw failures fell from 377 in frozen `cfc3d5756c9` to 368: nine recovered and zero new.
  The recoveries are the five FIPS-mode-off tests (`test-crypto-ecb`,
  `test-crypto-key-objects-ec-jwk-private`, `test-crypto-stream`,
  `test-https-selfsigned-no-keycertsign-no-crash`, `test-webcrypto-rsa-exponent-length`) and four
  TLS tests (`test-https-agent-tls-policy-reuse`,
  `test-tls-client-allow-partial-trust-chain`, `test-tls-empty-sni-context`,
  `test-tls-reinitialize-listeners`). Frozen `cfc3` had 331 failures outside its 54-entry baseline;
  reassessment proved six of those as retirements and left 325 unresolved.
- Linux ARM64 raw failures fell from 373 at `27c8924f31b` to 368: five recovered and zero new. The
  five recoveries are the FIPS-mode-off tests above.

`baselines/node-suite-aarch64-unknown-linux-musl.json` was created and
`baselines/node-suite-aarch64-apple-darwin.json` was updated to carry the same 362 entries with
the tags copied verbatim from `baselines/node-suite-x86_64-unknown-linux-musl.json` (260 tagged
`retire`). No new failure was added to either baseline, and the six reviewed retirements stay
outside it so `node-suite` keeps proving them. The macOS update drops eight entries from the
54-entry foundation baseline that pass at staging. The 277 signature-assigned tags already
recorded in the x86_64 baseline still need owner review before they count as a reviewed red list.

`baselines/openssl-census-aarch64-apple-darwin.json` was lowered from 631 to the 393 observed
symbols, and `baselines/openssl-census-aarch64-unknown-linux-musl.json` was created with the 392
observed symbols. Neither adds a symbol against the previous baseline or its `27c8924f31b`
predecessor (415 macOS, 414 Linux ARM64); both removed the same 22 symbols recorded there:
16 BIO adapter symbols, `BN_lshift`, `BN_sub`, `BN_secure_new`, `X509_digest`, `OPENSSL_cleanse`,
and `CRYPTO_realloc`. The Linux ARM64 list equals the x86_64 musl baseline; macOS adds
`X509_cmp_current_time`.

OpenSSL is still linked: the census is 393 symbols on macOS and 392 on Linux ARM64. U1's zero
census and `nm` audit, and the remaining release gates, stay open.

## Reproduction

macOS, from the repository root:

```sh
git fetch origin +refs/heads/product/x25519-engine-integration:refs/remotes/origin/product/x25519-engine-integration
git worktree add .work/wt/qual-arm64 -b qual/staging-ae88a58-arm64 ae88a583d0c8efd04828a3b9bdb7153fc7f62d36
cd .work/wt/qual-arm64
export TMPDIR="$PWD/.work/tmp"
make doctor build verify TARGET=aarch64-apple-darwin JOBS=12
export NODE_SOURCE="$PWD/build/src/node-v26.14.0"
export NODE_REFERENCE="$HOME/Library/Application Support/node-build-vacation/2026-12-03/private/global-tmp/node26-reference/node/bin/node"
export NODE_BUILD_TEST_BINARY="$NODE_SOURCE/out/Release/node"
export NODE_TEST_PBE_SOURCE="$NODE_SOURCE"
export NODE_TEST_PBE_SHIM="$(jaq -er .crypto_shim.archive build/aarch64-apple-darwin/build-receipt.json)"
make test
sh bootstrap/buildlib-run -- build.py node-suite --target aarch64-apple-darwin
sh bootstrap/buildlib-run -- build.py openssl-census --target aarch64-apple-darwin
```

Linux ARM64, in a container built from that checkout:

```sh
git bundle create .work/qual/linux-src.bundle qual/staging-ae88a58-arm64
docker run -d --name qual-arm64-linux --platform linux/arm64 \
  -v "$PWD/.work/qual:/out" -v "$PWD:/host:ro" -w /root \
  alpine@sha256:260479a1cfaf304c4c20da7f8405d3ce313513dcd534bb743257bdd2fe0f3e2d sleep 86400
docker exec qual-arm64-linux sh -euc '
  wget -qO /etc/apk/keys/stuff-078fd572.rsa.pub https://mirror.17166969.xyz/current/alpine/keys/stuff-078fd572.rsa.pub
  printf "%s  %s\n" 720a05ea4b6dbac75d19bb8fd9540e5083a429f0023aeb2bb08f19f97a1eb8dd /etc/apk/keys/stuff-078fd572.rsa.pub | sha256sum -c -
  apk add --no-cache \
    --repository=https://mirror.17166969.xyz/current/alpine/v3.24/main \
    --repository=https://mirror.17166969.xyz/current/alpine/v3.24/community \
    curl=8.23.0-r0 python3=3.14.10-r2 build-base=0.5-r4 clang22=22.1.3-r2 \
    linux-headers=7.0.0-r1 perl=5.42.3-r0 pkgconf=2.5.1-r0 git=2.54.1-r0
  git clone /out/linux-src.bundle /work && cd /work && git checkout qual/staging-ae88a58-arm64
  git config --global --add safe.directory /work
  mkdir -p /work/.work/tmp /work/.work/qual
  export TMPDIR=/work/.work/tmp RUSTUP_HOME=/root/.rustup CARGO_HOME=/root/.cargo
  sh bootstrap/musl-rust
  export PATH="$CARGO_HOME/bin:$PATH"
  timeout 7200 make doctor build verify TARGET=aarch64-unknown-linux-musl JOBS=10
  export NODE_SOURCE=/work/build/src/node-v26.14.0
  export NODE_BUILD_TEST_BINARY="$NODE_SOURCE/out/Release/node"
  export NODE_REFERENCE=/root/node26-reference/node/bin/node
  timeout 1800 make test
  sh bootstrap/buildlib-run -- build.py node-suite --target aarch64-unknown-linux-musl
  sh bootstrap/buildlib-run -- build.py openssl-census --target aarch64-unknown-linux-musl
'
```

The stock Linux reference archive was extracted to `/root/node26-reference` before the gates.
Raw node-suite output and logs are under `.work/qual/` in the qualification worktree.

## Integration addendum 2026-12-15

Requalified on sentry (macOS arm64) at integrated head
`6035093c97bfaa6d7b9dbea08a76ba202f9ec4c0`, which merges
`product/tls-native-context-exposure` at `9225e27f119` (`0660ad78`) and
`product/spki-owned-digest-cleanup` at `394c2d158fd` (`12ee10d8`) onto staging
`c3bd4488d60cb6cc42ebf27076d34b328d61d419`. The merged SPKI patch was renumbered from `0240` to
`0243-owned-spki-sha256.patch` because staging already uses `0240` for the DH incompatible key-type
patch. Branch checks passed: the macOS native addon and rustls tests (42 tests), the legacy
`CertVerifyCallback` check (blocked intermediate and leaf both returned `CERT_REVOKED` 23; the
allowed chain completed with `ok`), the blocklist matrix, and the sealed archive.

| Gate | aarch64-apple-darwin | aarch64-unknown-linux-musl |
| --- | --- | --- |
| `make doctor build verify` | exit 0 | exit 0 |
| Archive SHA-256 | `24bb61c641747597165fe270a82c81aa6ea92700d35f4b55436493758ca0cbb1` | `fed055355cdce14fac4a312ef5effb31afeb6130012d9ef88e5c3056164321ed` |
| Archive bytes / ceiling | 23,096,320 / 26,000,000 | 29,885,216 / 31,000,000 |
| Installed payload bytes / ceiling | 184,786,909 / 207,000,000 | 195,110,813 / 206,000,000 |
| `out/Release/node` SHA-256 | `680770501244ba7c3918f2fc902a3809d61efcd633ebcc4cb5e83304b57e2488` | `653636f07dccbbb347d36f30fe6a7ee42015ab2fb9e66c3562a63d53ddde3fde` |
| Packaged `bin/node` SHA-256 | `680770501244ba7c3918f2fc902a3809d61efcd633ebcc4cb5e83304b57e2488` | `653636f07dccbbb347d36f30fe6a7ee42015ab2fb9e66c3562a63d53ddde3fde` |
| Smoke | 19/19 (crypto divert 96 successful, 164 refused) | 19/19 (crypto divert 96 successful, 164 refused) |
| Product checks / relocation | 23/23 / 4/4 | 18/18 / 4/4 |
| `make test` | exit 0, 488 tests, 481 passed, 7 skipped | exit 0, 488 tests, 475 passed, 13 skipped |
| `node-suite` | exit 0, 928 cases, 368 raw failures, `[]` | exit 0, 928 cases, 368 raw failures, `[]` |
| `openssl-census` | exit 0, 388 symbols, `[]` | exit 0, 387 symbols, `[]` |

Linux ARM64 ran in the same pinned Alpine arm64 container and toolchain with the same stock
reference; macOS ran natively with the same pinned toolchain and stock reference described above.
Both runs used `JOBS=10`. `node-suite` proved the same six reviewed retirements and had zero new
failures and zero baseline recoveries; the remaining 362 raw failures are the existing entries.
Both `openssl-census` runs removed five symbols from their baselines (`EVP_Digest`, `EVP_md5`,
`EVP_sha256`, `EVP_sha384`, `EVP_sha512`), lowering `baselines/openssl-census-aarch64-apple-darwin.json`
from 393 to 388 and `baselines/openssl-census-aarch64-unknown-linux-musl.json` from 392 to 387.
OpenSSL is still linked. Raw logs and the Linux archive records are under `.work/qual/` in the
staging-int worktree.

## x86_64 musl qualification at integrated staging fc9325b3

Qualification run on 2026-12-16 on threadripper (Alpine x86_64). Staging is
`fc9325b3c069cc0ebf9fdebe5af80b56f9a2829c`. A fresh container from the pinned amd64
Alpine image `alpine@sha256:d56c381f961d307a21b3ca004cf1e3910f106644aefb1f43e654c8a56c4fd395`
(Alpine 3.24.2) held only the release workflow apk pins from the signed stuff Alpine
repository (`stuff-078fd572.rsa.pub`, SHA-256
`720a05ea4b6dbac75d19bb8fd9540e5083a429f0023aeb2bb08f19f97a1eb8dd`) and Rust
`nightly-2026-11-09` through `bootstrap/musl-rust`, with no `openssl` CLI and no
`llvm-libunwind-dev`. Builds ran with `JOBS=16` under
`flock /tmp/stuff-build-slot-2.lock`. The stock x86_64 `1be24` reference archive
verified as SHA-256 `f8612497b45399fea4ee91b67c84b8681e8378a33c809c4863e7a8d3204e1d67`;
its `bin/node` is SHA-256
`a31a4237072045ed55dde0d61343be6c36f81249aef2a44d9a0ce67a222372ee` (v26.14.0,
Linux x64, OpenSSL 3.5.9).

| Gate | x86_64-unknown-linux-musl |
| --- | --- |
| `make doctor build verify` | exit 0 |
| Archive SHA-256 | `ef9c3c1603c138226fc77d1485902c13659b518b5535c0155f27e6a381a5b9f6` |
| Archive bytes / ceiling | 31,890,892 / 33,000,000 |
| Installed payload bytes / ceiling | 202,155,376 / 210,000,000 |
| `out/Release/node` SHA-256 | `810db732523bfdf794b6c393a5d3562a755618f1e31aa79f18dc3a17beb2f6a0` |
| Packaged `bin/node` SHA-256 | `810db732523bfdf794b6c393a5d3562a755618f1e31aa79f18dc3a17beb2f6a0` |
| Smoke | 19/19 (crypto divert 96 successful, 164 refused) |
| Product checks / relocation | 18/18 / 4/4 |
| `make test` | exit 0, 488 tests, 475 passed, 13 skipped |
| `node-suite` | exit 0, 930 cases, 370 raw failures, `[]` |
| `openssl-census` | exit 0, 387 symbols, `[]` |

The packaged `bin/node` is byte-identical to `out/Release/node`. `make test` ran with
`NODE_SOURCE`, `NODE_BUILD_TEST_BINARY` and `NODE_REFERENCE` set to the stock `1be24`
reference; no skip is for a missing `openssl`. `node-suite` proved the eight reviewed
retirements (DSA async keygen, DH classic keygen, AES-KW short input, TLS finished,
finite-field DH and X448, secp256k1 and finite-field DH keygen, TLS key engine and TLS
client-certificate engine). All 362 committed baseline entries still fail, none
recovered, and no new failure was added. `openssl-census` removed the same five symbols
as the integrated ARM64 runs (`EVP_Digest`, `EVP_md5`, `EVP_sha256`, `EVP_sha384`,
`EVP_sha512`), adding none, lowering
`baselines/openssl-census-x86_64-unknown-linux-musl.json` from 392 to 387. OpenSSL is
still linked. Raw logs and records are under `.work/qual/` in the qualification worktree.
