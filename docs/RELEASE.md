# Release pipeline

Prereleases tagged `release-<commit sha>`, assembled from qualified archives only. The
workflow `.github/workflows/release.yml` runs only on `workflow_dispatch`. It follows the
build-repository contract in `stuff/docs/build-repos.md`.

## Assets

Each supported triple produces:

- `node-<version>-<triple>.tar.xz`, extracting to `node/`.
- `node-<version>-<triple>.manifest.json` with `schema_version` (1), `product`, `version`,
  `target`, `source_revision`, `sources_lock_sha256`, the archive name, size and SHA-256,
  and the build receipt (source, toolchain, recipe), hardening report, and qualification
  record.

`SHA256SUMS` covers every other asset, sorted by file name. Local builds write the archive to
`dist/<triple>/` with the same name; `build.py assemble` copies the archives, writes the
manifests and `SHA256SUMS` into `dist/release/`, and refuses dirty checkouts, unqualified
archives, receipts missing or mismatching the current source lock, and an existing
`dist/release/`. Older unbound receipts require a rebuild. The build checks that the
source lock remains unchanged before writing its receipt. An extracted source tree
without a matching archive digest requires a clean build, even if the version
is unchanged. Packaging binds its record to the build receipt and archive bytes.
Packaging checks that the installed binary matches the digest in its build receipt.
Assembly checks the receipt and archive digests before staging assets. It
verifies the copied archive against the qualified digest in a private staging
directory. A completed directory is renamed into place once, and a failed
attempt leaves no release output. A release build must also
record the unchanged clean Git revision that assembly will use. Local builds
from dirty trees or without Git can still run and produce development packages.

## Jobs

`preflight` rejects any ref other than the default branch. `controller-test` runs
`make controller-test`. `build` runs `make doctor build verify TARGET=<triple>` per target:
`aarch64-apple-darwin` on the `xcode-27` runner, `x86_64-unknown-linux-musl` on
`ubuntu-26.04`, and `aarch64-unknown-linux-musl` on `ubuntu-26.04-arm` (native arm64,
not emulated); each musl target builds in a digest-pinned Alpine container for its
architecture (the digests and `apk` pins follow the fleet `musl-toolchain.toml`
policy; `doctor` fails closed if the container toolchain drifts from
`bootstrap.lock.json`). Each build uploads `dist/<triple>` plus the build receipt, package
record, and qualify record, and preserves logs plus qualification evidence when it fails.

`assemble` downloads every triple, runs `build.py assemble`, checks `SHA256SUMS` with
`sha256sum -c`, and uploads `dist/release/`. `smoke` verifies the checksums again and runs
`build.py published-smoke --target <triple>` against the exact assembled bytes (Linux inside
the same Alpine container for the target's architecture). Linux smoke also runs the assembled node executable
in Ubuntu 26.04 with its distribution musl package on the matching architecture. `release` rechecks the ref, refuses an existing
`release-<sha>` tag, creates the tag at `$GITHUB_SHA` through the GitHub API, writes the
notes, and publishes:

```sh
gh release create "$RELEASE_TAG" --repo "$GITHUB_REPOSITORY" --target "$GITHUB_SHA" \
  --prerelease --verify-tag --title "$RELEASE_TAG" \
  --notes-file "$RUNNER_TEMP/release-notes.md" dist/release/*
```

## Installing

`~/usr/dl node-build` installs the latest prerelease for the host triple
(`aarch64-apple-darwin` on Apple Silicon, `x86_64-unknown-linux-musl` on Linux x86_64,
`aarch64-unknown-linux-musl` on Linux arm64) into
`$XDG_DATA_HOME/node-build/<tag>`, verifying `SHA256SUMS` before extraction and symlinking the
result. The per-triple manifest carries the archive hash.

Archives include `licenses/crypto/README.txt` and the referenced license and attribution files. The record covers the target-specific Rust normal/build dependency closure recorded when the shim was built, identifies locally modified upstream packages, and includes the Node-vendored LIEF notices including the mbedTLS exception and the OpenSSL object-table source license. Packaging verifies the cached source archives and rejects a missing or changed notice or a receipt without the closure. Qualification checks the extracted archive's notice files against those verified inputs. Rebuild older receipts before packaging. This record covers the inputs of the current build; it does not complete the campaign's remaining license review.
