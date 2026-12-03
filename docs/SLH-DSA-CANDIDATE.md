# SLH-DSA foundation review

This isolated candidate pins `slh-dsa` 0.2.0 and applies the patch derived from
[the owned fork at 51413d41f980f02a8d907bfd18df2bad2018fc78](https://github.com/laputa-systems/signatures/commit/51413d41f980f02a8d907bfd18df2bad2018fc78).
The patched crate source matches that commit. The Node APIs do not use this
candidate yet. Do not promote it as SLH-DSA support. The non-applied draft
[Node patch](../drafts/slh-dsa/0219-owned-slh-classic.patch) records the separate
integration work. It covers representative truncated-DER diagnostics but still
has a provider-fallback question and has not passed the review and stack gates
below.

The C interface keeps keys in opaque handles. It uses caller-provided buffers
for signatures and encodings and returns allocation or entropy failure. Private
key storage and temporary seed buffers use zeroization. The producer's in-place
signing and verification avoid constructing a complete signature on the stack.
Independent review of the producer at the fork commit found no must-fix issue.
The new shim and its C callers still require independent review.

## Verification

The candidate was checked with the pinned toolchain and sealed patched vendor
source. `make lint` passed, and `sh bootstrap/buildlib-run -- -m unittest
tests.test_crypto_shim` passed 48 tests. The following commands build the
private archive and test all twelve variants against the sealed vendor source:

```sh
sh bootstrap/buildlib-run -- -c 'from pathlib import Path; from buildsys.crypto_shim import build_archive; p, c = build_archive(Path.cwd(), "aarch64-apple-darwin"); print(p, len(c))'
sh bootstrap/buildlib-run -- -c 'from pathlib import Path; import subprocess; from buildsys.crypto_shim import _cargo_env, _source_replacement, patch_rustflags, vendor_dir; p=Path.cwd(); env=_cargo_env(p); env["CARGO_NET_OFFLINE"]="true"; env["CARGO_ENCODED_RUSTFLAGS"]="\x1f".join(patch_rustflags(p)); subprocess.run(["cargo", "test", "--manifest-path", str(p/"rust/Cargo.toml"), "--offline", "--frozen", *_source_replacement(vendor_dir(p)), "--release", "slh_dsa::tests"], env=env, check=True)'
```

The archive build reported 98 dependencies. The test covers generation, raw
and DER import and export, public-only copies, contextual signing, verification,
rejection of changed signatures and inconsistent public keys, and simulated
handle-allocation and entropy failures. A separate
private prototype checked all twelve variants against the pinned Node 26.14.0
reference for key encodings and contextual signatures in both directions. That
prototype does not qualify the Node integration or replace a committed Node API
regression suite.

## Resource and release limits

The pinned nightly's optimized AArch64 musl object stack metadata reported
individual frames of 4,912 bytes for `ht_sign_into`, 7,072 bytes for
`xmss_pk_from_bytes`, 800 bytes for recursive `fors_node`, and 1,120 bytes for
recursive `xmss_node`. The respective recursion depths are at most 14 and 9.
These frame measurements are not aggregate stack bounds. They do not establish
that a Node Worker with the 192 KiB minimum stack can safely run the shim.

Before promotion, complete aggregate stack accounting for all supported
architectures and the linked Node call chains. Independently review the shim,
the resource bounds, entropy failures, key cleanup, and Node routing. Exercise
all twelve variants through normal synchronous, asynchronous, and Worker APIs
only after those paths have a proven safe stack bound. Complete stock
compatibility tests, including malformed keys, error ordering, structured clone,
X.509 operations, encrypted encodings, and provider routing. Qualify performance
and all three release targets. The current candidate has not passed those gates.
