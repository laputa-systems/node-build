# Compatibility

## Included and working (proven by the loopback smoke suite)

CJS and ESM; `node:test`; workers; child processes; streams; filesystem and
async I/O; DNS/TCP loopback; HTTP and HTTPS clients and servers on loopback;
TLS with configured-trust acceptance and untrusted-certificate rejection;
WebCrypto and `node:crypto`; zlib and brotli; `fetch`; `Intl` for the
bundled small-ICU locales, including `Intl.Segmenter` grapheme and word
segmentation; inspector over loopback; and N-API addons
compiled against the shipped headers. The suite does not prove HTTP/2,
built-in SQLite, or JIT and snapshot behavior.

## Deliberate differences from upstream defaults

- **Small ICU** (`--with-intl=small-icu`; upstream default is full-icu).
  `en-US` formatting and weekday names verified; applications needing the
  full locale set must load data through Node's supported mechanisms.
  The bundled ICU4C data omits the break rules and dictionaries. Node's
  `Intl.Segmenter` uses static ICU4X data for graphemes, words, and
  sentences; the `intl-segmenter-contract` check verifies boundaries
  and locale resolution.
- **TextDecoder encodings.** UTF-8, UTF-16LE/BE, and the WHATWG single-byte
  encodings remain supported. East Asian multibyte encodings such as Shift_JIS,
  GB18030, and ISO-2022-JP are unsupported, even when external ICU data is loaded.
- **Default time zone.** Date offsets and Temporal use the embedded time-zone
  database. `TZ` accepts embedded zone names and ISO-style fixed offsets
  (optionally prefixed by `GMT`); these are not POSIX rules with reversed signs.
  If `TZ` is absent, a recognizable `/etc/localtime` symlink supplies the zone.
  Unknown names, unsupported rules and unidentified host zones fall back to UTC.
  Temporal may report a different primary alias from ICU4C, for example
  `Asia/Kathmandu` instead of `Asia/Katmandu`.
- **No npm/npx/Corepack** (`--without-npm`). Use bun, pnpm, or another
  external package manager.
- **Deployment floor 26.0** (upstream supports 13.5+). Older macOS versions
  are unsupported and untested, never partially claimed.

## Runtime requirements

macOS 26+ on arm64; Linux x86_64 or arm64 with musl 1.2.6 or later. The macOS binary links
only system libraries (`/usr/lib/`, `/System/Library/`); the Linux binary
needs only the musl libc shared library. The Linux product gate rejects other
dynamic dependencies for `bin/node`.

## SQLite consumer gate for static Linux

The [extensions research passage index](https://github.com/joshuarli/extensions/blob/3f3d6b466ec65cbdea7a9294866e0afdb93d8d3c/research-core/src/store/source-index.ts)
uses `node:sqlite` and FTS5. That campaign's reviewed runtime was Node 24.22.3.
The [published owned Node 26.14.0 Linux artifacts](https://github.com/laputa-systems/node-build/releases/tag/release-e82f968ba3a93a6979a9099b9448ced6dc10cc81)
have a separate dynamic x86-64 baseline. SQLite 3.54.1 created the fixture index,
matched its passage after a read-only reopen, and returned the same passage
in a fresh process after moving the packet on the same host. The fixture uses
the consumer's FTS5 table shape, integrity check, and a source-filtered ranked query.
It covers the storage operation. Full extensions CLI and MCP acceptance
remains on the reviewed runtime.

| Linux target | Archive SHA-256 | `bin/node` SHA-256 | Runtime evidence |
| --- | --- | --- | --- |
| x86-64 | `c05f4617182ab56c699da60e8c633d75427ab73fe9f1c2ad7c1b0a06f05c8537` | `61c3718b2f40c949efac09779353490312a0ea977f53eb9d098aec1f219514df` | Dynamic SQLite replay passed |
| ARM64 | `808cd0c86b101c4254fb1859a2d1222f1ad5a9b406e80cc49e68a7a5e764731a` | `4feb96b57eef38b274eadc47b2ebeb09c0224f76eafb03f2ed658d96c82c2ca7` | Checksums only |

The x86-64 ELF declares `/lib/ld-musl-x86_64.so.1` and `libc.musl-x86_64.so.1`.
The native Cloud replay used musl 1.2.6-r2 from the pinned Alpine amd64
base manifest `sha256:d56c381f961d307a21b3ca004cf1e3910f106644aefb1f43e654c8a56c4fd395`,
with loader SHA-256 `38d022ce7425ff105ccfb53598f606e6e5f5f0a34bfbc793d65e6f34c9d72806`.

On each native Linux architecture, qualify the final static executable
from the packaged archive. Verify the expected ELF machine, absence of
`PT_INTERP` and `DT_NEEDED`, and digest-linked musl build provenance.
Then run the following in a loader-free runtime using the verified executable
at `NODE`:

```sh
mkdir -p .work
scratch=$(mktemp -d .work/sqlite-packet.XXXXXX)
fixture=tests/fixtures/smoke/sqlite-packet.mjs
"$NODE" "$fixture" create "$scratch/packet"
"$NODE" "$fixture" query "$scratch/packet"
mv "$scratch/packet" "$scratch/moved-packet"
"$NODE" "$fixture" query "$scratch/moved-packet"
```

The same candidate must independently pass the existing, unchanged
native N-API compile-and-load smoke and the full normal producer gate
on both architectures. Record each result against its exact archive.

## Unsupported

Intel macOS, macOS below 26, Linux without musl, static
`--fully-static` distributions, and any OpenSSL replacement backend.
