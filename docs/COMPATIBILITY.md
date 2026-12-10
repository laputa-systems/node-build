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

## Unsupported

Intel macOS, macOS below 26, Linux without musl, static
`--fully-static` distributions, and any OpenSSL replacement backend.
