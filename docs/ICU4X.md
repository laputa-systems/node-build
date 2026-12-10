# ICU4X producer

The producer uses ICU4X 2.3.0 rules, Unicode 17.0.0 character properties,
and the dictionary data from the ICU 78.3 export ZIP. V8 still owns locale
resolution. The Node build statically links the archive from the V8 build
graph for Node and its snapshot tools. All three granularities use
Rust-produced UTF-16 boundaries shared by independent iterators and
`containing()`. Word boundaries carry the preceding segment's word-like status.
Qualification requires the frozen stock segmentation and iterator results with
the shipped small-ICU locale resolutions. That corpus does not establish full
dictionary parity: stock splits `ひらがな` into four segments, while ICU4X
returns `["ひらが","な"]`. The Rust path also does not implement stock's POSIX
word tailoring. `String.prototype.normalize` uses the same static archive for
all four normalization forms. Normalization preserves unpaired UTF-16
surrogates as boundaries between well-formed runs. The four JavaScript string
casing methods keep V8's ASCII and Latin-1 fast paths and use ICU4X for
Unicode and locale-specific casing. Greek locale uppercasing uses a Rust
tailoring with ICU 78.3's Greek letter table and ICU4X case properties to
preserve stock behavior for combining marks. Locale-list handling remains in
V8. V8's identifier, whitespace, uppercase and letter predicates and Node's
terminal width use ICU4X property data. For RegExp, the producer generates
legacy and Unicode case-equivalence tables from the UCD and property escape
tables from the UCD and ICU4X export. V8 compiles the tables into its RegExp
engine; no ICU4C calls are needed for either path. Collator construction and
comparison use ICU4X with the locked ICU export's Unihan root and search
tailorings. `String.prototype.localeCompare` uses the same adapter, including
the cached collator for calls without options. V8 retains its ASCII fast path.
Lone surrogates retain their own weights instead of being replaced by U+FFFD.
V8 resolves locales with static service inventories and ICU4X likely
subtags. Collation keyword lists come from the locked ICU export, with
the previously shipped small-ICU profile determining which keywords are
available. External data cannot change that profile. `Intl.ListFormat` uses ICU4X list
patterns and fallback data from locked CLDR 48.0.0. The locale inventory is
frozen from stock Node 26.14.0: it records supported lookup results for ICU's
locale enumeration (including legacy aliases), canonical forms and forms
without a script. Its parts reference the
original V8 strings by position, preserving repeated elements and lone
surrogates. Generation uses ICU 78.3's contextual conjunction spelling for
Hebrew and its contextual disjunction condition for Spanish.
`Intl.PluralRules` uses locked CLDR cardinal, ordinal and range data for
category selection and derives rounded operands in Rust, including for
range endpoints. Missing category pairs resolve to `other`, as in stock Node.
See the [frozen PluralRules contract](../tests/plural-rules-contract.md).
`Intl.RelativeTimeFormat` uses locked CLDR relative-time patterns and ICU4X
decimal digits, separators, and grouping. Rust supplies the rounded number
and plural operands and selects and interpolates relative-time patterns. The
[frozen RelativeTimeFormat contract](../tests/relative-time-contract.md)
checks both strings and parts.
`Intl.NumberFormat` uses locked CLDR currency fraction digits for standard
notation. The table preserves stock Node 26.14.0's two digits for the Serbian
dinar (the CLDR JSON specifies zero). The
[frozen currency precision contract](../tests/number-format-contract.md)
covers all three-letter codes. Rust renders localized numbers and ranges
with ICU4X and locked CLDR currency, unit and compact patterns.
NumberFormat, PluralRules, RelativeTimeFormat and DurationFormat use
Rust decimal rounding, with V8 selecting the precision options.
The [decimal rounding corpus](../tests/decimal-rounding-contract.md)
covers the four Intl callers.
`Intl.DurationFormat` composes unit lists with the same ICU4X formatter as
`Intl.ListFormat`, retaining the original number parts and digital-time
separators. It shares the Rust number and unit renderers. The
[DurationFormat corpus](../tests/duration-format-contract.md) records stock
and published small-ICU behavior separately. Raw V8's legacy break iterator
uses static ICU4X boundaries; Node still does not expose it.

`Intl.DateTimeFormat` selects patterns using the locked CLDR data and renders
calendars, parts, ranges and zone names with ICU4X. Its offsets and ordinary
Date's offsets use the embedded zoneinfo database. See the
[migration notes](ICU-MIGRATION.md) for range and other compatibility differences.

`Intl.DisplayNames` looks up `dateTimeField` labels in a Rust table generated
from locked CLDR date fields, default content, likely subtags and parent
locales. Narrow fields fall back to short, then long, after locale
inheritance. Region, calendar, script and currency labels also come from static Rust tables
generated from locked CLDR, with locale inheritance, legacy aliases and
short-to-long fallback. V8 keeps code validation and the choice of whether
to return an unknown code or `undefined`; there is no ICU4C label fallback
for these types. The frozen shipped profile returns only codes or
`undefined` for region, calendar and script,
and uses English currency names. Language names use static language, variant
and display-pattern tables, with compound names for dialect display and code
fallback when the shipped profile did not have a language bundle.
See the [date-time field corpus](../tests/display-fields-contract.md)
and the [region, calendar, script and currency corpus](../tests/display-region-calendar-contract.md).
The [language corpus](../tests/display-language-contract.cjs) records resolved
options and labels separately for stock and shipped small ICU.
The CLDR tables are not an exact reproduction of every stock full-ICU
language bundle. For example, CLDR includes Polytonic Greek labels where
stock ICU falls back to modern Greek (`en` in `el-polyton`).

`Buffer.transcode` uses static Rust for substitution and retains the simdutf
paths for strict UTF-8/UTF-16LE conversion. Its [byte and error contract](../tests/transcode-contract.md)
matches stock Node and shipped small ICU. TextDecoder uses Rust for streaming
UTF-16, and retains UTF-8 and the WHATWG single-byte encodings. External ICU
data loading and the extra multibyte encodings it previously enabled are removed.

Install the Rust channel in `bootstrap.lock.json` and its standard library
for the requested target. Put `rustup`, `kache` (with its companion
`kache-engine`), and the target's native toolchain on `PATH`. On Linux the
build uses `mold` to link Node and its snapshot tools. It keeps the dynamic
symbol table but omits debug sections and the regular symbol table to meet
the compressed size budget. The release workflow provisions these tools
before building. `make build` fetches the locked inputs and builds the Node
product; `make verify` checks the packaged binary against the frozen Segmenter
and the normalization, casing, scalar Unicode property, RegExp and
[collation](../tests/collation-contract.md) corpora, plus the frozen stock
Node 26.14.0 [list formatting corpus](../tests/list-format-contract.cjs).
To build just the archive, run:

```sh
target=x86_64-unknown-linux-musl
sh bootstrap/buildlib-run -- build.py fetch --icu4x --target "$target"
sh bootstrap/buildlib-run -- build.py icu4x-archive --target "$target" --jobs 4
```

On a glibc development host without the sealed runner's musl loader, use
`uv run --frozen python` in place of `sh bootstrap/buildlib-run --` in the
commands on this page. The C++ witness still runs in Alpine.

The fetch step verifies the UCD, ICU export and CLDR ZIPs against `sources.lock.json` and every
registry crate against `rust/icu4x/Cargo.lock`. The archive step verifies those
files again, builds a temporary vendor tree, and runs Cargo frozen and offline
with an empty Cargo home. The generator uses the trie builder's bundled Wasm
backend and emits segmentation rules, locale tailoring, dictionaries and
normalization tables (NFC, NFD, NFKC and NFKD), plus Unicode case-mapping and
scalar property data.
The archive and baked sources are
published under `build/<target>/icu4x/`. To check reproducibility independent of
compiler cache hits, run the archive command twice with `KACHE_DISABLED=1` and
compare SHA-256 sums of the archive and baked source files.

## Static-link witness

On the host, prepare the two corpora from the verified UCD ZIP and the frozen
small-ICU reference:

```sh
mkdir -p .work/icu4x-witness
unzip -p build/cache/icu4x/ucd-2066d1909b2ea93916ce092da1c0ee4808ea3ef8407c94b4f14f5b7eb263d28e.zip \
  auxiliary/GraphemeBreakTest.txt > .work/icu4x-witness/unicode.txt
sh bootstrap/buildlib-run -- tests/icu4x_reference.py > .work/icu4x-witness/i1.txt
```

In pinned amd64 Alpine
(`alpine@sha256:d56c381f961d307a21b3ca004cf1e3910f106644aefb1f43e654c8a56c4fd395`),
install `build-base=0.5-r4` using the release workflow's package mirror and
put the musl build of mold on `PATH`. With the checkout mounted and as the
working directory, compile, link and run:

```sh
g++ -std=c++17 -O2 -Wall -Wextra -Werror -fuse-ld=mold -I rust/icu4x \
  tests/icu4x-witness.cc build/x86_64-unknown-linux-musl/icu4x/libnode_icu4x.a \
  -o .work/icu4x-witness/witness
readelf -dW .work/icu4x-witness/witness
.work/icu4x-witness/witness .work/icu4x-witness/unicode.txt
.work/icu4x-witness/witness .work/icu4x-witness/i1.txt
```

The witness should report 766 Unicode cases and 10 reference cases. The
dynamic dependency list should contain only the Alpine C/C++ runtime
libraries, not ICU or a Rust shared library.
