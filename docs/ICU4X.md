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
V8 still uses ICU4C for shared locale resolution. Collation keyword lists
come from the locked ICU export rather than ICU4C enumeration; a resource
presence check preserves the smaller keyword inventory without external
full ICU data. External data enables the locked inventory; it does not
replace the keyword tables. `Intl.ListFormat` uses ICU4X list
patterns and fallback data from locked CLDR 48.0.0. The locale inventory is
frozen from stock Node 26.14.0: it records supported lookup results for ICU's
locale enumeration (including legacy aliases), canonical forms and forms
without a script. Its parts reference the
original V8 strings by position, preserving repeated elements and lone
surrogates. Generation uses ICU 78.3's contextual conjunction spelling for
Hebrew and its contextual disjunction condition for Spanish. Shared locale
negotiation still uses ICU4C. `Intl.PluralRules` uses locked CLDR cardinal,
ordinal and range data for category selection. V8 still uses the shared ICU4C
locale and number-formatting paths to supply rounded operands, including for
range endpoints. Missing category pairs resolve to `other`, as in stock Node.
See the [frozen PluralRules contract](../tests/plural-rules-contract.md).
`Intl.RelativeTimeFormat` uses locked CLDR relative-time patterns and ICU4X
decimal digits, separators, and grouping. ICU4C still provides locale
negotiation and the rounded number and plural operands, but does not select or
interpolate relative-time patterns. The
[frozen RelativeTimeFormat contract](../tests/relative-time-contract.md)
checks both strings and parts.
`Intl.NumberFormat` uses locked CLDR currency fraction digits for standard
notation. The table preserves stock Node 26.14.0's two digits for the Serbian
dinar (the CLDR JSON specifies zero). The
[frozen currency precision contract](../tests/number-format-contract.md)
covers all three-letter codes.
The Rust number adapter renders decimal, percent, currency and unit styles in
standard, scientific, engineering and compact notation, including ranges and
formatted parts. Locked CLDR data supplies currency symbols and display names,
compact patterns, unit and per-unit patterns, and plural selections. Compound
units not present as CLDR entries compose from their numerator and denominator
patterns. Percent affixes and exponent symbols use locked CLDR data with the
ICU compatibility overrides for Arabic numbering systems. The
[number rendering contract](../tests/number-rendering-contract.md) freezes
stock and shipped small-ICU behavior separately. V8 still uses ICU4C for
constructor option interpretation and locale resolution. Inputs outside the
fixed-decimal magnitude range also retain the ICU4C rendering path.
The target build shares a Rust rounding decision kernel across NumberFormat,
PluralRules, RelativeTimeFormat, and DurationFormat. It classifies discarded
digits, applies the rounding mode, and requests an exact conversion at
ambiguous floating-point boundaries. In NumberFormat's Rust rendering path,
fixed decimals apply carries, padding and nontrivial-increment scaling.
ICU4C still represents decimal quantities for the other callers and for the
inputs that fall back. ICU build-time tools keep their original rounder.
The [decimal rounding corpus](../tests/decimal-rounding-contract.md)
covers the four Intl callers.
`Intl.DurationFormat` composes unit lists with the same ICU4X formatter as
`Intl.ListFormat`, retaining the original number parts and digital-time
separators. It still uses ICU4C for locale resolution, number rendering, and
separator data. The [DurationFormat corpus](../tests/duration-format-contract.md)
records stock and published small-ICU behavior; qualification requires the
latter so pre-existing locale and number differences do not mask regressions. Legacy
`Intl.v8BreakIterator` and other unmigrated Intl features still use ICU4C.

`Intl.DisplayNames` looks up `dateTimeField` labels in a Rust table generated
from locked CLDR date fields, default content, likely subtags and parent
locales. Narrow fields fall back to short, then long, after locale
inheritance. Region, calendar, script and currency labels also come from static Rust tables
generated from locked CLDR, with locale inheritance, legacy aliases and
short-to-long fallback. V8 keeps code validation and the choice of whether
to return an unknown code or `undefined`; there is no ICU4C label fallback
for these types. Resource presence still controls the shipped profile:
small ICU returns only codes or `undefined` for region, calendar and script,
and uses English currency names. Language names use static language, variant
and display-pattern tables, with compound names for dialect display and code
fallback when the language bundles are absent. Locale resolution and resource
presence checks still use ICU4C.
See the [date-time field corpus](../tests/display-fields-contract.md)
and the [region, calendar, script and currency corpus](../tests/display-region-calendar-contract.md).
The [language corpus](../tests/display-language-contract.cjs) records resolved
options and labels separately for stock and shipped small ICU.
The CLDR tables are not an exact reproduction of every stock full-ICU
language bundle. For example, CLDR includes Polytonic Greek labels where
stock ICU falls back to modern Greek (`en` in `el-polyton`).

`Buffer.transcode` uses static Rust for substitution and retains the simdutf
paths for strict UTF-8/UTF-16LE conversion. Its [byte and error contract](../tests/transcode-contract.md)
matches stock Node and shipped small ICU. TextDecoder's streaming ICU converter
is separate and remains in use for encodings that do not use Node's built-in paths.

Install the Rust channel in `bootstrap.lock.json` and its standard library
for the requested target. Put `rustup`, `kache` (with its companion
`kache-engine`), and the target's native toolchain on `PATH`. On Linux the
build uses `mold` to link Node and its snapshot tools. It keeps the dynamic
symbol table but omits debug sections and the regular symbol table to meet
the compressed size budget. macOS packaging strips local symbols after
checking the installed binary against the build receipt. `strip -x` preserves
the private extern Node-API exports that addons resolve dynamically. The
release workflow provisions these tools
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
