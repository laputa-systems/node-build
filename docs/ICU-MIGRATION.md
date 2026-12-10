# ICU4C migration inventory

This maps the locked Node 26.14.0 and V8 sources after I4. Paths below
are relative to the extracted Node source. ICU4X coverage means the
2.3 release family (including its matching experimental API), not
ECMA-402 parity. Freeze stock Node behavior and report small-ICU locale
differences for each port; generate only the locked data markers it needs.

## Original migration order

| Order and surface | Original ICU4C entry points and owners | Port plan and early implementation notes |
|---|---|---|
| 1. String normalization | `deps/v8/src/objects/intl-objects.cc::Intl::Normalize`: `Normalizer2::{getInstance,spanQuickCheckYes,normalizeSecondAndAppend}`; called by `StringPrototypeNormalizeIntl`. | `icu_normalizer` covers NFC, NFD, NFKC and NFKD. Its ordinary UTF-16 API replaces unpaired surrogates on the slow path; preserve lone code units by normalizing well-formed runs. Keep V8 coercion, errors, and an unchanged-string fast path. The locked ICU export already carries normalization data. |
| 2. String casing (ported) | `intl-objects.cc::LocaleConvertCase` used `u_strToLower`, `u_strToUpper`; shared by ordinary and locale casing, including slow paths of `builtins-intl-gen.cc`. | `icu_casemap` and a Rust Greek uppercasing tailoring preserve contextual and locale-sensitive mappings. V8 retains its Latin-1/ASCII fast paths and locale argument rules. |
| 3. Scalar Unicode properties (ported) | `deps/v8/src/strings/{char-predicates,unicode}.cc`: identifier, case and category predicates. `src/node_i18n.cc`: East Asian Width, General Category, Emoji Presentation and Emoji Modifier for terminal width. | `icu_properties` supplies the sets and maps. V8 retains its ECMAScript exceptions and Node retains its terminal width policy. |
| 4. RegExp Unicode semantics — ported | `deps/v8/src/regexp/`: property escapes and case-insensitive matching previously used `UnicodeSet`, ICU property-name lookups and `u_foldCase`. The Node build no longer runs `gen-regexp-special-case`. | Static tables generated offline from the locked UCD and ICU4X export replace ICU4C calls. V8 retains exact alias matching, legacy uppercase canonicalization, Unicode folding, and `/v` string-set and complement semantics. |
| 5. Collation and lists | `js-collator.cc` and `intl-objects.cc`: `Collator` construction, options, comparison, locale/keyword enumeration and `localeCompare`. `js-list-format.cc`: `ListFormatter`, `FormattedValue`, `ConstrainedFieldPosition`; shared by duration formatting. | `icu_collator` covers common sensitivity, numeric and punctuation options; search tailoring, extensions and locale inventory need comparison. `icu_list` covers conjunction/disjunction/unit patterns; use write parts to preserve element identity and literal ordering, including empty/repeated elements. Compare CLDR data, not just code. |
| 6. Plurals and relative time | `js-plural-rules.cc`: `PluralRules` plus `NumberFormatter`/`NumberRangeFormatter` for rounded operands. `js-relative-time-format.cc`: `RelativeDateTimeFormatter`, `NumberFormat` and formatted fields. | `icu_plurals` covers cardinal/ordinal rules and plural ranges, but V8 must feed identical rounded operands. Experimental `relativetime` covers localized patterns, not the entire JS rounding/parts contract. Share the numeric adapter rather than duplicating rounding. |
| 7. Number and duration formatting | `js-number-format.cc`: number and range formatters, skeletons, measure units, numbering systems and formatted field spans. `js-duration-format.cc`: integer/fraction number formatters, measures and date/time separators; also called by Temporal. | Currency precision, decimal rounding decisions and duration unit-list composition use Rust. `icu_decimal` formats fixed decimals; it is not a drop-in unified formatter. Audit CLDR currency, units, compact/scientific notation, ranges, grouping, sign, rounding and parts (including NaN, infinities and negative zero). Keep numerical semantics and parts extraction above the data layer. |
| 8. Display names | `js-display-names.cc`: locale resolution and code canonicalization remain. | Locked CLDR tables back label lookup; the published small-ICU fallback policy is frozen without probing ICU resource bundles. |
| 9. Date, time and Temporal | `js-date-time-format.cc`: `Calendar`, `GregorianCalendar`, `TimeZone`, `DateTimePatternGenerator`, `SimpleDateFormat`, `DateIntervalFormat` and field spans. `js-temporal-objects.cc` delegates locale formatting. | Date offsets and Temporal share the embedded zoneinfo resource extracted from locked Node 26.14.0 inputs. Ordinary Date uses ICU4X zone names. External ICU data does not override the embedded resource. `icu_datetime`, `icu_calendar` and `icu_time` cover parts of the remaining rendering work; test styles, ranges and parts against the frozen profiles. |
| 10. Locale and shared metadata | `intl-objects.cc` and `js-locale.cc`: `Locale`, `LocaleBuilder`, `uloc_*`, default numbering system, hour cycles and text direction. `execution/isolate.cc` caches the default locale. | Best fit uses ICU4X likely subtags, not ICU4C distance matching. Service locale and supported-value inventories and locale calendar preferences and week information are static. Remaining extension handling still needs migration. |
| 11. Legacy break iteration | `js-break-iterator.cc`: shared locale resolution remains on ICU4C. Node still removes `Intl.v8BreakIterator` from its own JS contexts. | A raw V8 context uses static ICU4X for character, word, sentence and line boundaries. V8 keeps the cursor and legacy status names. The qualification addon creates a raw context and tests the cursor, exhaustion, text replacement and representative word statuses. Boundary and status parity is not exhaustive; legacy ICU4C locale-specific rules and dictionary segmentation can differ. |
| 12. Node encodings and tracing (ported) | No ICU4C converters remain in Node's transcoding and TextDecoder bindings. `src/node_url.cc` already uses Ada for URL and IDNA. | Buffer transcoding uses Rust for substitution and simdutf for strict conversions; tracing's Intl path uses a local UTF-8 decoder. TextDecoder uses Rust for UTF-16LE/BE and retains the existing UTF-8 and single-byte paths. External ICU data no longer enables East Asian multibyte labels. |
| 13. Data, diagnostics and build closure | `src/node.cc` and `node_i18n.cc` handle `NODE_ICU_DATA`, `--icu-data-dir`, `udata_setCommonData`, `u_setDataDirectory`, `u_init`. `src/node_metadata.cc`: ICU, CLDR, Unicode and tz versions. `deps/v8/src/init/icu_util.cc`: ICU data init. `d8/d8.cc`: shell-only data and locale setup. Managed ICU types also occur in headers, Torque and heap snapshot diagnostics. | Decide external ICU data policy as part of I6. Report version metadata from the actual data inputs. Remove ICU headers, object tags, build-time generators, linked implementations and redundant data only after all callers are migrated. Audit build tools separately from shipped binaries. |

The inventory records the original source calls and shared types by contract;
it is not a symbol-closure proof. A loader dependency list alone cannot detect
statically linked ICU4C. I6 needs a link-input and
symbol audit (including unstripped build evidence), exact behavior tests and
size/performance qualification. Full elimination is not a drop-in ICU4X
upgrade: locale negotiation, numeric/date ranges and parts, time-zone
semantics, RegExp closure and converters require owned adapters or explicit
product decisions. A plain `--without-intl` build is not the requested product.

The [region and calendar contract](../tests/display-region-calendar-contract.md)
keeps stock and published small-ICU results separate. The Rust lookup does
not change V8's shared locale matcher. In the locked-CLDR data probes, script
differed for Saurashtra spellings (256 of 313,200 results), and currency
differed in 630 of 449,500 results, including case and missing-name behavior.
Language needs separate qualification for dialect names and composition
of language, script, region and variant names.

The [NumberFormat rendering contract](../tests/number-rendering-contract.md)
freezes the stock and shipped profiles separately. Decimal and percent
formatting and parts (including scientific and engineering notation, NaN,
and infinities) use ICU4X when the Rust adapter can represent the input.
Decimal strings and BigInts retain their significant digits, and ordinary
Numbers preserve the ICU 78.3 conversion used for explicit increments
other than 1 or 5. Percent affixes and exponent symbols come from locked
CLDR data with ICU compatibility overrides for Arabic numbering systems.
The decimal and percent range adapter uses locked CLDR separators and
approximation signs, retaining start, end, and shared part annotations.
Compact decimal and percent use ICU4X short and long patterns with ECMA-402
rounding. Compact percent now labels its percent part `percentSign` rather
than `unit`. A negative compact percent range can share the minus sign and
percent suffix, e.g. `-0.1–0.2%` instead of `-0.1 – -0.2%` in English.
NumberFormat uses locked CLDR unit patterns for the shipped English locale
inventory, including compound units. Compact units select the plural from
the rounded mantissa (`1K day` instead of `1K days` in English). Unit
ranges share identical affixes but repeat different ones (`1 day – 2 days`
instead of `1–2 days`). The frozen ICU4X profile records these differences.
Currency rendering uses locked CLDR symbols and names with the same rounded
decimal and range adapter. Compact currency names also select the plural
from the mantissa (English `-1K US dollar` rather than `-1K US dollars`).
Alphabetic currency prefixes use a nonbreaking space even before a
nonfinite value (English `USD ∞` rather than `USD∞`). Currency symbols
in compact notation use the shared decimal compact scales.
The V8 NumberFormat object stores its digit and display options directly:
there is no ICU4C NumberFormat instance or rendering fallback. Currency
precision still matches stock for all 17,576 codes. For ranges prefixed
with an alphabetic currency code, the Rust adapter can share the space
after the code or insert spaces around the scientific range separator.
The separate currency ICU4X fixture freezes these part differences.
DurationFormat uses the same Rust decimal and unit renderer, and the Rust
list formatter combines the units. Its frozen shipped-small-ICU contract
still matches, including digital separators, fractional seconds and parts.
This contract does not establish parity outside the frozen cases.

The [date and time contract](../tests/date-time-format-contract.cjs) freezes
stock Node and the pre-port small-ICU artifact separately. Run it with
`LC_ALL=C TZ=UTC` and without `NODE_ICU_DATA` or `NODE_OPTIONS`. It covers
calendar and numbering-system selection, date/time styles, named and numeric
zones, parts and ranges, Temporal inputs, and ordinary Date behavior after
`TZ` changes. All seven formatter digests already differ between profiles;
the ordinary Date digest matches. The separate ICU4X snapshot freezes the
first rendering port without replacing either baseline.

Temporal's explicit-zone offsets, transitions, local-time disambiguation and
default zone discovery use the static Rust provider. Ordinary Date and
DateTimeFormat use the same provider for offsets.

V8's locale-list canonicalization is routed through ICU4X and generated
CLDR keyword aliases. For repeated transform keys, ICU4X keeps the first
value: `en-t-en-us-h0-hybrid-h0-foo` becomes `en-t-en-us-h0-hybrid` rather
than ICU4C's `en-t-en-us-h0-foo-h0-hybrid`. `Intl.Locale.maximize()` and
`minimize()` use ICU4X likely-subtag data, retaining variants and extensions
and preferring the region when minimizing. `Intl.Locale` construction
validates and merges option subtags before canonicalizing with ICU4X.
The canonical tag is stored directly, and its subtags supply the locale's
properties and metadata lookups. The private-use `lvariant` sequence stays
private use; for example, `en-u-kn-x-lvariant-posix` no longer becomes
`en-u-kn-va-posix`. The default locale uses the POSIX message locale or the
first set variable in `LC_ALL`, `LC_MESSAGES`, `LANG` order and
canonicalizes it with ICU4X.
Legacy locale modifiers are recognized only when they fit a single private-use
subtag (with `nynorsk` mapped to `ny`).
The optional V8 best-fit matcher tries the exact tag, ICU4X likely-subtag expansion and
minimization, then standard lookup. Unlike ICU4C's distance matcher, it does
not match between different languages or synthesize a region absent from the
selected available locale. The generic, number and date service inventories
are frozen from the published small-ICU artifact. External ICU data no
longer expands those inventories: best-fit NumberFormat resolves
`en-Latn-GB-u-nu-arab` to `en-u-nu-arab`, even with external data.
Collation keyword enumeration retains the shipped root keyword set;
DisplayNames retains the shipped fallback for missing language, region,
script and calendar labels and uses English currency labels. Numbering-system validation and
`Intl.supportedValuesOf('numberingSystem')` share a frozen inventory of
nonalgorithmic numbering systems from shipped small ICU. The supported
currency inventory is also frozen, from the identical list in the shipped
and pinned external-data profiles.
Calendar validation, regional calendar preferences and week information use
locked CLDR supplemental data. Region overrides and the ISO calendar and
first-weekday overrides remain supported.
Default hour cycles and writing direction use locked CLDR territory and
script metadata. The default numbering system is frozen to shipped small
ICU's Latin digits; explicit supported numbering systems still take
precedence. Locale negotiation validates canonical Unicode extension
subtags without converting the keywords to ICU legacy names.
The locale and supported-values time-zone inventories are frozen from the
shipped ICU 78.3 profile and no longer enumerate ICU resources at runtime.
These lists retain legacy names such as `Asia/Katmandu`, independently of the
primary identifier used by Temporal. The locale contract checks all two-letter
and three-digit region inputs as well as the global inventory.
PluralRules resolves locales against the cardinal locale inventory in locked
CLDR data rather than enumerating ICU resources at startup. The root entry
supplies rules but is not itself an available locale.
PluralRules and NumberFormat share Rust fixed-point rounding for fraction
and significant digits, rounding increments, and notation. PluralRules
selects single and range categories from the rounded decimal operands
without an ICU4C formatter. The frozen stock corpus still matches.

RelativeTimeFormat rounds the absolute offset with Rust's fixed-point decimal
arithmetic before selecting the pattern and writing localized number parts.
It retains half-even rounding to three fraction digits (six for POSIX English)
and derives plural operands from the rounded decimal, without an ICU4C
number formatter.

The streaming TextDecoder contract freezes stock Node 26.14.0 and the
published small-ICU runtime separately. Run `node tests/text-decoder-contract.cjs`
with `LC_ALL=C` and without `NODE_ICU_DATA` or `NODE_OPTIONS`. Its per-encoding
digests cover every two-chunk split of representative valid and malformed
sequences, empty chunks, fatal errors, BOM handling, flushing and decoder
reuse. The two UTF-16 digests match; the seven tested East Asian labels
decode in stock but throw at construction in published small ICU.
The product routes UTF-16LE and UTF-16BE through the stateful Rust decoder.
External ICU data no longer enables the other multibyte encodings. The product
keeps the shipped small-ICU label support and no longer links ICU's converters
from Node's TextDecoder binding.

Node no longer reads `NODE_ICU_DATA` or accepts `--icu-data-dir`. V8 embedders
must drop calls to `InitializeICU` and `InitializeICUDefaultLocation`; there
is no data-loading step. Node's embedder flag `kNoICU` has no effect.
`process.versions.icu4x`
replaces `process.versions.icu`; `cldr` and `unicode` report the locked CLDR
and UCD releases. `tz` reports the 2025c rules bundled in Node's locked Rust
`zoneinfo64` crate, not the 2026e rules from the former ICU4C data archive
or the separate locked 2026c input used for ICU4X zone names. Offsets and
transitions in zones whose rules changed after 2025c may differ from stock.

Ordinary Date offsets and Temporal default-zone discovery use the embedded
zoneinfo provider. Local times in a gap or overlap use the offset before
the transition. Ordinary Date uses the English ICU4X zone label, with a
localized GMT offset when a specific metazone name is unavailable (for example,
`GMT+05:45` instead of `Nepal Time`). UTC keeps `Coordinated Universal Time`.
The static-zone contract preserves the original
stock and shipped snapshots; its only digest change is in the Date and
default-zone rows, where Temporal reports `Asia/Kathmandu` as the primary
identifier instead of `Asia/Katmandu`.

DateTimeFormat renders dates and supported Temporal patterns through ICU4X,
including calendar conversion, annotated parts and zone names from locked
CLDR 48 and TZDB 2026c. The Rust rendering path gets offsets from the same
embedded zoneinfo as Date and Temporal, or directly from a fixed-offset
identifier. V8 selects a pattern from locked CLDR data instead of creating
an ICU4C formatter. The small-ICU service profile uses the English and root
pattern tables. Ranges render both endpoints with ICU4X and join them with the
locked CLDR interval fallback pattern, rather than the ICU4C compact interval
pattern. Overlapping display fields may repeat; identical displayed endpoints
collapse to shared parts. For example, a Buddhist range in English can repeat
the month, year, and era instead of collapsing them. The `islamic-rgsa`
calendar uses the same ICU4X simulated Mecca algorithm as `islamic`,
which can differ from ICU4C by a day. The h24 cycle renders midnight as
localized hour 24. There is no ICU4C fallback; the Rust renderer uses a
localized offset when a named zone label is unavailable.
In the shipped corpus, the ICU4X snapshot also
changes zone labels, including generic UTC (`GMT+0` becomes `UTC`),
generic names outside the metazone's historical coverage (numeric offsets
instead of location names), and Eastern Time abbreviations at extended
dates. The ordinary Date digest also records the ICU4X zone labels.

The controller checks the recorded link commands for the static ICU4X archive
and rejects ICU4C archives. It builds all three executables with their symbol
tables intact and rejects any symbol ending in `_78` in `nm -an` output. The build receipt
records the SHA-256 of each audited executable. Linux packaging checks the
installed Node executable against that receipt before stripping the staged
copy; the build outputs remain available for inspection.
