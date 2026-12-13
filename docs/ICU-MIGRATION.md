# ICU4C migration inventory (I5)

This maps the locked Node 26.14.0 and V8 sources after I4. Paths below
are relative to the extracted Node source. ICU4X coverage means the
2.3 release family (including its matching experimental API), not
ECMA-402 parity. Freeze stock Node behavior and report small-ICU locale
differences for each port; generate only the locked data markers it needs.

The owner stopped this migration at its landed state on 2026-12-13 (see the
[roadmap](roadmap.md#icu-icu4x-integration-fnd4-closed)). The order below is
not scheduled; it remains the inventory of ICU4C entry points for a port that
a named Manganese consumer needs.

## Migration order

| Order and surface | Remaining ICU4C entry points and owners | ICU4X coverage and what remains to do |
|---|---|---|
| 1. String normalization | `deps/v8/src/objects/intl-objects.cc::Intl::Normalize`: `Normalizer2::{getInstance,spanQuickCheckYes,normalizeSecondAndAppend}`; called by `StringPrototypeNormalizeIntl`. | `icu_normalizer` covers NFC, NFD, NFKC and NFKD. Its ordinary UTF-16 API replaces unpaired surrogates on the slow path; preserve lone code units by normalizing well-formed runs. Keep V8 coercion, errors, and an unchanged-string fast path. The locked ICU export already carries normalization data. |
| 2. String casing (ported) | `intl-objects.cc::LocaleConvertCase` used `u_strToLower`, `u_strToUpper`; shared by ordinary and locale casing, including slow paths of `builtins-intl-gen.cc`. | `icu_casemap` and a Rust Greek uppercasing tailoring preserve contextual and locale-sensitive mappings. V8 retains its Latin-1/ASCII fast paths and locale argument rules. |
| 3. Scalar Unicode properties (ported) | `deps/v8/src/strings/{char-predicates,unicode}.cc`: identifier, case and category predicates. `src/node_i18n.cc`: East Asian Width, General Category, Emoji Presentation and Emoji Modifier for terminal width. | `icu_properties` supplies the sets and maps. V8 retains its ECMAScript exceptions and Node retains its terminal width policy. |
| 4. RegExp Unicode semantics — ported | `deps/v8/src/regexp/`: property escapes and case-insensitive matching previously used `UnicodeSet`, ICU property-name lookups and `u_foldCase`. The Node build no longer runs `gen-regexp-special-case`. | Static tables generated offline from the locked UCD and ICU4X export replace ICU4C calls. V8 retains exact alias matching, legacy uppercase canonicalization, Unicode folding, and `/v` string-set and complement semantics. |
| 5. Collation and lists | `js-collator.cc` and `intl-objects.cc`: `Collator` construction, options, comparison, locale/keyword enumeration and `localeCompare`. `js-list-format.cc`: `ListFormatter`, `FormattedValue`, `ConstrainedFieldPosition`; shared by duration formatting. | `icu_collator` covers common sensitivity, numeric and punctuation options; search tailoring, extensions and locale inventory need comparison. `icu_list` covers conjunction/disjunction/unit patterns; use write parts to preserve element identity and literal ordering, including empty/repeated elements. Compare CLDR data, not just code. |
| 6. Plurals and relative time | `js-plural-rules.cc`: `PluralRules` plus `NumberFormatter`/`NumberRangeFormatter` for rounded operands. `js-relative-time-format.cc`: `RelativeDateTimeFormatter`, `NumberFormat` and formatted fields. | `icu_plurals` covers cardinal/ordinal rules and plural ranges, but V8 must feed identical rounded operands. Experimental `relativetime` covers localized patterns, not the entire JS rounding/parts contract. Share the numeric adapter rather than duplicating rounding. |
| 7. Number and duration formatting | `js-number-format.cc`: constructor skeletons, measure-unit and numbering-system validation, and out-of-range decimal inputs. `js-duration-format.cc`: integer/fraction number formatters, measures and date/time separators; also called by Temporal. | Currency precision, decimal rounding decisions, number rendering, number ranges and duration unit-list composition use Rust. `icu_decimal` formats fixed decimals; it is not a drop-in unified formatter. Constructor validation and locale resolution still need migration, and DurationFormat number rendering remains open. |
| 8. Display names | `js-display-names.cc`: locale resolution and code canonicalization remain. | Locked CLDR tables back label lookup; the published small-ICU fallback policy is frozen without probing ICU resource bundles. |
| 9. Date, time and Temporal | `js-date-time-format.cc`: `Calendar`, `GregorianCalendar`, `TimeZone`, `DateTimePatternGenerator`, `SimpleDateFormat`, `DateIntervalFormat` and field spans. `js-temporal-objects.cc` delegates locale formatting. Ordinary Date still uses ICU4C for zone display names. | Date offsets and Temporal share the embedded zoneinfo resource extracted from locked Node 26.14.0 inputs. External ICU data does not override this resource. `icu_datetime`, `icu_calendar` and `icu_time` cover parts of the remaining rendering work; test styles, ranges and parts against the frozen profiles. |
| 10. Locale and shared metadata | `intl-objects.cc` and `js-locale.cc`: `Locale`, `LocaleBuilder`, `uloc_*`, default numbering system, hour cycles and text direction. `execution/isolate.cc` caches the default locale. | Best fit uses ICU4X likely subtags, not ICU4C distance matching. Service locale and supported-value inventories and locale calendar preferences and week information are static. Remaining extension handling still needs migration. |
| 11. Legacy break iteration | `js-break-iterator.cc`: shared locale resolution remains on ICU4C. Node still removes `Intl.v8BreakIterator` from its own JS contexts. | A raw V8 context uses static ICU4X for character, word, sentence and line boundaries. V8 keeps the cursor and legacy status names. The qualification addon creates a raw context and tests the cursor, exhaustion, text replacement and representative word statuses. Boundary and status parity is not exhaustive; legacy ICU4C locale-specific rules and dictionary segmentation can differ. |
| 12. Node encodings and tracing (ported) | No ICU4C converters remain in Node's transcoding and TextDecoder bindings. `src/node_url.cc` already uses Ada for URL and IDNA. | Buffer transcoding uses Rust for substitution and simdutf for strict conversions; tracing's Intl path uses a local UTF-8 decoder. TextDecoder uses Rust for UTF-16LE/BE and retains the existing UTF-8 and single-byte paths. External ICU data no longer enables East Asian multibyte labels. |
| 13. Data, diagnostics and build closure | `src/node.cc` and `node_i18n.cc` handle `NODE_ICU_DATA`, `--icu-data-dir`, `udata_setCommonData`, `u_setDataDirectory`, `u_init`. `src/node_metadata.cc`: ICU, CLDR, Unicode and tz versions. `deps/v8/src/init/icu_util.cc`: ICU data init. `d8/d8.cc`: shell-only data and locale setup. Managed ICU types also occur in headers, Torque and heap snapshot diagnostics. | Decide external ICU data policy as part of I6. Report version metadata from the actual data inputs. Remove ICU headers, object tags, build-time generators, linked implementations and redundant data only after all callers are migrated. Audit build tools separately from shipped binaries. |

The inventory groups direct source calls and shared types by contract; it is
not a symbol-closure proof. The same ICU calls reach several JS APIs through
the shared adapters. The pinned build statically links ICU4C, so the loader
dependency list alone cannot show that it is gone. I6 needs a link-input and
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
freezes the stock and shipped profiles separately. Decimal, percent, currency
and unit formatting in standard, scientific, engineering and compact notation
uses ICU4X when the Rust adapter can represent the input. Decimal strings and
BigInts retain their significant digits, and ordinary Numbers preserve the ICU
78.3 conversion used for explicit increments other than 1 or 5. Locked CLDR
data supplies currency symbols and names, compact multipliers and patterns,
unit templates and per-unit composition. Percent affixes and exponent symbols
come from locked CLDR data with ICU compatibility overrides for Arabic
numbering systems. The range adapter uses locked CLDR separators and
approximation signs, retaining start, end, and shared part annotations.
ICU4C still supplies the formatter's options and locale resolution and handles
inputs outside the Rust fixed-decimal magnitude range.

The [date and time contract](../tests/date-time-format-contract.cjs) freezes
stock Node and the pre-port small-ICU artifact separately. Run it with
`LC_ALL=C TZ=UTC` and without `NODE_ICU_DATA` or `NODE_OPTIONS`. It covers
calendar and numbering-system selection, date/time styles, named and numeric
zones, parts and ranges, Temporal inputs, and ordinary Date behavior after
`TZ` changes. All seven formatter digests already differ between profiles;
the ordinary Date digest matches. The separate ICU4X snapshot freezes the
first rendering port without replacing either baseline.

Temporal's explicit-zone offsets, transitions and local-time disambiguation
already use the static Rust provider; V8's old ICU transition and offset
helpers had no callers and are removed. Temporal's default zone discovery
still uses ICU, as do ordinary Date and DateTimeFormat.

V8's locale-list canonicalization is routed through ICU4X and generated
CLDR keyword aliases. For repeated transform keys, ICU4X keeps the first
value: `en-t-en-us-h0-hybrid-h0-foo` becomes `en-t-en-us-h0-hybrid` rather
than ICU4C's `en-t-en-us-h0-foo-h0-hybrid`. `Intl.Locale.maximize()` and
`minimize()` use ICU4X likely-subtag data, retaining variants and extensions
and preferring the region when minimizing. ICU4C still stores the result
and handles `Intl.Locale` construction and remaining metadata. The optional
V8 best-fit matcher tries the exact tag, ICU4X likely-subtag expansion and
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
The locale and supported-values time-zone inventories are frozen from the
shipped ICU 78.3 profile and no longer enumerate ICU resources at runtime.
These lists retain legacy names such as `Asia/Katmandu`, independently of the
primary identifier used by Temporal. The locale contract checks all two-letter
and three-digit region inputs as well as the global inventory.
PluralRules resolves locales against the cardinal locale inventory in locked
CLDR data rather than enumerating ICU resources at startup. The root entry
supplies rules but is not itself an available locale.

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

Ordinary Date offsets and Temporal default-zone discovery use the embedded
zoneinfo provider. Local times in a gap or overlap use the offset before
the transition. Date's display names still use ICU4C. The static-zone contract preserves the original
stock and shipped snapshots; its only digest change is in the Date and
default-zone rows, where Temporal reports `Asia/Kathmandu` as the primary
identifier instead of `Asia/Katmandu`.

DateTimeFormat renders Gregorian and ISO dates and supported Temporal
patterns through ICU4X, including annotated parts and zone names from
locked CLDR 48 and TZDB 2026c. ICU4C still supplies the formatter pattern
and zone offset, all non-Gregorian formatting, and h24 patterns. Gregorian
and ISO ranges render both endpoints with ICU4X and join them with the
locked CLDR interval fallback pattern, rather than the ICU4C compact interval
pattern. Overlapping display fields may repeat; identical displayed endpoints
collapse to shared parts. Patterns that fail to load or cannot supply a requested
zone label also fall back to ICU4C. In the shipped corpus, the new snapshot
changes zone labels, including generic UTC (`GMT+0` becomes `UTC`),
generic names outside the metazone's historical coverage (numeric offsets
instead of location names), and Eastern Time abbreviations at extended
dates. The ordinary Date digest does not change.

## I6 preflight: published Linux baseline

The tested x86-64 [owned v26.14.0 musl archive](https://github.com/laputa-systems/node-build/releases/tag/release-e82f968ba3a93a6979a9099b9448ced6dc10cc81)
(`c05f4617182ab56c699da60e8c633d75427ab73fe9f1c2ad7c1b0a06f05c8537`)
is 54 commits behind the checked I5 revision `01f8d800`. Its only ELF
dynamic dependency is musl, but `readelf -Ws` shows defined
`u_init_78`, `udata_setCommonData_78`, `u_setDataDirectory_78`,
`uloc_getDefault_78`, and a 64-byte `icudt78_dat`. No dynamic ICU
dependency is not proof of ICU4C removal.

Against [stock Node v26.14.0 Linux x64](https://nodejs.org/dist/v26.14.0/)
under `LC_ALL=C TZ=UTC`, the owned build fell back to `en-US` for the
German, Arabic, and Japanese-calendar number/date cases. An explicit
nonexistent directory through either `NODE_ICU_DATA` or `--icu-data-dir`
exited 9 with `U_FILE_ACCESS_ERROR` on the owned build; stock exited 0
with unchanged output. Keep these as distinct baseline behaviors, not a
choice of future policy. The [full-data follow-up](https://github.com/laputa-systems/node-build/blob/fb2c5a8b92d090dd5d7a62fea0468f194732a2e8/docs/ICU-I6-external-data-probe.md)
used Unicode's checksum-pinned ICU 78.3 data. Both runtime options mapped the
file, and either restored German, Arabic and Japanese-calendar results on the
historical owned build. Stock output was already localized, so mapping alone
does not prove the source of its output. The local musl loader was hash-pinned,
but its package signature and native Alpine behavior were not verified.

Next, inspect exact current unstripped `node`, `mksnapshot` and
`node_mksnapshot` symbols and link maps, and repeat default, missing and
full-data arms from the same build before choosing the external-data contract.
These historical observations do not change defaults or qualify removal or release.
