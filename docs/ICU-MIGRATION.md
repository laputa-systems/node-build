# ICU4C migration inventory (I5)

This maps the locked Node 26.14.0 and V8 sources after I4. Paths below
are relative to the extracted Node source. ICU4X coverage means the
2.3 release family (including its matching experimental API), not
ECMA-402 parity. Freeze stock Node behavior and report small-ICU locale
differences for each port; generate only the locked data markers it needs.

## Migration order

| Order and surface | Remaining ICU4C entry points and owners | ICU4X coverage and what remains to do |
|---|---|---|
| 1. String normalization | `deps/v8/src/objects/intl-objects.cc::Intl::Normalize`: `Normalizer2::{getInstance,spanQuickCheckYes,normalizeSecondAndAppend}`; called by `StringPrototypeNormalizeIntl`. | `icu_normalizer` covers NFC, NFD, NFKC and NFKD. Its ordinary UTF-16 API replaces unpaired surrogates on the slow path; preserve lone code units by normalizing well-formed runs. Keep V8 coercion, errors, and an unchanged-string fast path. The locked ICU export already carries normalization data. |
| 2. String casing (ported) | `intl-objects.cc::LocaleConvertCase` used `u_strToLower`, `u_strToUpper`; shared by ordinary and locale casing, including slow paths of `builtins-intl-gen.cc`. | `icu_casemap` and a Rust Greek uppercasing tailoring preserve contextual and locale-sensitive mappings. V8 retains its Latin-1/ASCII fast paths and locale argument rules. |
| 3. Scalar Unicode properties (ported) | `deps/v8/src/strings/{char-predicates,unicode}.cc`: identifier, case and category predicates. `src/node_i18n.cc`: East Asian Width, General Category, Emoji Presentation and Emoji Modifier for terminal width. | `icu_properties` supplies the sets and maps. V8 retains its ECMAScript exceptions and Node retains its terminal width policy. |
| 4. RegExp Unicode semantics — ported | `deps/v8/src/regexp/`: property escapes and case-insensitive matching previously used `UnicodeSet`, ICU property-name lookups and `u_foldCase`. The Node build no longer runs `gen-regexp-special-case`. | Static tables generated offline from the locked UCD and ICU4X export replace ICU4C calls. V8 retains exact alias matching, legacy uppercase canonicalization, Unicode folding, and `/v` string-set and complement semantics. |
| 5. Collation and lists | `js-collator.cc` and `intl-objects.cc`: `Collator` construction, options, comparison, locale/keyword enumeration and `localeCompare`. `js-list-format.cc`: `ListFormatter`, `FormattedValue`, `ConstrainedFieldPosition`; shared by duration formatting. | `icu_collator` covers common sensitivity, numeric and punctuation options; search tailoring, extensions and locale inventory need comparison. `icu_list` covers conjunction/disjunction/unit patterns; use write parts to preserve element identity and literal ordering, including empty/repeated elements. Compare CLDR data, not just code. |
| 6. Plurals and relative time | `js-plural-rules.cc`: `PluralRules` plus `NumberFormatter`/`NumberRangeFormatter` for rounded operands. `js-relative-time-format.cc`: `RelativeDateTimeFormatter`, `NumberFormat` and formatted fields. | `icu_plurals` covers cardinal/ordinal rules and plural ranges, but V8 must feed identical rounded operands. Experimental `relativetime` covers localized patterns, not the entire JS rounding/parts contract. Share the numeric adapter rather than duplicating rounding. |
| 7. Number and duration formatting | `js-number-format.cc`: number and range formatters, skeletons, measure units, numbering systems and formatted field spans. `js-duration-format.cc`: integer/fraction number formatters, measures and date/time separators; also called by Temporal. | Currency precision, decimal rounding decisions and duration unit-list composition use Rust. `icu_decimal` formats fixed decimals; it is not a drop-in unified formatter. Audit CLDR currency, units, compact/scientific notation, ranges, grouping, sign, rounding and parts (including NaN, infinities and negative zero). Keep numerical semantics and parts extraction above the data layer. |
| 8. Display names | `js-display-names.cc`: locale resolution, code canonicalization and ICU resource presence checks remain. | All six label types use locked CLDR tables. Language labels compose language, script, region and variant names, with distinct dialect and standard display. The shipped-small-ICU profile still depends on resource presence. |
| 9. Date, time and Temporal | `js-date-time-format.cc`: `Calendar`, `GregorianCalendar`, `TimeZone`, `DateTimePatternGenerator`, `SimpleDateFormat`, `DateIntervalFormat` and field spans. `intl-objects.cc::ICUTimezoneCache` also drives ordinary Date offsets/names and host TZ changes. `js-temporal-objects.cc` delegates locale formatting. `src/node_i18n.cc::SetDefaultTimeZone` uses `ucal_setDefaultTimeZone`. | Temporal uses the existing static `temporal_rs` provider with the same locked Node 26.14.0 zoneinfo resource, extracted at build time; an external ICU data directory no longer overrides this provider. `icu_datetime`, `icu_calendar` and `icu_time` cover parts of the remaining work; do not presume exact skeleton/range/parts or default-zone behavior. Test transitions, aliases, calendars and `TZ` changes together. |
| 10. Locale and shared metadata | `intl-objects.cc` and `js-locale.cc`: `Locale`, `LocaleBuilder`, `LocaleMatcher`, `uloc_*`, `ures_*`, `Calendar`, `NumberingSystem`, keyword/value enumeration and `ucurr_*`. `execution/isolate.cc` caches the default locale. Includes Segmenter resolution, `Intl.supportedValuesOf` and Locale week/hour/collation/calendar/numbering/time-zone queries. | `icu_locale_core` and `icu_locale` cover parsing, aliases, likely subtags and data fallback. Data fallback is not ICU best-fit matching. Replace service locale inventories, extension validation and supplemental metadata explicitly. Build this adapter before locale-heavy ports; remove live ICU resolution only once compatible for all services. |
| 11. Legacy break iteration | `js-break-iterator.cc`: shared locale resolution remains on ICU4C. Node still removes `Intl.v8BreakIterator` from its own JS contexts. | A raw V8 context uses static ICU4X for character, word, sentence and line boundaries. V8 keeps the cursor and legacy status names. The qualification addon creates a raw context and tests the cursor, exhaustion, text replacement and representative word statuses. Boundary and status parity is not exhaustive; legacy ICU4C locale-specific rules and dictionary segmentation can differ. |
| 12. Node encodings and tracing | `src/node_i18n.{cc,h}`: ICU4C streaming converter lifecycle and callbacks for TextDecoder. `src/node_url.cc` already uses Ada for URL and IDNA. | Buffer transcoding uses Rust for substitution and simdutf for the existing strict conversions; tracing's Intl path uses a local UTF-8 decoder with ICU's malformed-prefix replacement behavior. TextDecoder already bypasses ICU4C for UTF-8 and single-byte encodings. The shipped small-ICU build supports UTF-16LE/BE through the converter, but rejects the East Asian multibyte labels tested here without external full ICU data. Qualify the two profiles separately, including streaming errors, BOM and flush semantics. |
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
also freezes the stock and shipped profiles separately. The contract does
not move rendering, parts, or ranges off ICU4C.

The [date and time contract](../tests/date-time-format-contract.cjs) freezes
stock Node and the pre-port small-ICU artifact separately. Run it with
`LC_ALL=C TZ=UTC` and without `NODE_ICU_DATA` or `NODE_OPTIONS`. It covers
calendar and numbering-system selection, date/time styles, named and numeric
zones, parts and ranges, Temporal inputs, and ordinary Date behavior after
`TZ` changes. All seven formatter digests already differ between profiles;
the ordinary Date digest matches. This contract does not port either path.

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
and handles `Intl.Locale` construction, metadata, and best-fit negotiation.

The streaming TextDecoder contract freezes stock Node 26.14.0 and the
published small-ICU runtime separately. Run `node tests/text-decoder-contract.cjs`
with `LC_ALL=C` and without `NODE_ICU_DATA` or `NODE_OPTIONS`. Its per-encoding
digests cover every two-chunk split of representative valid and malformed
sequences, empty chunks, fatal errors, BOM handling, flushing and decoder
reuse. The two UTF-16 digests match; the seven tested East Asian labels
decode in stock but throw at construction in published small ICU.
The product routes UTF-16LE and UTF-16BE through the stateful Rust decoder.
Other multibyte encodings still use ICU4C when external full data enables them.
