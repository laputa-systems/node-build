# Collation contract

`collation-stock.json` records the ICU 78.3 behavior of stock Node.js
26.14.0 Linux x64 (the same upstream archive as the
[Segmenter reference](segmenter-contract.md)). Run the probe with the stock
binary with `LC_ALL=C` to regenerate the reference.

The contract records comparison signs, not implementation-specific return
magnitudes. It calls both `Intl.Collator.prototype.compare` and
`String.prototype.localeCompare`, including repeated calls without options
where V8 can reuse a cached collator. It also checks resolved options,
supported locales, and invalid option errors.

The comparison pairs cover numeric ordering, canonical equivalents, case
and accent sensitivity, locale-specific ordering, and UTF-16 with paired
and unpaired surrogates.

The separate `collation-keywords-contract.cjs` probe records
`Intl.supportedValuesOf("collation")` and `Intl.Locale.prototype.getCollations()`.
Its stock snapshot uses the same upstream archive; its small-ICU snapshot
uses the published Node build. Package qualification uses the small-ICU
snapshot because shipped packages expose only root collation keywords when
no external ICU data is supplied.
