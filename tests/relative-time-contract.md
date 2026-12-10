# RelativeTimeFormat contract

`relative-time-stock.json` fingerprints stock Node.js 26.14.0 Linux x64
(ICU 78.3 and CLDR 48.0), using the same upstream archive as the
[Segmenter reference](segmenter-contract.md). Regenerate it with
`LC_ALL=C /path/to/stock/node tests/relative-time-contract.cjs`.

Each row records the resolved options and one SHA-256 digest per unit over
the ordered pairs of strings and parts. The corpus checks 36 locale requests,
including numbering-system extensions, all styles, both numeric modes, and
rounding and grouping boundaries, negative zero, and large finite values.
It also records the error types for invalid values, units, and options.
