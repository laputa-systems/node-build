# PluralRules contract

`plural-rules-stock.json` records stock Node.js 26.14.0 Linux x64
(ICU 78.3 and CLDR 48.0), from the same upstream archive as the
[Segmenter reference](segmenter-contract.md). Regenerate with
`LC_ALL=C /path/to/stock/node tests/plural-rules-contract.cjs`.

The rows check resolved options, cardinal and ordinal categories, and
range categories (including absent range pairs). They cover the effects of
visible trailing zeros, rounding priority, increment and mode, scientific,
engineering and compact notation, and large or nonfinite inputs.
