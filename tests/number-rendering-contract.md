The NumberFormat rendering contract freezes stock Node 26.14.0 and the
published small-ICU runtime separately. Run `node tests/number-rendering-contract.cjs`
with `LC_ALL=C` and without `NODE_ICU_DATA` or `NODE_OPTIONS`. The output
contains one SHA-256 digest per requested locale, covering resolved options
and the ordered results of `format`, `formatToParts`, `formatRange`, and
`formatRangeToParts`, including exceptions.

The matrix crosses decimal, percent, currency, and units with notation,
grouping, signs, and numbering systems. It includes negative zero, NaN,
infinities, exact decimal strings and BigInts, rounded-equal endpoints,
reversed ranges, and part source annotations. Separate boundary cases cover
the last representable fixed-decimal exponent and the first exponent outside
that range. Out-of-range inputs retain the ICU4C rendering path during the
transition.

Stock and small ICU already differ for 11 of the 16 locale requests.
For example, `en-GB` resolves to `en` in small ICU and uses its number
patterns. Compare each runtime to its own fixture to avoid mistaking these
differences for regressions.
