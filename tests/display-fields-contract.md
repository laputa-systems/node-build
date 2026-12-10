# DisplayNames date-time field contract

`display-fields-stock.json` freezes all twelve field names in each style
from stock Node.js 26.14.0 for `en` and `en-US`. The archive check also
asserts that invalid field codes throw `RangeError` and that `.of()` coerces
its argument to a string. Small ICU resolves both requests to `en`; stock
retains `en-US`. The English fixture accepts either resolved locale but
requires identical names and other options.

Regenerate the fixture using the checksum-verified stock Linux x64 binary:

```sh
(unset NODE_ICU_DATA NODE_OPTIONS; LC_ALL=C "$stock_node" tests/display-fields-contract.cjs) \
  > tests/display-fields-stock.json
```

The same script accepts a newline-separated locale inventory for a wider
comparison, retaining the exact resolved locale. For the pinned full-ICU
comparison, use `rust/icu4x/src/list-locales.txt` and run the candidate with
`NODE_ICU_DATA` pointing to the directory of the pinned full ICU 78.3
`icudt78l.dat` extracted by Node's configure step. Compare both runs with
`LC_ALL=C` and no `NODE_OPTIONS`.
