# NumberFormat contract

`number-format-stock.json` records the default currency fraction digits
for all 17,576 three-letter codes; omitted codes use two digits for both
bounds. It also checks currency formatting and range parts for historical,
unknown, and ordinary currencies, with explicit digit options and nonstandard
notation. Regenerate it with stock Node.js 26.14.0:

```sh
LC_ALL=C /path/to/stock/node tests/number-format-contract.cjs > tests/number-format-stock.json
```

Qualification uses `number-format-icu4x.json` for currency rendering.
The default fraction digits are identical to stock. In 16 of the 40
option cases, ranges with alphabetic currency prefixes differ in
spacing or in the source assigned to a space; resolved options and
single-number parts match all 40 cases.
