# Decimal rounding contract

The corpus covers every NumberFormat rounding mode and increment, precision
priority across four notations, exact string and BigInt inputs, binary floats
near a tie, signed zero, non-finite values, and rounding during number and
plural range formatting. Relative time covers half-even rounding (including
POSIX precision); digital durations cover positive and negative subsecond
truncation.

Regenerate with stock Node.js 26.14.0:

```sh
LC_ALL=C /path/to/stock/node tests/decimal-rounding-contract.cjs > tests/decimal-rounding-stock.json
```
