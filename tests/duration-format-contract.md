# Intl.DurationFormat differential corpus

The corpus compares strings, parts, resolved options, and error types across
all four styles, mixed units, positive and negative durations, subsecond
truncation, and locale and numbering-system requests. It also checks the
Temporal entry point when present. ISO duration strings are accepted with
Temporal and rejected without it.

| Reference | Binary used to freeze it |
| --- | --- |
| `duration-format-stock.json` | [Stock Node.js 26.14.0 Linux x64](https://nodejs.org/dist/v26.14.0/), verified against its `SHASUMS256.txt` |
| `duration-format-small-icu.json` | node-build [release-e82f968](https://github.com/laputa-systems/node-build/releases/tag/release-e82f968ba3a93a6979a9099b9448ced6dc10cc81), x86_64 musl archive verified against its `SHA256SUMS`, run on Alpine |

Published archive SHA-256: `c05f4617182ab56c699da60e8c633d75427ab73fe9f1c2ad7c1b0a06f05c8537`.

To regenerate either snapshot with its reference binary:

```sh
(
  unset NODE_ICU_DATA NODE_OPTIONS
  LC_ALL=C "$node_binary" tests/duration-format-contract.cjs
) > "tests/$baseline"
```

Qualification requires the shipped snapshot. The stock comparison records
37 existing output differences across 126 `format`/`formatToParts` pairs
and 8 across 18 resolved-options rows. For example, stock short `en-GB`
formats an hour and two minutes as `1 hr, 2 mins`, while shipped small ICU resolves to `en`
and uses `2 min`. Stock POSIX formatting also omits grouping in
`1357 milliseconds`, while the shipped result groups it as
`1,357 milliseconds`.
