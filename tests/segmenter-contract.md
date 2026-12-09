# Intl.Segmenter differential corpus

The corpus captures grapheme, word and sentence segmentation, including UTF-16
indices and unpaired surrogates, word-like status, locale resolution,
`containing()`, independent iterator state and errors. It is not a full Unicode
conformance suite.

| Reference | Binary used to freeze it |
| --- | --- |
| `segmenter-stock.json` | Node.js [v26.14.0 Linux x64](https://nodejs.org/dist/v26.14.0/), `node-v26.14.0-linux-x64.tar.xz`, verified against upstream `SHASUMS256.txt` |
| `segmenter-small-icu.json` | node-build [release-0d7ecf8](https://github.com/laputa-systems/node-build/releases/tag/release-0d7ecf8ade21af425f7a2c76b8edf74433f75d33), `node-26.14.0-x86_64-unknown-linux-musl.tar.xz`, verified against release `SHA256SUMS` and run on Alpine |

Both binaries report ICU 78.3, CLDR 48.0 and Unicode 17.0. Run the corpus from
the repository root on each binary's supported host, with no external ICU
data. To check a reference, set `node_binary` to its absolute executable path and
`baseline` to either JSON file above:

```sh
(
  unset NODE_ICU_DATA NODE_OPTIONS
  LC_ALL=C "$node_binary" tests/segmenter-contract.cjs
) | diff -u "tests/$baseline" -
```

Use the small-ICU snapshot to detect regressions against the shipped artifact,
and the stock snapshot to identify compatibility gaps. Small ICU falls back to
English for several non-English locales. In the `japanese-short` word case,
stock returns `["今日","は","天気"]`; the crash-fixed small-ICU binary returns
`["今日は天気"]`. The product smoke check accepts and reports that exact known
difference, also accepts the stock boundaries, and rejects any other split.
The corpus also captures dictionary differences in the longer Japanese and
Chinese word cases.
