# DisplayNames region, calendar, script and currency contract

The contract checks resolved options and names across both locale matchers,
all three styles and both fallback modes. It covers locale lists and
extensions, legacy and unknown codes, string coercion, and invalid codes.
Missing names appear as JSON `null` inside a names array.

| Snapshot | Reference |
| --- | --- |
| `display-region-calendar-stock.json` | Checksum-verified [stock Node.js 26.14.0 Linux x64](https://nodejs.org/dist/v26.14.0/) |
| `display-region-calendar-small-icu.json` | [Published node-build x86_64 musl small ICU](https://github.com/laputa-systems/node-build/releases/tag/release-e82f968ba3a93a6979a9099b9448ced6dc10cc81), run on Alpine; archive SHA-256 `c05f4617182ab56c699da60e8c633d75427ab73fe9f1c2ad7c1b0a06f05c8537` |

Regenerate either fixture with its reference binary:

```sh
(
  unset NODE_ICU_DATA NODE_OPTIONS
  LC_ALL=C "$reference_node" tests/display-region-calendar-contract.cjs
) > "tests/$baseline"
```

Archive qualification compares against the published small-ICU snapshot.
Stock is kept separately: for example, it resolves `fr-CA` to French
where small ICU falls back to US English. The shipped data omit the region
and language resource bundles: region, calendar and script names are absent,
regardless of the requested locale. Currency names use the English inventory
in small ICU. The snapshot verifies both fallback modes in those cases.

For a broader differential run, pass a newline-separated list of locale
requests and a JSON object with `region` and `calendar` arrays as the two
script arguments. The additional codes are tested in every row. Compare
stock against the candidate with external ICU 78.3 data; compare without
external data against the published small-ICU reference.
