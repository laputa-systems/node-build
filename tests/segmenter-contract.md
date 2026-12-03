# Intl.Segmenter differential corpus

Run the corpus with the reference and candidate Node binaries under the same locale environment,
then compare their output:

```sh
LC_ALL=C reference-node tests/segmenter-contract.cjs > reference.json
LC_ALL=C candidate-node tests/segmenter-contract.cjs | cmp reference.json -
```

The corpus covers the three granularities, locale resolution, UTF-16 indices and unpaired
surrogates, word-like status, `containing()`, independent iterators and error types. The selected
locales and inputs are a focused sample, not a complete Unicode conformance suite.

The Node 26.14.0 Linux archive tested on 2026-12-02 reported ICU 78.3, CLDR 48.0 and Unicode 17.0,
but its `Intl.Segmenter('en').segment('Hello')` crashed before a reference could be captured.
The small-ICU filter removes the break iterator's data, and V8 dereferences the resulting null
iterator. The revised filter retains break rules and dictionaries; qualify a rebuilt package before
using its output as a reference. The external ICU data used to diagnose the failure is not a
replacement baseline.


To inspect the filtered data before the Node link, run these commands from the
extracted Node source directory after its ICU data target has built:

```sh
pkg=out/Release/obj/gen/icutmp/icusmdt78.dat
out/Release/icupkg --auto_toc_prefix -l "$pkg" | grep '^brkitr/'
sha256sum "$pkg"
```

The native x86-64 musl build at `4f054903` generated a 7,712,320-byte archive
with SHA-256 `4f939e58eea13e25a04627e1c630a25dfd5cac8ef219a165cc7a4d5e3b5fc294`.
It contains the grapheme, word and sentence rules, root and English resources,
and dictionaries for Burmese, Chinese/Japanese, Khmer, Lao and Thai.
Run the staged Node executable with `NODE_ICU_DATA` and `NODE_OPTIONS` unset
to capture the embedded-data reference.
