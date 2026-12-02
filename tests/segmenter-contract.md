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
