# ICU4X segmenter research adapter

This standalone crate is not linked into Node. It converts UTF-16 input into
segment boundaries and word-status values for comparison with V8's
`Intl.Segmenter` implementation. Its `containing` lookup does not change
iterator state. V8 must still own locale resolution, JavaScript coercion,
iterator objects, and the original input string.

The prototype uses upstream `icu_segmenter` and `icu_segmenter_data` 2.3.0.
The data package records CLDR 48.2.1, ICU `release-78.1rc`, and LSTM v0.1.0.
Node 26.14.0 contains ICU 78.3 and Unicode 17.0. Matching data versions and an
owned ICU4X producer have not been established. The prototype uses ICU4X's
locale-invariant constructors, so its output is not a claim of locale parity.

Run `cargo test --locked` from this directory. Before integration, compare
all three granularities against the corrected Node binary using
`tests/segmenter-contract.cjs` and the relevant Node and V8 suites. Check
UTF-16 offsets, unpaired surrogates, dictionary segmentation, word status,
locale resolution, independent iterators, and containing lookups. Qualify
all supported native targets and the exact linked Node product.
