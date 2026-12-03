# ICU4X segmenter research adapter

This experiment adds an opt-in V8 grapheme iterator backed by a Rust shared
library. V8 retains locale resolution, JavaScript coercion, iterator objects,
and the original input string. Word and sentence segmentation stay on ICU.
The default Node build is unchanged. The opt-in implementation uses the same
locale-invariant ICU4X grapheme rules for every resolved locale.

The prototype uses upstream `icu_segmenter` and `icu_segmenter_data` 2.3.0.
The data package records CLDR 48.2.1, ICU `release-78.1rc`, and LSTM v0.1.0.
Node 26.14.0 contains ICU 78.3 and Unicode 17.0. Matching data versions and an
owned ICU4X producer have not been established. The prototype uses ICU4X's
locale-invariant constructors, so its output is not a claim of locale parity.

On Linux, build the shared library with `RUSTFLAGS='-C target-feature=-crt-static'
cargo build --locked`. Apply `v8.patch` to an extracted Node 26.14.0 source
tree. Copy `icu4x-break-iterator.h` and `node-icu4x.h` into
`deps/v8/src/objects/`. Build Node and set `NODE_EXPERIMENTAL_ICU4X_SEGMENTER`
to the absolute path of the shared library when running it. Node reads the path
at process startup. A missing library
or symbol makes grapheme Segmenter construction fail. Enabling the experiment
on a non-Linux build fails Segmenter construction. Invalid boundaries from the
library terminate the experimental process. The first load result, including a
failure, remains in effect for the process lifetime. Do not use this path in
production.

Run `cargo test --locked` from this directory. Before integration, compare
all three granularities against the corrected Node binary using
`tests/segmenter-contract.cjs` and the relevant Node and V8 suites. Check
UTF-16 offsets, unpaired surrogates, dictionary segmentation, word status,
locale resolution, independent iterators, and containing lookups. Qualify
all supported native targets and the exact linked Node product.
