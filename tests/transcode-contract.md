# Buffer transcoding contract

`transcode-contract.cjs` hashes 6,850 ordered results from stock Node 26.14.0.
The published repaired small-ICU binary produces the same digest. Each result
includes the input bytes, source and target encodings, and output bytes or the
public error code, errno and message. It covers all four encodings, empty and
offset input views, unsupported encodings, malformed UTF-8, isolated UTF-16
surrogates, odd byte lengths, BOMs and unmappable default ignorables.
