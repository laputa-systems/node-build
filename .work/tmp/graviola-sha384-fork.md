Node 26.14 exposes SHA3-384 through both createHash and WebCrypto. Graviola 0.4.4 provides incremental SHA3-256 and SHA3-512 contexts. A 48-byte digest needs a 104-byte sponge rate, including when copying a hash halfway through a block.

The consumer branch adds Sha3_384Context to the existing SHA3 sponge. Its tests cover the published abc digest, chunked input and divergent copies around the rate boundary. The separate fork branch based on 0.4.5 also runs the SHA3-384 short and long vectors from the project's pinned CAVP submodule. All 15 SHA3 module tests passed offline with that fixture checkout. [Consumer fix](https://github.com/laputa-systems/graviola/commit/8b96db00a63b22f7be8f3757238d5652bf164666) · [CAVP coverage](https://github.com/laputa-systems/graviola/commit/0ae59d2ee4ef8c5f76c539843b14f97634a19229)

Reproduce in the fork checkout at the CAVP revision.

```sh
git checkout 0ae59d2ee4ef8c5f76c539843b14f97634a19229
git submodule update --init thirdparty/cavp
cargo fetch --locked
cargo test --offline -p graviola mid::sha3::tests --lib
```

The integration in node-build uses additive digest ID 8 and retains existing IDs. The owned-fork branch and this issue hold the candidate for maintainer review.
