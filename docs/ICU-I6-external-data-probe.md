# I6 external data and ELF observation probe

This is review evidence for the published x86-64 Linux binaries, not an I6
removal or release gate. It does not measure the current I5/I6 build. The
node-build main examined was `6ee72721aec0c16fd13ae43275236e5235198c28`.
The published owned release is `e82f968ba3a93a6979a9099b9448ced6dc10cc81`;
its product predates the I5 work. The separate visible link-removal branch was
`154aacd37ccfe935e3965a4609f627aec450eaca`. No unstripped current `node`,
`mksnapshot`, `node_mksnapshot`, or link maps for those revisions were found
in the checked workspace or matching GitHub Actions artifacts. No Node build
was run.

## Inputs and identity

| Input | Source and SHA-256 |
| --- | --- |
| ICU 78.3 little-endian full data archive | [Unicode release](https://github.com/unicode-org/icu/releases/download/release-78.3/icu4c-78.3-data-bin-l.zip): `982619632b78887f1895b063e96e8c3cc7f99283337c8abbd05aa71635de613c` |
| Extracted `icudt78l.dat` | 33,107,232 bytes; `d5cf2a40dccbe471781ec7af85693bff542ff12f0b670c9630c4e72d60714b8b` |
| Owned Node 26.14.0 archive | [node-build x86-64 musl asset](https://github.com/laputa-systems/node-build/releases/download/release-e82f968ba3a93a6979a9099b9448ced6dc10cc81/node-26.14.0-x86_64-unknown-linux-musl.tar.xz): `c05f4617182ab56c699da60e8c633d75427ab73fe9f1c2ad7c1b0a06f05c8537`; extracted `bin/node` `61c3718b2f40c949efac09779353490312a0ea977f53eb9d098aec1f219514df` |
| Stock Node 26.14.0 Linux x64 | [Node distribution](https://nodejs.org/dist/v26.14.0/node-v26.14.0-linux-x64.tar.xz): `9d71dc178e15eb59247e7acfc863b1ad501d0c8feffbec81ff775d43cfb0e8f1`; extracted `bin/node` `60d8c15fd5297c82b93afb606a1031a05abff9d2b7d00dc7db1a280198a774bb` |
| Checkout-local musl loader | [Alpine v3.24 `musl-1.2.6-r3.apk`](https://dl-cdn.alpinelinux.org/alpine/v3.24/main/x86_64/musl-1.2.6-r3.apk), SHA-256 `e142255d0fa397f14318996bc10378093dcc069dc3dd1b6818c8f28a789c21da`; extracted loader `095b047c631447e4fa50401fa7ffce01f678587040d65ba18c574981dc630de5` |

The ICU archive also matched Unicode's published `SHASUM512.txt` entry
`4f0f083fe62c35da76a150498e04230bc2dfba6c07f32781f5173c13c3e1237e4157fa312dabb69909f495b84334f1ef544244268efa667927b20350a1d3d455`.
The extracted data hash above pins the member, rather than relying on its
filename. Node archive hashes were compared with their respective published
SHA-256 lists. The Alpine loader was retrieved from its public package index;
its APK signature was not verified. It was invoked by pathname on the Debian
x86-64 host, and was not installed into the host. These checks do not establish
signature verification or native Alpine qualification.

After verifying the ICU archive hash, extract its data member into the
disposable directory named by `FULL`, and verify the member hash above:

```sh
unzip -p "$ICU_ZIP" icudt78l.dat > "$FULL/icudt78l.dat"
sha256sum "$FULL/icudt78l.dat"
```

## Observed behavior

Run `tests/icu-external-probe.cjs` under `env -i` with `LC_ALL=C`, `TZ=UTC`,
an isolated `HOME`, and `PATH=/usr/bin:/bin`. The historical owned binary was
invoked through the checkout-local musl 1.2.6 loader; stock ran directly. The
missing path did not exist. Env and CLI arms were separate processes.

| Runtime | Default | Missing env / CLI | Full data env / CLI |
| --- | --- | --- | --- |
| Owned small ICU | exit 0, English fallback for `de-DE`, `ar-EG`, Japanese-calendar date | exit 9, `U_FILE_ACCESS_ERROR` | exit 0, localized rows |
| Stock full ICU | exit 0, localized rows | exit 0, unchanged rows | exit 0, unchanged rows |

The full-data owned and stock rows formatted `1234567.89` as `1.234.567,89`
for German and `١٬٢٣٤٬٥٦٧٫٨٩` for Arabic. The Japanese-calendar date was
`令和2年1月2日`. Owned default instead returned `1,234,567.89` and
`January 2, 2020` with `en-US` fallback for those requests. Env and CLI full
data rows agreed. Both binaries report ICU 78.3; `icu_small` is `true` for
owned and `false` for stock.

`strace -yy -e trace=open,openat,read,mmap` showed both runtimes open and
read-only map the exact 33,107,232-byte data file in both full-data arms.
The output contrast demonstrates that the file changes these owned runtime
results. Stock's outputs are already full ICU; the trace demonstrates mapping,
not that the mapped data supplied a particular stock result.

To reproduce the arms with verified extracted inputs, set `OWNED`, `STOCK`,
`LOADER`, `FULL`, `MISSING`, and `HOME_DIR` to absolute paths, with `MISSING`
absent. Use the repository root as the working directory:

```sh
env -i HOME="$HOME_DIR" PATH=/usr/bin:/bin LC_ALL=C TZ=UTC "$LOADER" "$OWNED" tests/icu-external-probe.cjs
env -i HOME="$HOME_DIR" PATH=/usr/bin:/bin LC_ALL=C TZ=UTC NODE_ICU_DATA="$MISSING" "$LOADER" "$OWNED" tests/icu-external-probe.cjs
env -i HOME="$HOME_DIR" PATH=/usr/bin:/bin LC_ALL=C TZ=UTC "$LOADER" "$OWNED" --icu-data-dir="$MISSING" tests/icu-external-probe.cjs
env -i HOME="$HOME_DIR" PATH=/usr/bin:/bin LC_ALL=C TZ=UTC NODE_ICU_DATA="$FULL" "$LOADER" "$OWNED" tests/icu-external-probe.cjs
env -i HOME="$HOME_DIR" PATH=/usr/bin:/bin LC_ALL=C TZ=UTC "$LOADER" "$OWNED" --icu-data-dir="$FULL" tests/icu-external-probe.cjs
```

Repeat with `"$STOCK"` in place of the loader and owned executable. Add
`strace -yy -e trace=open,openat,read,mmap` before the executable to inspect
file mapping, and compare the result to the clean default arm.

## ELF reader witness

The owned executable's dynamic section lists only
`libc.musl-x86_64.so.1`, but `readelf -Ws` shows defined GLOBAL FUNC rows
`u_init_78`, `udata_setCommonData_78`, `u_setDataDirectory_78`, and
`uloc_getDefault_78`, plus a defined GLOBAL OBJECT `icudt78_dat` of 64 bytes.
Each occurs in both symbol tables; duplicates are observations, not distinct
implementations. The 64-byte object is not evidence of a full embedded data
package. A dependency list alone cannot establish static symbol closure.

The pure `tests/icu_elf_reader.xsh` reads generic GNU `readelf -Ws` symbol
rows and `readelf -dW` `DT_NEEDED` rows without deciding whether any symbol
belongs to ICU. `tests/icu_elf_reader_test.xsh` checks a defined function,
defined data object, undefined symbol, a non-NEEDED dynamic row, and both a
musl-only and a dynamic-ICU dependency list. Run the test with the XSH runtime
pinned in usr's `bootstrap/xsh-runtime.lock` at
`cef252cb5906543bdae5792dc9238ffef0334c18`: the x86-64 musl runtime SHA-256
is `5ba7b2e8a5eadfd5e9da28a4b0c489ac2c4b418a2cbc2f091147c6751d33547a`.
`tests/icu_elf_observe.xsh`
accepts two captured text files and prints the observations; it is not an ELF
validator, link-map reader, or pass/fail removal gate. Missing or stripped
symbols and absent link maps cannot prove absence.

For example, set `XSH` to that pinned executable and `WORK` to a disposable
directory, then inspect a binary without filtering on an ICU name:

```sh
LC_ALL=C readelf -Ws "$OWNED" > "$WORK/symbols.txt"
LC_ALL=C readelf -dW "$OWNED" > "$WORK/dynamic.txt"
"$XSH" tests/icu_elf_observe.xsh -- "$WORK/symbols.txt" "$WORK/dynamic.txt" > "$WORK/observations.txt"
"$XSH" tests/icu_elf_reader_test.xsh
```

On a prepared host, capture full symbol tables and link maps for the exact
current I5/I6 `node`, `mksnapshot`, and `node_mksnapshot`, then repeat the
three data arms against that build. Define the removal policy and independent
negative controls before making a release claim.
