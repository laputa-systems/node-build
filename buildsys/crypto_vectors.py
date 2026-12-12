from __future__ import annotations

import hashlib
import hmac
import json
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path


class VectorError(Exception):
    pass


MARKER_ENV = "GRAVIOLA_SHIM_MARKER"
FIXTURE = Path("crypto") / "divert-vectors.js"
RANDOM_TAG = "random"
UNSUPPORTED = "ERR_OSSL_EVP_UNSUPPORTED"
INVALID_SCRYPT = "ERR_CRYPTO_INVALID_SCRYPT_PARAMS"
RUN_TIMEOUT = 120
DIGEST_INFO_SHA256 = "3031300d060960864801650304020105000420"
GCM_PLAIN = (
    "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
    "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39"
)
GCM128_SEALED = (
    "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
    "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091"
    "5bc94fbc3221a5db94fae95ae7121a47"
)
GCM256_SEALED = (
    "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
    "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"
    "76fc6ece0f4e1768cddf8853bb2d551b"
)
CHACHA_PLAIN = (
    b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, "
    b"sunscreen would be it."
).hex()
CHACHA_SEALED = (
    "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
    "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
    "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
    "3ff4def08e4b7a9de576d26586cec64b6116"
    "1ae10b594f09e26a7e902ecbd0600691"
)
HKDF_RFC5869_1 = (
    "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
)
PBKDF2_RFC7914_1 = (
    "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"
    "49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"
)
HMAC_SHA256_RFC4231_2 = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
SHA256_ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
SHA384_ABC = (
    "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
)


@dataclass(frozen=True)
class Served:
    tags: frozenset[str]
    output: str


@dataclass(frozen=True)
class ServedRandom:
    length: int


@dataclass(frozen=True)
class Refused:
    code: str | None
    tags: frozenset[str]


type Expectation = Served | ServedRandom | Refused


@dataclass(frozen=True)
class Outcome:
    output: str | None
    error_code: str | None
    errored: bool
    tags: frozenset[str]


def pattern() -> bytes:
    return bytes((index * 31 + 7) & 0xFF for index in range(1 << 20))


def hkdf(name: str, ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    prk = hmac.new(salt or bytes(hashlib.new(name).digest_size), ikm, name).digest()
    okm = b""
    block = b""
    counter = 1
    while len(okm) < length:
        block = hmac.new(prk, block + info + bytes([counter]), name).digest()
        okm += block
        counter += 1
    return okm[:length]


def served(tag: str, output: str) -> Served:
    return Served(frozenset({tag}), output)


def refused(code: str | None, *tags: str) -> Refused:
    return Refused(code, frozenset(tags))


def expectations() -> dict[str, Expectation]:
    data = pattern()
    expected: dict[str, Expectation] = {
        "rsa-oaep-wycheproof": served("rsa-oaep", "313233343030"),
        "rsa-oaep-classic": served("rsa-oaep", "6f776e6564204f414550"),
        "rsa-oaep-sha3-384": served("rsa-oaep", "6f776e6564204f414550"),
        "rsa-oaep-webcrypto": Served(frozenset({"rsa-key", "rsa-oaep"}), "6f776e6564204f414550"),
        "rsa-oaep-wrong-label": refused("ERR_OSSL_RSA_OAEP_DECODING_ERROR"),
        "aes-128-cbc-stream": served("aes-128-cbc", "7649abac8119b246cee98e9b12e9197d"),
        "aes-192-cbc-stream": served("aes-192-cbc", "4f021db243bc633d7178183a9fa071e8"),
        "aes-256-cbc-stream": served("aes-256-cbc", "f58c4c04d6e5f1ba779eabfb5f7bfbd6"),
        "aes-128-cbc-decrypt": served("aes-128-cbc", "6bc1bee22e409f96e93d7e117393172a"),
        "aes-192-cbc-decrypt": served("aes-192-cbc", "6bc1bee22e409f96e93d7e117393172a"),
        "aes-256-cbc-decrypt": served("aes-256-cbc", "6bc1bee22e409f96e93d7e117393172a"),
        "aes-128-cbc-subtle": served("aes-128-cbc", "7649abac8119b246cee98e9b12e9197d8964e0b149c10b7b682e6e39aaeb731c"),
        "aes-192-cbc-subtle": served("aes-192-cbc", "4f021db243bc633d7178183a9fa071e8a647f1643b94812a175a13c8fa2014b2"),
        "aes-256-cbc-subtle": served("aes-256-cbc", "f58c4c04d6e5f1ba779eabfb5f7bfbd6485a5c81519cf378fa36d42b8547edc0"),
        "aes-128-cbc-bad-padding": refused("ERR_OSSL_BAD_DECRYPT", "aes-128-cbc"),
        "aes-192-cbc-bad-padding": refused("ERR_OSSL_BAD_DECRYPT", "aes-192-cbc"),
        "aes-256-cbc-bad-padding": refused("ERR_OSSL_BAD_DECRYPT", "aes-256-cbc"),
        **{f"retired-option-{name}-{source}": refused("ERR_CRYPTO_UNSUPPORTED_OPERATION")
           for name in ("openssl-config", "openssl-shared-config", "openssl-legacy-provider", "enable-fips",
                        "force-fips", "secure-heap", "secure-heap-min", "normalized", "negated")
           for source in ("argv", "env")},
        **{f"fips-indicator-events-option-accepted-{source}": Served(frozenset(), "6f6b")
           for source in ("argv", "env")},
        "openssl-config-env-ignored": Served(frozenset(), "6f6b"),
        "openssl-ca-option-accepted": Served(frozenset(), "6f6b"),
        "retired-options-hidden": Served(frozenset(), "6f6b"),
        **{f"retired-mac-{name}": refused("ERR_CRYPTO_UNSUPPORTED_OPERATION") for name in (
            "KMAC128", "kmac-128", "KMAC256", "kmac-256", "2.16.840.1.101.3.4.2.19",
            "2.16.840.1.101.3.4.2.20",
        )},
        **{f"retired-webcrypto-{name}": refused("NotSupportedError") for name in (
            "KMAC128", "KMAC256", "TurboSHAKE128", "TurboSHAKE256", "KT128", "KT256",
        )},
        "retired-macs-hidden": Served(frozenset(), "6f6b"),
        "retired-rsa-v15-encrypt": refused("ERR_CRYPTO_UNSUPPORTED_OPERATION", "rsa-key", "x509:new", "x509:spki"),
        "retired-rsa-v15-decrypt": refused("ERR_CRYPTO_UNSUPPORTED_OPERATION", "rsa-key"),
        "rsa-oaep-roundtrip": Served(frozenset({"rsa-key", "rsa-oaep", "x509:new", "x509:spki"}), "6f6b"),
        **{f"retired-keygen-{prefix}{name}": refused("ERR_CRYPTO_UNSUPPORTED_OPERATION")
           for prefix in ("", "async-") for name in (
               "dh", "dsa", "ed448", "x448", "ml-dsa-44", "ml-dsa-65", "ml-dsa-87",
               "ml-kem-512", "ml-kem-1024", "ec",
           )},
        **{f"retired-{name}": refused("ERR_CRYPTO_UNSUPPORTED_OPERATION") for name in (
            "dh-create", "dh-constructor", "dh-group", "dh-get", "dh-group-constructor",
            "secp256k1-ecdh", "secp256k1-convert", "secp256k1-convert-empty",
        )},
        "retired-secp256k1-hidden": Served(frozenset(), "6f6b"),
        "explicit-curve-import-prime256v1": Served(frozenset(), "6f6b"),
        "explicit-curve-import-secp384r1": Served(frozenset(), "6f6b"),
        "x25519-keygen-available": Served(frozenset({"x25519-generate"}), "6f6b"),
        **{f"retired-web-keygen-{name}": refused("NotSupportedError") for name in (
            "Ed448", "X448", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "ML-KEM-512",
            "ML-KEM-1024", "MLKEM1024-P384",
        )},
        **{f"retired-import-{part}-{name}": refused("ERR_CRYPTO_UNSUPPORTED_OPERATION")
           for part in ("private", "public", "public-from-private") for name in (
               "dh", "dsa", "ed448", "x448", "ec", "ec-explicit", "sm2", "ml-dsa-44", "ml-dsa-65", "ml-dsa-87",
               "ml-kem-512", "ml-kem-1024",
           )},
        **{f"retired-import-raw-{part}-{name}": refused("ERR_CRYPTO_UNSUPPORTED_OPERATION")
           for part in ("private", "public") for name in ("ec", "x448", "ed448")},
        **{f"retired-import-jwk-{part}-{name}": refused("ERR_CRYPTO_UNSUPPORTED_OPERATION")
           for part in ("private", "public") for name in ("x448", "ed448")},
        "retired-dsa-sign-pem": refused("ERR_CRYPTO_UNSUPPORTED_OPERATION"),
        "retired-x448-derive-pem": refused("ERR_CRYPTO_UNSUPPORTED_OPERATION"),
        "retired-x509-public-key": refused("ERR_CRYPTO_UNSUPPORTED_OPERATION", "x509:new", "x509:spki"),
        "retired-ec-key-alias-X448": refused("ERR_CRYPTO_UNSUPPORTED_OPERATION"),
        "retired-ec-key-alias-ED448": refused("ERR_CRYPTO_UNSUPPORTED_OPERATION"),
        **{f"retired-ec-curve-{curve}": refused("ERR_CRYPTO_UNSUPPORTED_OPERATION") for curve in (
            "SM2", "sm2", "SECP256K1", "1.3.132.0.10", "1.2.156.10197.1.301",
        )},
        "retired-sm2-ecdh": refused("ERR_CRYPTO_UNSUPPORTED_OPERATION"),
        "retired-sm2-convert": refused("ERR_CRYPTO_UNSUPPORTED_OPERATION"),
        "retired-sm2-gost-hidden": Served(frozenset(), "6f6b"),
        **{f"fips-{name}-off": Served(frozenset(), "00") for name in (
            "get", "set", "property-get", "property-set",
        )},
        "retired-gost-keygen": refused("ERR_INVALID_ARG_VALUE"),
        "retired-gost-hash": refused(None),
        **{f"retired-{name}": refused("ERR_CRYPTO_UNSUPPORTED_OPERATION") for name in (
            "prime-sync", "prime-async", "pkcs12", "key-store", "engine", "secure-heap", "fips-enable",
            "fips-property-enable",
            "spkac-static-verifySpkac", "spkac-instance-verifySpkac",
            "spkac-static-exportPublicKey", "spkac-instance-exportPublicKey",
            "spkac-static-exportChallenge", "spkac-instance-exportChallenge",
        )},
        "argon2d-rfc9106": served("argon2d", "512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb"),
        "argon2i-rfc9106": served("argon2i", "c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8"),
        "argon2id-rfc9106": served("argon2id", "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"),
        "argon2id-async": served("argon2id", "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"),
        "argon2id-subtle": served("argon2id", "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"),
        "argon2id-long-data": served("argon2id", "0406a6c97aa1a139edd5fc0f6629758294ff915e397de0a4f01d969c4e051029"),
        "aes-128-gcm-stream": served("aes-128-gcm", GCM128_SEALED),
        "aes-256-gcm-stream": served("aes-256-gcm", GCM256_SEALED),
        "chacha20-poly1305-stream": served("chacha20-poly1305", CHACHA_SEALED),
        "sha256-abc": served("sha256", SHA256_ABC),
        "sha384-abc": served("sha384", SHA384_ABC),
        "sha512-abc": served("sha512", (
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
            "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f")),
        "sha3-256-abc": served("sha3-256", "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"),
        "sha3-384-abc": served("sha3-384", "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25"),
        "sha3-512-abc": served("sha3-512", (
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e"
            "10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0")),
        "sha256-copy": served("sha256", SHA256_ABC),
        "sha256-oneshot": served("sha256", SHA256_ABC),
        "sha384-subtle": served("sha384", SHA384_ABC),
        "sha3-384-subtle": served("sha3-384", "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25"),
        "hmac-sha256-rfc4231-2": served("hmac-sha256", HMAC_SHA256_RFC4231_2),
        "hmac-sha384-rfc4231-2": served("hmac-sha384", (
            "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e"
            "8e2240ca5e69e2c78b3239ecfab21649")),
        "hmac-sha512-rfc4231-2": served("hmac-sha512", (
            "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554"
            "9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737")),
        "hmac-sha256-rfc4231-6": served("hmac-sha256",
                                        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"),
        "hmac-sha512-stream": served("hmac-sha512", hmac.new(data[:200], data, "sha512").hexdigest()),
        "hmac-sha256-subtle": served("hmac-sha256", HMAC_SHA256_RFC4231_2),
        "aes-128-gcm-encrypt": served("aes-128-gcm", GCM128_SEALED),
        "aes-128-gcm-decrypt": served("aes-128-gcm", GCM_PLAIN),
        "aes-256-gcm-encrypt": served("aes-256-gcm", GCM256_SEALED),
        "aes-256-gcm-decrypt": served("aes-256-gcm", GCM_PLAIN),
        "chacha20-poly1305-encrypt": served("chacha20-poly1305", CHACHA_SEALED),
        "chacha20-poly1305-decrypt": served("chacha20-poly1305", CHACHA_PLAIN),
        "aes-256-gcm-subtle-encrypt": served("aes-256-gcm", GCM256_SEALED),
        "aes-256-gcm-subtle-decrypt": served("aes-256-gcm", GCM_PLAIN),
        "chacha20-poly1305-subtle-encrypt": served("chacha20-poly1305", CHACHA_SEALED),
        "random-bytes": ServedRandom(64),
        "random-subtle": ServedRandom(64),
        "pbkdf2-sha256-rfc7914-1": served("pbkdf2-sha256", PBKDF2_RFC7914_1),
        "pbkdf2-sha256-rfc7914-2": served("pbkdf2-sha256", (
            "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56"
            "a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d")),
        "pbkdf2-sha256-async": served("pbkdf2-sha256", PBKDF2_RFC7914_1),
        "pbkdf2-sha384-stream": served("pbkdf2-sha384",
                                       hashlib.pbkdf2_hmac("sha384", data[:97], data[97:160], 3, 100).hex()),
        "pbkdf2-sha512-stream": served("pbkdf2-sha512",
                                       hashlib.pbkdf2_hmac("sha512", data[:300], data[300:333], 5, 130).hex()),
        "scrypt-rfc7914-1": served("scrypt", (
            "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442"
            "fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906")),
        "scrypt-rfc7914-2": served("scrypt", (
            "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b373162"
            "2eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640")),
        "scrypt-maxmem-exact": served("scrypt", hashlib.scrypt(
            b"a", salt=b"b", n=16384, r=8, p=1, maxmem=64 * 1024 * 1024, dklen=16).hex()),
        "hkdf-sha256-rfc5869-1": served("hkdf-sha256", HKDF_RFC5869_1),
        "hkdf-sha256-rfc5869-3": served("hkdf-sha256", (
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8")),
        "hkdf-sha512-stream": served("hkdf-sha512", hkdf("sha512", data[:80], data[80:160], data[160:240], 255).hex()),
        "hkdf-sha256-subtle": served("hkdf-sha256", HKDF_RFC5869_1),
        "rsa-sha256-digestinfo": Served(
            frozenset({"sha256", "rsa-key", "rsa-signature", "x509:new", "x509:spki"}),
            DIGEST_INFO_SHA256 + SHA256_ABC),
        "sha1-abc": served("sha1", "a9993e364706816aba3e25717850c26c9cd0d89d"),
        "hmac-md5-rfc2202-2": served("hmac-md5", "750c783e6ab0b503eaa86e310a5db738"),
        "sha1-sign-refused": refused("ERR_CRYPTO_INVALID_DIGEST"),
        "md5-sign-refused": refused("ERR_CRYPTO_INVALID_DIGEST"),
        "md5-copy": served("md5", "900150983cd24fb0d6963f7d28e17f72"),
        "sha1-subtle": served("sha1", "a9993e364706816aba3e25717850c26c9cd0d89d"),
        "md5-abc": served("md5", "900150983cd24fb0d6963f7d28e17f72"),
        "hmac-sha1-rfc2202-2": served("hmac-sha1", "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"),
        "pbkdf2-sha1-rfc6070-1": served("pbkdf2-sha1", "0c60c80f961f0e71f3a9b524af6012062fe037a6"),
        "pbkdf2-sha1-rfc6070-2": served("pbkdf2-sha1", "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957"),
        "hkdf-sha1-rfc5869-4": served("hkdf-sha1",
            "085a01ea1b10f36933068b56efa5ad81a4f14b822f5b091568a9cdd4f155fda2c22e422478d305f3f896"),
        "sha224-refused": refused(UNSUPPORTED),
        "shake256-refused": refused(UNSUPPORTED),
        "sha512-256-oneshot-refused": refused(UNSUPPORTED),
        "sha3-256-copy": served("sha3-256", (
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
            "3444589bf07f8151b9e2071d967834b6f237466fd220f923b7eb079ca316284c")),
        "sha3-384-copy": served("sha3-384", (
            "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b2"
            "98d88cea927ac7f539f1edf228376d25"
            "5743fd6a6f36adf61715be2db7581083cc63191bad504b7276fec0547c7db264"
            "8df76efa45279839366ec7be5dbe4bca")),
        "sha3-512-copy": served("sha3-512", (
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e"
            "10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
            "c8b69b247f3f6cf9e3fd434ee2d84a265add121c3599b725ca4d7c637a4ae43d"
            "a6520c054cb24559d83b97583ec339cf621d058317a68350a618492f2d933491")),
        "hmac-sha224-refused": refused(UNSUPPORTED),
        "hmac-sha3-256-refused": refused(UNSUPPORTED),
        "pbkdf2-sha224-refused": refused(UNSUPPORTED),
        "hkdf-sha224-refused": refused(UNSUPPORTED),
        "aes-256-gcm-iv16-refused": refused(UNSUPPORTED),
        "aes-128-gcm-iv16-decrypt-refused": refused(UNSUPPORTED),
        "aes-192-gcm-refused": refused(UNSUPPORTED),
        "aes-256-gcm-tag12-refused": refused(None, "aes-256-gcm"),
        "aes-256-gcm-subtle-tag96-refused": refused("OperationError", "aes-256-gcm"),
        "aes-256-gcm-tampered-refused": refused(None, "aes-256-gcm"),
        "aes-256-gcm-missing-tag-refused": refused(None, "aes-256-gcm"),
        "scrypt-n3-refused": refused(INVALID_SCRYPT),
        "scrypt-maxmem-short-refused": refused(INVALID_SCRYPT),
    }
    for algorithm in ("sha256", "sha384", "sha512", "sha3-256", "sha3-384", "sha3-512"):
        expected[f"{algorithm}-stream"] = served(algorithm, hashlib.new(algorithm.replace("-", "_"), data).hexdigest())
    return expected


def parse_report(text: str) -> dict[str, Outcome]:
    try:
        raw: object = json.loads(text)
    except ValueError as error:
        raise VectorError(f"vector report is not JSON: {error}") from error
    if not isinstance(raw, dict):
        raise VectorError("vector report is not an object")
    outcomes: dict[str, Outcome] = {}
    for name, entry in raw.items():
        if not isinstance(entry, dict):
            raise VectorError(f"{name}: malformed entry")
        output, error, tags = entry.get("output"), entry.get("error"), entry.get("tags")
        if output is not None and not isinstance(output, str):
            raise VectorError(f"{name}: malformed output")
        if not isinstance(tags, list) or not all(isinstance(tag, str) for tag in tags):
            raise VectorError(f"{name}: malformed tags")
        code: object = None
        if error is not None:
            if not isinstance(error, dict):
                raise VectorError(f"{name}: malformed error")
            code = error.get("code")
            if code is not None and not isinstance(code, str):
                raise VectorError(f"{name}: malformed error code")
        outcomes[name] = Outcome(output, code, error is not None, frozenset(tags))
    return outcomes


def violation(expectation: Expectation, outcome: Outcome) -> str | None:
    shim_tags = outcome.tags - {RANDOM_TAG}
    match expectation:
        case Served(tags=tags, output=output):
            if outcome.errored:
                return f"failed with {outcome.error_code}"
            if outcome.output != output:
                return f"output {outcome.output} != {output}"
            if shim_tags != tags:
                return f"shim served {sorted(shim_tags)}, expected {sorted(tags)}"
        case ServedRandom(length=length):
            if outcome.errored or outcome.output is None:
                return f"failed with {outcome.error_code}"
            if len(outcome.output) != 2 * length or set(outcome.output) == {"0"}:
                return f"random output has the wrong shape: {outcome.output}"
            if RANDOM_TAG not in outcome.tags or shim_tags:
                return f"shim served {sorted(outcome.tags)}, expected only {RANDOM_TAG}"
        case Refused(code=code, tags=tags):
            if not outcome.errored:
                return f"unserved shape succeeded with output {outcome.output}"
            if code is not None and outcome.error_code != code:
                return f"error code {outcome.error_code} != {code}"
            if shim_tags != tags:
                return f"shim served {sorted(shim_tags)}, expected {sorted(tags)}"
    return None


def evaluate(outcomes: dict[str, Outcome], expected: dict[str, Expectation]) -> list[str]:
    failures = [f"{name}: missing from report" for name in sorted(expected.keys() - outcomes.keys())]
    failures += [f"{name}: unexpected case" for name in sorted(outcomes.keys() - expected.keys())]
    for name in sorted(expected.keys() & outcomes.keys()):
        problem = violation(expected[name], outcomes[name])
        if problem is not None:
            failures.append(f"{name}: {problem}")
    return failures


def check(node: Path, work: Path, fixtures: Path) -> str:
    directory = work / "crypto-divert"
    directory.mkdir(parents=True, exist_ok=True)
    marker = directory / "shim-marker.log"
    marker.unlink(missing_ok=True)
    env = dict(os.environ)
    env[MARKER_ENV] = str(marker)
    completed = subprocess.run(
        [str(node), str(fixtures / FIXTURE), str(fixtures)],
        cwd=directory, env=env, capture_output=True, text=True, timeout=RUN_TIMEOUT, check=False,
    )
    if completed.returncode != 0:
        raise VectorError(f"vector fixture exited {completed.returncode}: {completed.stderr}")
    expected = expectations()
    failures = evaluate(parse_report(completed.stdout), expected)
    if failures:
        raise VectorError("; ".join(failures))
    served_count = sum(1 for item in expected.values() if isinstance(item, Served | ServedRandom))
    refused_count = sum(1 for item in expected.values() if isinstance(item, Refused))
    return f"{served_count} successful, {refused_count} refused"
