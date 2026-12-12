from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tomllib
from pathlib import Path
from typing import TypedDict

from buildlib import hashing, locks

from buildsys import node_patches, recipes, rustls
from buildsys.bootstrap import DoctorFinding
from buildsys.rustls import TOOLCHAIN


class CryptoShimError(Exception):
    pass


LIBRARY = "graviola_node_shim"
CRATE_ROLE = "crate"
GRAVIOLA_CRATE = "graviola-0.4.4"
GRAVIOLA_FILE = "src/mid/sha3.rs"
GRAVIOLA_PATCH = Path("patches/graviola/0001-sha3-copy.patch")
GRAVIOLA_ORIGINAL_SHA256 = "212db37775cc314d8c357965259490fe8b3ddc55665b77496ffd504aa5fa0ece"
GRAVIOLA_PATCHED_SHA256 = "59118a78425d9c450fd83b579e15725940851517993c0ba3a9c14f5e2169f727"
GRAVIOLA_STREAM_PATCH = Path("patches/graviola/0002-streaming-aead.patch")
RUSTLS_GRAVIOLA_CRATE = "rustls-graviola-0.4.0"
RUSTLS_GRAVIOLA_PATCH = Path("patches/rustls-graviola/0001-zeroize-key-der.patch")
RUSTLS_GRAVIOLA_FILES = {
    "Cargo.toml": ("205e6861d8fdda36e6670d0f45a6d6c2dee158818f662b2c7b4903ae155241b8", "af9b178e57ca2434c2253d43e8a6a2e5fd39e88f40b918cf96d910eba0646e33"),
    "src/sign.rs": ("572e7304260bd21907ee6c95b5c7b62cc6e0c4719ddfc0e568f27be0b58a2bc4", "0e7b10fab7ec74a4a01165ce54cc3ca9ebaccaf9127f822001ba70661e4b953b"),
}
PKCS5_CRATE = "pkcs5-0.8.1"
PKCS5_FILE = "src/pbes2/encryption.rs"
PKCS5_PATCH = Path("patches/pkcs5/0001-zeroize-derived-key.patch")
PKCS5_ORIGINAL_SHA256 = "67fe07d1f37a41319a8aa6636ce4b49bdf12c84d00215c9f2490c53748885366"
PKCS5_PATCHED_SHA256 = "82840e107eb4f0806aadaa10783b0f13059692ca454689912eb8fb0f87a0fa50"
PBE_SECRET_PATCHES = (
    ('scrypt-0.12.0', 'src/lib.rs', Path('patches/pbe-secrets/0001-scrypt-workspace.patch'), '7f4b4980471bbf6039c4b66e16e1a77967fd3c2c2826768b62274c51ca019008', 'b5a529b3a59f730a20ee32b80577f0604413ae1d2fb672eb1ee359a8272a4aa8'),
    ('scrypt-0.12.0', 'src/block_mix/soft.rs', Path('patches/pbe-secrets/0002-scrypt-soft.patch'), 'a7a626e8a1b4027693afe01466f79f48f427725d1df8cce35243bab7a40b1b29', '17fbfe074bd2e786d13ae8b282314ea912c2ec52a58e0652fd4ffdae62236c53'),
    ('hmac-0.13.0', 'src/utils.rs', Path('patches/pbe-secrets/0003-hmac-key.patch'), 'c319019fd2a948f0afdab177281136358e423c2d25d2d11740a84d56da529bda', '36d276324f97c818422c9554d24464b8768538091c45ba1aabd666e5f86e38e6'),
    ('hmac-0.13.0', 'src/block_api.rs', Path('patches/pbe-secrets/0004-hmac-pad.patch'), '168036c0f18746d5b1bbc11e3223d56f90c3b1a0ae1310d65124ec8d251797ad', '80ba57f1c15b8fb94c57a680d34a3bfa2c9d0d2a3cdd7061c8561c80609e1a39'),
    ('pbkdf2-0.13.0', 'src/lib.rs', Path('patches/pbe-secrets/0005-pbkdf2-block.patch'), '9128708257100968ab127070d315352134c01e819bd618f2e21a0b1bb0ee333d', 'a5f7b2b885cd5c3b3674de0566e015f0be90f8596ca3cbcd921e81abb13031b0'),
)
GRAVIOLA_ED25519_PATCH = Path("patches/graviola/0003-ed25519-validation.patch")
GRAVIOLA_ED25519_FILES = {
    "src/high/ed25519.rs": (
        "d71d0e4db4b239e81f4742339bb59e8e82ab025f4d638df4b92e9832371d47b0",
        "3fdee4bf953c71305ed9cf8468526dbef6ef70a02829f3b027c92ec7cf805688"),
    "src/mid/ed25519.rs": (
        "f66e8f9a46e044c1e323d74d427f8d906b0d60da8712928e8d9bc10fe245f590",
        "28e5afa30155f6df84c58e11bc5b17f0c76d23a79da2757ebd06a6b17e4d1e1b"),
}
GRAVIOLA_STREAM_FILES = {
    "src/lib.rs": ("2bce98acc0f8e7ed0c20f25841ec1d6ed71bd44fc62232371223bb8f8d82cadc", "4dd5c0882f6ce8cefc81a90d0e3638ed12778a8d0604ff72a3cb6d4061cca6bc"),
    "src/low/aarch64/ghash.rs": ("0980dd7d7f129b644327608c36d94c4036ad5a83b2807b5a631d2068ef63d7c8", "ddbe5f579c068ac1e67e6925d85ebd6b9809b1f2fc2f833cd7a101e3af603240"),
    "src/low/generic/blockwise.rs": ("976dedf22bf826a062267391c5b8d7a928479287bf5b274c05bb6d53576dc2c8", "727c08d02f17b7760f70d6e6a454e7f21d13506f1357b483819fdc001d36a932"),
    "src/low/generic/ghash.rs": ("6cc8c80a913216941ef4d25885e43e16705045ed8181aee733ba41dafd6de07c", "d1d0b11addd5245985f71a12390a23885fc23617a383f90bbcf6875ca5b9523e"),
    "src/low/generic/poly1305.rs": ("54b9bfa2fc68b38d9880259d8bf82e320590a50cd6c929f42aab15feb57366e3", "f93771b515e5a2bf358a06b4659065cc6f2609d2df7ec85a8d9d439a117a41f5"),
    "src/low/x86_64/ghash.rs": ("670e04d54b4f8fd2ce93ab8c5abf9369c449dc8a5a4def9598032f290e99205c", "cf6a2c35e21f54495521c416ac632fb5734297454068f46ce082b4cce139bfb8"),
    "src/mid/aes_gcm.rs": ("9a1ae21d350f5fe9d172ad44d57ed7f8caa782ee39770c1080c4ab490714cafd", "7d08e4069856eada1c67065e942a6aa37db7e0f0414eb11b69d6b6875e1cd3ea"),
    "src/mid/chacha20poly1305.rs": ("0f511396fe44f0a24263f3207029d5c6328b221953edf5de7d51a0fd0513771e", "bb2fa378cdfe90ff9325a62cda5afc98e3671117b553a6974a76500305caf8b5"),
}
GRAVIOLA_RSA_PATCH = Path("patches/graviola/0003-rsa-oaep.patch")
GRAVIOLA_RSA_KEYS_PATCH = Path("patches/graviola/0004-rsa-keys-signatures.patch")
GRAVIOLA_RSA_KEYS_OVERLAY = Path("overlays/graviola/src/high/rsa_prehashed.rs")
GRAVIOLA_RSA_KEYS_OVERLAY_SHA256 = "cb0c7bfa67a71e0df02c8a700a221e19f267ec9a2f98691aa8961c50ba9c65f2"
GRAVIOLA_RSA_LEGACY_PATCH = Path("patches/graviola/0009-rsa-legacy-import.patch")
GRAVIOLA_RSA_LEGACY_FILES = {'src/high/oaep.rs': ('e97c3408e8fb71b633d6b41a4a9af890daa887b805fd7ebc25f9910924f70a42',
                      'e94475c4e46da9142fd1a813bca52d25fb384361750b6b45f488afd608406231'),
 'src/high/rsa.rs': ('db09b006f83a073fab877397b7d75b6c7216a057871888fe9b3c542ec995b04a',
                     'db6f91f9d71873d24292d3bc481ede2051214908e905236bb129b5d86db226bf'),
 'src/high/rsa_prehashed.rs': ('cb0c7bfa67a71e0df02c8a700a221e19f267ec9a2f98691aa8961c50ba9c65f2',
                               '36f844961f636a0c7deeaad8da9a784731e9dc4be267e4764673ea6f749143bb'),
 'src/low/posint.rs': ('36e48feab69c9028a92fd0292de5c96d80789976df9851dc34b0f7e615be8f06',
                       'b68ff83caada39fbd19de250f59fb0d29815f932e083583208d137360394fa79'),
 'src/mid/rsa_priv.rs': ('f94adf8864fd18c7670104c5a5b39f09bfcf7d2bd895302b4f495d1fa95f3574',
                         '72908a348b4d03bde7b8dc8b9a615a47ee9ff2451442d79991244adc2ecd3c8f'),
 'src/mid/rsa_pub.rs': ('06e64cdbe47bfe17ef21de95631aa3adaf414110412ac54d5df087d51e5dc6a6',
                        'a85f18f34ac0721c67752975a96b67a3c65500b315cf85881dd819e9daf9c519')}
GRAVIOLA_LEGACY_FACTOR_PATCH = Path("patches/graviola/0014-rsa-legacy-small-factors.patch")
GRAVIOLA_LEGACY_FACTOR_FILES = {
    "src/mid/rsa_priv.rs": ("ec9b7b03b6bd6119aed6ee2d6b38729cf49e9187493bda3e2a0af594f75e87f5", "f96fae5c2cad993a6be6c4acefdce1a95dc8223d87cc11e174a2cb264e2223b6"),
    "src/mid/rsa_priv/generate.rs": ("140f1d2be2b5fac6678a89fbd769d4fc626f2fd8b71ae353baa0cd4fcaf6c412", "42e3748381f0b55ffb39616b249d03c53ac85e794127940c3d4232fd286a3959"),
}
GRAVIOLA_WIDE_EXPONENT_PATCH = Path("patches/graviola/0011-rsa-wide-exponent.patch")
GRAVIOLA_WIDE_EXPONENT_FILES = {'src/mid/rsa_pub.rs': ('a85f18f34ac0721c67752975a96b67a3c65500b315cf85881dd819e9daf9c519', 'fd98ba9afb00ecc5377a90646c2ddf21a5d9ff27c4315951c9a568b1aea5625f'), 'src/mid/rsa_priv.rs': ('72908a348b4d03bde7b8dc8b9a615a47ee9ff2451442d79991244adc2ecd3c8f', 'ec9b7b03b6bd6119aed6ee2d6b38729cf49e9187493bda3e2a0af594f75e87f5'), 'src/high/rsa.rs': ('db6f91f9d71873d24292d3bc481ede2051214908e905236bb129b5d86db226bf', '90d4f2bcd6f7b1ed35b986f6948adfdcfb8e4b10901b2e475d97be1a3e4eb388'), 'src/low/posint.rs': ('b68ff83caada39fbd19de250f59fb0d29815f932e083583208d137360394fa79', 'e188fd9e2b516743f06d724430d0d649980ff6a8b46b9681c56e7a78704108ca')}
GRAVIOLA_PRIME_PATCH = Path("patches/graviola/0015-public-prime-check.patch")
GRAVIOLA_PRIME_OVERLAY = Path("overlays/graviola/src/high/prime.rs")
GRAVIOLA_PRIME_OVERLAY_SHA256 = "ae1cb580907e93a824b0acbb924b3258eb5c4bbe5b5376d4a1b3f118a182a28e"
GRAVIOLA_PRIME_FILES = {
    "src/high/mod.rs": ("370f8e85b55b666206a81b4dc3a0958cc72cbf8a592800bc1e8fac1846b1bb6d", "ad41f16d814022e967419de1f90cdfa78b43f981d8f578ec088ec54eaa545333"),
    "src/lib.rs": ("39607b82fe03e73111625042379eb5eb73eeccc5b3a15321181d062e99a4efe6", "ed7635a87c1f124ba4b802639bbc7450e010028922d2076d7bf6f177b5205bbd"),
}
GRAVIOLA_ECDSA_PATCH = Path("patches/graviola/0006-ecdsa-prehashed.patch")
GRAVIOLA_ECDSA_FILES = {
    "src/high/ecdsa.rs": ("af417795af2e57af28955d1a4a8f95e1bbe9bba732250819d9c94e2bfc6f8fde", "a1da8b25b0082c92d765ec42ec7d6beb4aeca3cf43cc212559772130495545fb"),
}
GRAVIOLA_MLKEM_PATCH = Path("patches/graviola/0005-mlkem-key-import.patch")
GRAVIOLA_MLKEM_FILES = {
    "src/mid/mlkem768.rs": ("b1284cf2f117a489e60553a822f27044f3ac7fd8f22b916011b03a862e0ad28d", "196ce0d8ee3d45b12c1d22e5ac35f6d3ff20bca74f8b5e0b157f1eb81f85cac3"),
}
GRAVIOLA_RSA_KEYS_FILES = {'src/high/mod.rs': ('0b0f9cf0e3d8b1ad6916ecc71557a1430c5efa9b51ae9727bb58dcfd54928061', '370f8e85b55b666206a81b4dc3a0958cc72cbf8a592800bc1e8fac1846b1bb6d'), 'src/high/oaep.rs': ('2a50434237ac403078d75e8d34aec13f8cc147a83a1ea779db3ec755585f79fc', 'e97c3408e8fb71b633d6b41a4a9af890daa887b805fd7ebc25f9910924f70a42'), 'src/high/rsa.rs': ('ebd5ddcc4dc793b349cab0d4192dbb2df43c5913846d1171804577d34def19ca', 'db09b006f83a073fab877397b7d75b6c7216a057871888fe9b3c542ec995b04a'), 'src/lib.rs': ('68e6f8e7a5c393c0d11475a53c2a0e58290d6f6bc85b3aa91a40412c6a480da2', '39607b82fe03e73111625042379eb5eb73eeccc5b3a15321181d062e99a4efe6'), 'src/mid/rsa_priv.rs': ('ffb17907c7263c04590e4b7ab1f08998668d3ae83bd6359bdb6271dfcd2cf325', 'f94adf8864fd18c7670104c5a5b39f09bfcf7d2bd895302b4f495d1fa95f3574'), 'src/mid/rsa_priv/generate.rs': ('b284a11769ea37cf4b7645fbf3c0eac1e1776f69dd55c72993a7c772b7da438d', '140f1d2be2b5fac6678a89fbd769d4fc626f2fd8b71ae353baa0cd4fcaf6c412')}
GRAVIOLA_RSA_OVERLAY = Path("overlays/graviola/src/high/oaep.rs")
GRAVIOLA_RSA_OVERLAY_SHA256 = "2a50434237ac403078d75e8d34aec13f8cc147a83a1ea779db3ec755585f79fc"
GRAVIOLA_MANIFEST_ORIGINAL_SHA256 = "23a0acffdcd91b281f67ec8f17f12fbb1f23222d7607e1aea67e9eb192b24912"
GRAVIOLA_MANIFEST_PATCHED_SHA256 = "f2a61536af084be2b1b120127b9c4056a84fdd5a27fe9935fd78b13713ecd8d9"
GRAVIOLA_MANIFEST_APPEND = '\n[dependencies.sha1]\nversion = "=0.11.0"\nfeatures = ["zeroize"]\ndefault-features = false\n\n[dependencies.subtle]\nversion = "=2.6.1"\ndefault-features = false\n'
GRAVIOLA_RSA_FILES = {'src/high/mod.rs': ('f2f30e58f608b4d2101116d138fb7d31ba5f539e2cc3e36d0fa0aeb89b9ab752', '0b0f9cf0e3d8b1ad6916ecc71557a1430c5efa9b51ae9727bb58dcfd54928061'), 'src/high/rsa.rs': ('cbf6b79081d0a253c11fd1375beadee57137d27311b1557da542662dfc29d52b', 'ebd5ddcc4dc793b349cab0d4192dbb2df43c5913846d1171804577d34def19ca'), 'src/lib.rs': ('4dd5c0882f6ce8cefc81a90d0e3638ed12778a8d0604ff72a3cb6d4061cca6bc', '68e6f8e7a5c393c0d11475a53c2a0e58290d6f6bc85b3aa91a40412c6a480da2'), 'src/low/generic/blockwise.rs': ('727c08d02f17b7760f70d6e6a454e7f21d13506f1357b483819fdc001d36a932', 'd57cf764bd96b9a2b903cb5eed118264d8a7370a78c1dd6b480365e7dae255a6'), 'src/low/generic/zeroise.rs': ('65bf770b0a3a7e8e4292e2f087d2f90b759d749c9d47b2710b5cc988e1403e4e', 'f7c542db086c6056223300a6a0b313b95574d2d7d84f6a777d2658f42dba2be2'), 'src/low/posint.rs': ('bd64bd371e3b0fd84840c2ed95d1382cb7edc2ff543285efd7b5b68bee795eaf', '36e48feab69c9028a92fd0292de5c96d80789976df9851dc34b0f7e615be8f06'), 'src/mid/rsa_priv.rs': ('48756ef2736d3d5a70862e29220d007f2f5fda6f3c5c86af3288011fac747d0c', 'ffb17907c7263c04590e4b7ab1f08998668d3ae83bd6359bdb6271dfcd2cf325'), 'src/mid/rsa_pub.rs': ('c28bfc1987b75967e979fabb92e316c6361cb7a4b3c7f2de46ee6db2c00d82e4', '06e64cdbe47bfe17ef21de95631aa3adaf414110412ac54d5df087d51e5dc6a6'), 'src/mid/sha2.rs': ('184837a47c91a61812adc287ba03d0c3cb307389923b41514d31583ad4246b56', '763a06baa28870357ef657c10bf55b706f19a5defbca82e014f6018e6c07d9e3'), 'src/mid/sha3.rs': ('59118a78425d9c450fd83b579e15725940851517993c0ba3a9c14f5e2169f727', '4b92b92e50cd8828161d896d66cf003e24b0bfd5234674286d8c7e239788ac69')}

RUSTLS_CRATE = "rustls-0.23.46"
RUSTLS_FILE = "src/server/server_conn.rs"
RUSTLS_PATCH = Path("patches/rustls/0001-accepted-hello-version.patch")
RUSTLS_ORIGINAL_SHA256 = "603cddb8a3a415737b7e047deedd32a2a6e4f918c2372af0bfb50ebb04de2163"
RUSTLS_PATCHED_SHA256 = "1aee7a129145b5440864891503463b08cf0101cf26129209b8845f787330b81b"
RUSTLS_CLIENT_FILE = "src/client/hs.rs"
RUSTLS_CLIENT_PATCH = Path("patches/rustls/0002-disable-unsolicited-ocsp.patch")
RUSTLS_CLIENT_ORIGINAL_SHA256 = "bf1dbd6a981a0b71a1df8a357146debf8372c1e5907ecb62cc2b869dd3ba439a"
RUSTLS_CLIENT_PATCHED_SHA256 = "37f374e9fa3158e92859c7dd0cba1112e554719eb823a5d69322ea62bd818b24"
RUSTLS_VERIFY_FILE = "src/verify.rs"
RUSTLS_VERIFY_PATCH = Path("patches/rustls/0003-ocsp-verifier-option.patch")
RUSTLS_VERIFY_ORIGINAL_SHA256 = "b663615e265fede551c613f20e187d08ce6975c9ab4465e5538add685ea75de7"
RUSTLS_VERIFY_PATCHED_SHA256 = "4bd591022c9c6225ba4f3ddc9194e3854c480f6cc61f80531338f4267d3eaf88"
RUSTLS_FRAGMENT_FILE = "src/common_state.rs"
RUSTLS_FRAGMENT_PATCH = Path("patches/rustls/0004-dynamic-fragment-size.patch")
RUSTLS_FRAGMENT_ORIGINAL_SHA256 = "f47f795cd2f8b393971e9896dfbf69c38d78aef9610797cc4534d61b0c16491f"
RUSTLS_FRAGMENT_PATCHED_SHA256 = "c2ea4bad7ffa8ffd56557d2ba9f61089593539006795250aa289046da3751eef"
RUSTLS_CRL_FILES = {
    "src/webpki/client_verifier.rs": (Path("patches/rustls/0005-client-crl-directory.patch"), "c6051e79858a70ce746fb55208751a429c691c1bb76bcaca238be310ae11d652", "6e65bfd2f94f7cc69a83d3406c32f32f54b0c7b8080c3820e065b87147db014e"),
    "src/webpki/server_verifier.rs": (Path("patches/rustls/0006-server-crl-directory.patch"), "1678d02f7fa352b990915de691959e1d90309ba631b714992afd1e98600cb301", "8228764666e0b946c0b06d1d2934fbe2f614a0d3e80409357323e34031d60b95"),
}
RUSTLS_FFI_BLOCKLIST_PATCH = Path("patches/rustls-ffi/0025-node-spki-distrust.patch")
RUSTLS_FFI_DIRECTORY_PATCH = Path("patches/rustls-ffi/0020-crl-directory.patch")
WEBPKI_DIRECTORY_PATCH = Path("patches/webpki/0004-crl-directory.patch")
WEBPKI_BLOCKLIST_PATCH = Path("patches/webpki/0005-node-spki-distrust.patch")
WEBPKI_BLOCKLIST_FILES = {
    "src/end_entity.rs": ("14a67e292987eb8df2e207effdfaac0fe9b56162bdd84868ed05eb4a4170eeec", "c16768e6fc39f129bd9ada0b046b512e86d1eacab4d2cb898af3d97b4e60a414"),
    "src/verify_cert.rs": ("b2e9ac25d39447d4b6a7efdd530199e45fa7208791fdc6f53b7f523b0c72f117", "502d6829a95ea5a69ca5fec21039a31cdc09361192a111a6a73122a835b837b6"),
}
WEBPKI_SELF_SIGNED_PATCH = Path("patches/webpki/0008-selfsigned-path-diagnostic.patch")
WEBPKI_SELF_SIGNED_FILES = {
    "src/error.rs": ("58b48a22613efb9e88b1161c29c7665d773033f3570291ec7abb06752e38a323", "d11a2e2646010c531e149b8ddb9850b7aaccf8389141725a6e658af6e401fd39"),
    "src/verify_cert.rs": ("502d6829a95ea5a69ca5fec21039a31cdc09361192a111a6a73122a835b837b6", "e11d88ee7c9ff62e4e805967a3abe5cff1c65ed82c23148611acbd714055aad4"),
}
WEBPKI_PARTIAL_DIRECT_PATCH = Path("patches/webpki/0009-partial-direct-trust.patch")
WEBPKI_PARTIAL_DIRECT_FILES = {
    "src/end_entity.rs": ("1b82afb9627d466f4faee73a00b3a6350cb5ec56cdfbaa2ffb9fb6646be36179", "c1ec07e8d43e35df66270a390d73e8f499548e6ef1f4c5c4300d5478502904d3"),
}
WEBPKI_PARTIAL_REVOCATION_PATCH = Path("patches/webpki/0010-partial-direct-revocation.patch")
WEBPKI_PARTIAL_REVOCATION_FILES = {
    "src/end_entity.rs": ("c1ec07e8d43e35df66270a390d73e8f499548e6ef1f4c5c4300d5478502904d3", "2b7c920ef6c2fb5f5aacb60f0e1e0442f8e06c383a5141b65e425f946ac54d40"),
    "src/verify_cert.rs": ("e11d88ee7c9ff62e4e805967a3abe5cff1c65ed82c23148611acbd714055aad4", "f4a4d7ebcf27dab740784546deafccf846ada866e9cbebf46a0c79621984b4a6"),
}
RUSTLS_FFI_PARTIAL_REVOCATION_PATCH = Path("patches/rustls-ffi/0028-partial-direct-revocation.patch")
RUSTLS_FFI_PARTIAL_PATCH = Path("patches/rustls-ffi/0027-trust-intermediate-candidates.patch")
RUSTLS_FFI_SELF_SIGNED_PATCH = Path("patches/rustls-ffi/0026-selfsigned-path-diagnostic.patch")
WEBPKI_V1_END_ENTITY_PATCH = Path("patches/webpki/0006-v1-end-entity.patch")
WEBPKI_V1_END_ENTITY_FILES = {
    "src/cert.rs": ("c5aa439856a92809d1c59f615920254799f29cdfccebf4581442401123f7c911", "c831fc7f46de75653d597f2e5869163ec2e0daa7f528a2c48fdcdcdeb68f0b1c"),
    "src/end_entity.rs": ("c16768e6fc39f129bd9ada0b046b512e86d1eacab4d2cb898af3d97b4e60a414", "1b82afb9627d466f4faee73a00b3a6350cb5ec56cdfbaa2ffb9fb6646be36179"),
    "src/subject_name/mod.rs": ("4415187af1bb98ac076d5a0e8b5f224f173bae006629bd35bb465cd0f11e7130", "322721672511e14f1fdcb5883057f33bd2a15ccab5b37be28fea3800286eeeb5"),
}
WEBPKI_V1_WILDCARD_PATCH = Path("patches/webpki/0007-v1-partial-wildcards.patch")
WEBPKI_V1_WILDCARD_FILES = {
    "src/subject_name/mod.rs": ("322721672511e14f1fdcb5883057f33bd2a15ccab5b37be28fea3800286eeeb5", "261a9ebfa0a1fbd961bbc8c414b6d523a4a8e3a17b5dadbf482e0fa5535bc288"),
}
WEBPKI_DIRECTORY_FILES = {
    "src/crl/mod.rs": ("331d683dc7921c03b38be95cf98d9ad3af3c78e3eae42ca5e4e8d434b2c1aa2b", "d070a48652856b17e8b906ed61b99484663ac9e2144fbdb4b5827a4d4de41a7b"),
    "src/crl/types.rs": ("628aadd07d9d13e3d21acbe791b598dc8d40a617faf2515643a2cc3ff16dccbb", "53034fa164fe323bf75571a377bd3ae316befb00c5199e12e7bc1608886bfbb7"),
    "src/end_entity.rs": ("21fc3313634f6ef49847a22f15df0d14dd0d8604ef526fa0e3c0fd220791b89f", "14a67e292987eb8df2e207effdfaac0fe9b56162bdd84868ed05eb4a4170eeec"),
    "src/lib.rs": ("15886ab5354f3dfc5a2298b442e588f718af989cfd13e3ec7e55b0cb5fdd87da", "297d38fb9312ef29b22e4b93d747bd76b44e43a46a99e9e734d822a797113558"),
}
RUSTLS_CERT_FILES = {
    "src/msgs/handshake.rs": (Path("patches/rustls/0012-certificate-size.patch"), "9f9d9d4686e4a3f4433edf5fcc17c224155fa3eef747363bfa53802fd67dda7d", "0f4af06a646584ac048bf3ab68f1f1ea066f627a1933b67bb16a6789ffeeb947"),
    "src/msgs/deframer/handshake.rs": (Path("patches/rustls/0013-certificate-handshake-size.patch"), "8b72e2864ef0de161b47c23c1c7bd50d4d39c2354813be920af66f13139b638d", "1990a128326f84bff45f91ceed2c0428dec14e4eba912765b7b36892354ca593"),
    "src/msgs/deframer/buffers.rs": (Path("patches/rustls/0014-certificate-buffer-size.patch"), "48bb18eff4e5859ec56aba8910488a791457afabc79feba0b09375e11bcca459", "bab5c0818ff6638c031144ba74ed65e0bf542dcf7193780cbf07dd8f5b84aa4f"),
}
RUSTLS_FFI_CERT_COMP_PATCH = Path("patches/rustls-ffi/0025-cert-compression.patch")
RUSTLS_FFI_KX_PATCH = Path("patches/rustls-ffi/0024-kx-groups.patch")
RUSTLS_FFI_SIGALG_PATCH = Path("patches/rustls-ffi/0023-signature-schemes.patch")
RUSTLS_FFI_ALPN_PATCH = Path("patches/rustls-ffi/0021-tls12-alpn-selection.patch")
RUSTLS_SIGALG_PATCH = Path("patches/rustls/0010-signature-schemes.patch")
RUSTLS_TLS12_ALERT_PATCH = Path("patches/rustls/0015-tls12-empty-client-cert-alert.patch")
RUSTLS_TLS12_ALERT_FILE = "src/server/tls12.rs"
RUSTLS_TLS12_ALERT_SHA256 = "5e85bdb8161f27d682f3ebc97d5b6f73e83b02d5f8d9d19f55b1460cbeaa69ae"
RUSTLS_KX_PATCH = Path("patches/rustls/0011-server-kx-preference.patch")
RUSTLS_KX_FILE = "src/server/hs.rs"
RUSTLS_KX_SHA256 = "ca5aa09d7a20cc2685d2d0a7afc464a5408ceb90dd4be148a9a20004b84ed5f3"
RUSTLS_LEGACY_VERSION_PATCH = Path("patches/rustls/0016-legacy-protocol-version-alert.patch")
RUSTLS_LEGACY_VERSION_SHA256 = "a3a514d66943ffe499ddd14a964a3e846616245a23c9eccdfc1017ded7a3cf7a"
RUSTLS_IDENTITY_ALERT_PATCH = Path("patches/rustls/0017-server-identity-alert.patch")
RUSTLS_IDENTITY_ALERT_SHA256 = "9d9ab91480a1bb4c92bf9f2fcb8cf6e23c2f04428bef1157cd902854897a2835"
RUSTLS_SIGALG_FILES = {
    'src/client/builder.rs': ('aa2df5ce333599e3acd9cbf6f7758eb5444f6d9cf4b66c0a84130fc7e6a55f4b', 'b1286d6c10b052403a9c99d134252c093f451a8dd53eede6d6f04eaf3238d2a1'),
    'src/client/client_conn.rs': ('7cf3803f3b95e078743d687ab08b8c1d183c0c27a502a2a3d4403a512874b92d', 'b5a6bda454a7ba201971ce3807c31915d223c00f176f67454650bf4c3485ccfd'),
    'src/client/common.rs': ('3a7485fc2ccc54e19c4e619654b854277b624dd53b4d0d7991b1a0ff546f621d', '2e398ac4b6a410b960f55ac49a7518d1cc2a1429a50943259a9dd9179547e564'),
    'src/client/hs.rs': ('37f374e9fa3158e92859c7dd0cba1112e554719eb823a5d69322ea62bd818b24', '6a558c65be79b5eac4d156911d4d349a3e389cf6ad93105cc86dced08202e9ad'),
    'src/client/tls12.rs': ('169295b363f745d24a7887521f6055161e40a2e91612bf0d1b92645062d9a8d3', '7976cb0770aa85e4b9477270efa90a555c04eea87f8874742ce5e74d1ad799ae'),
    'src/client/tls13.rs': ('33cb7515303a456e47d0aeac5c89bfd9f9706f347ec95e4cadc658b0bad0c1ce', 'eb57790ddf6eaa56c98090108a178998cf5574f46359850ec97e3fcca00cab0b'),
    'src/common_state.rs': ('c2ea4bad7ffa8ffd56557d2ba9f61089593539006795250aa289046da3751eef', '7c430d7181520a9f943ed597b40bf26a12d004bfad8ff8ec69c9896f1b75ec04'),
    'src/error.rs': ('08ddfada2a3473d853cbe7634e65c2c26e5545eff7902a7fca70b536dc2b94a6', '5aa1a1b4bbc74d443719322383d5c89388019456593096501026af9a0e7258b1'),
    'src/server/builder.rs': ('4ec5532bbaaf9d60ae2fb577e8f463e2f3f6915aa80d0f11627829214fa7eb8c', '3be83d36c2d9d3e0c66c27060dcf590e3c48aad92dd7f0297031224a93e3e4c7'),
    'src/server/common.rs': ('aef13bfc295f17218aa9b157f69c6fdfb9802ee90263acd43e880465a707bb20', '3b7e9f5e61bb2025c7e442adf46eb06ee4cd8874abea15384be8c7b607302376'),
    'src/server/hs.rs': ('d38caab4b9528ab0e65a874ef81c09bac379738c6c54e65453ed55dfcbc2542d', 'f5fd6dad2b5bc50e03ed3cbb5b5f9a16d9275340c04648caa0e65e9549e21a22'),
    'src/server/server_conn.rs': ('17ec580b3073b64036de1b030ced385d8ab2559ee58b334c32c84b80dce23bef', 'dd89b507818a15218360c9436ea9dafb0299c1520e34bb0e0d0bc97999110fa8'),
    'src/server/tls12.rs': ('282e08900c1ea07e9e6de8f1d1c9830819a473d4b043e19879139a6072813dff', '5303377d55d6bf72e2eac663fa241cc8411d2a26648f568294486684ddf9c168'),
    'src/server/tls13.rs': ('bd2482dad0811a179ea55af468f59d567e520a533a021a0e2f99c3b2afdbf18c', '756da58ea5a55c45389a5bee2fbcc9bdde74439781e5655a5ae5562a7c6dd6c8'),
}
RUSTLS_ALPN_FRAGMENT_PATCH = Path("patches/rustls/0009-alpn-fragment-size.patch")
RUSTLS_ALPN_FRAGMENT_FILE = "src/server/tls12.rs"
RUSTLS_ALPN_FRAGMENT_SHA256 = "282e08900c1ea07e9e6de8f1d1c9830819a473d4b043e19879139a6072813dff"
RUSTLS_ALPN_PATCH = Path("patches/rustls/0007-tls12-alpn-selection.patch")
RUSTLS_ALPN_FILES = {
    "src/server/server_conn.rs": (RUSTLS_PATCHED_SHA256, "17ec580b3073b64036de1b030ced385d8ab2559ee58b334c32c84b80dce23bef"),
    "src/server/hs.rs": ("b1ed14e5e36ee46bfb843b86af58efda01cdaa71a7f25a2f647da21f52529f91", "d38caab4b9528ab0e65a874ef81c09bac379738c6c54e65453ed55dfcbc2542d"),
    "src/server/tls12.rs": ("b7d083644d3be9bb6bf6cca4c654537cd22d3bc545f932ab2c9354503ebd7056", "2a931b6e67b846c6bb5f9903b8726ce80138fc7b44f28a38b7647c0ed55ca7cc"),
}
WEBPKI_CRATE = "rustls-webpki-0.103.17"
WEBPKI_PATCH = Path("patches/webpki/0001-direct-trust-usage.patch")
WEBPKI_CRL_PATCH = Path("patches/webpki/0002-crl-selection-and-time.patch")
WEBPKI_DIRECT_CRL_PATCH = Path("patches/webpki/0003-direct-anchor-crls.patch")
WEBPKI_DIRECT_CRL_FILES = {
    "src/end_entity.rs": ("63c8978e1a1bde4107e48eacbc75c1d0db0a96f5373e734f08b6eff55efe842b", "21fc3313634f6ef49847a22f15df0d14dd0d8604ef526fa0e3c0fd220791b89f"),
    "src/verify_cert.rs": ("5e9068480157f40c7f6fcb824da2a14735a9395347ab6e92473e77e1fb0bf7b5", "b2e9ac25d39447d4b6a7efdd530199e45fa7208791fdc6f53b7f523b0c72f117"),
}
WEBPKI_CRL_FILES = {
    "src/crl/mod.rs": ("6b59ca00ed53c0883ce13a36880636a1c41053013c9ced732859b0c1b3d60ff3", "331d683dc7921c03b38be95cf98d9ad3af3c78e3eae42ca5e4e8d434b2c1aa2b"),
    "src/crl/types.rs": ("ea3670be5fcf0baa6903b7438f24c2b578569b81326bc9a0a56d1b2687f1ba52", "628aadd07d9d13e3d21acbe791b598dc8d40a617faf2515643a2cc3ff16dccbb"),
    "src/error.rs": ("761c1133b486f0bc4b4dc00c94fc75089d26d9879b2d35fc25e846b8c18286cc", "58b48a22613efb9e88b1161c29c7665d773033f3570291ec7abb06752e38a323"),
}
WEBPKI_FILES = {
    "src/end_entity.rs": ("e92e3e7e892f75e6684a7a9b941eacfa8b57b33e0d2f5d29480142b4cb5ada45", "63c8978e1a1bde4107e48eacbc75c1d0db0a96f5373e734f08b6eff55efe842b"),
    "src/verify_cert.rs": ("45e6206915970575822fb8bd14244c40d8c42da92b2ed36d9c4943d4d599c6e3", "5e9068480157f40c7f6fcb824da2a14735a9395347ab6e92473e77e1fb0bf7b5"),
}
ARGON2_CRATE = "argon2-0.6.0"
ARGON2_FILE = "src/lib.rs"
ARGON2_PATCH = Path("patches/argon2/0001-associated-data.patch")
ARGON2_ORIGINAL_SHA256 = "9ac55c0154746bc2b3216d79d99b4ffa60e8b39efc74ed7475c5d9d1c4f957b5"
ARGON2_PATCHED_SHA256 = "e83832b12717386fd4969f2bc0dbb923de15372ad6fed74625e041cdd722982a"
CRATE_DIR = Path("rust")
HEADER = CRATE_DIR / "include" / "graviola_shim.h"
NODE_HEADER = Path("deps/ncrypto/graviola_shim.h")
NODE_PATCH = Path("patches/node/0001-graviola-crypto-divert.patch")
TLS_SOURCES = ("node_peer_certificate.cc", "node_peer_certificate.h", "rustls_identity.cc", "rustls_identity.h", "rustls_client.cc",
               "rustls_client.h", "rustls_server.cc", "rustls_server.h", "rustls_ffi.h",
               "trust_store.cc", "trust_store.h", "trust_state.h", "cipher_config.h", "signature_schemes.h")
LINK_STAMP = ".graviola-shim.sha256"
LOCKED_CRATES = frozenset({
    "aes", "argon2", "cbc", "graviola", "hkdf", "hmac", "md-5", "pbkdf2", "pkcs8", "scrypt", "sha1", "sha2", "subtle", "time", "x509-parser", "zeroize",
})
REQUIRED_CRATES = LOCKED_CRATES | {"rustls-ffi", "rustls-graviola"}
ALLOWED_LICENSES = frozenset({
    "MIT OR Apache-2.0", "MIT/Apache-2.0", "Apache-2.0 OR MIT", "MIT", "Apache-2.0 OR ISC OR MIT-0",
    "Apache-2.0 OR MIT OR Zlib", "Unlicense OR MIT", "Apache-2.0 OR ISC OR MIT",
    "ISC", "Unlicense/MIT", "MIT OR Apache-2.0 OR LGPL-2.1-or-later",
    "Apache-2.0 AND ISC", "BSD-3-Clause", "(MIT OR Apache-2.0) AND Unicode-3.0",
    "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT", "CDLA-Permissive-2.0",
})
FORBIDDEN_CRATES = frozenset({
    "aws-lc-rs",
    "aws-lc-sys",
    "boring",
    "boring-sys",
    "native-tls",
    "openssl",
    "openssl-sys",
    "ring",
})
FORBIDDEN_SYMBOL_PREFIXES = ("SSL_", "OPENSSL_", "EVP_", "CRYPTO_", "RAND_", "ERR_")
EXPORT_PREFIX = "gshim_"
UNDEFINED_SYMBOL_KINDS = frozenset("Uwv")
MACH_O_ARCHS = {"aarch64-apple-darwin": "arm64"}
ELF_CPUS = {"x86_64-unknown-linux-musl": "broadwell", "aarch64-unknown-linux-musl": "generic"}
TOOL_TIMEOUT = 1200


class ShimReceipt(TypedDict):
    archive: str
    archive_sha256: str
    toolchain: str
    node_patch: str
    node_patch_sha256: str
    node_patch_status: str
    dependency_closure: list[str]


def links_shim(triple: str) -> bool:
    return recipes.recipe_for_triple(triple).get("crypto_shim") is True


def work_dir(repo_root: Path) -> Path:
    return repo_root / "build" / "crypto-shim"


def vendor_dir(repo_root: Path) -> Path:
    return work_dir(repo_root) / "vendor"


def leak_prefixes(repo_root: Path) -> list[bytes]:
    return [str(work_dir(repo_root)).encode(), str(repo_root / CRATE_DIR).encode(),
            str(rustls.work_dir(repo_root)).encode()]


def _run(command: list[str], cwd: Path, env: dict[str, str], label: str) -> str:
    try:
        completed = subprocess.run(
            command, cwd=cwd, env=env, capture_output=True, text=True,
            timeout=TOOL_TIMEOUT, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise CryptoShimError(f"{label} failed to run: {error}") from error
    if completed.returncode != 0:
        raise CryptoShimError(f"{label} failed:\n{completed.stdout}\n{completed.stderr}")
    return completed.stdout


def _cargo_env(repo_root: Path, *, use_kache: bool = False) -> dict[str, str]:
    work = work_dir(repo_root)
    cargo_home = work / "cargo-home"
    cargo_home.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    for name in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_RUSTFLAGS", "RUSTC_WRAPPER",
                 "CARGO_BUILD_RUSTC_WRAPPER", "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER", "CARGO_BUILD_TARGET"):
        env.pop(name, None)
    env["RUSTC_WRAPPER"] = "kache" if use_kache else ""
    env["RUSTC_WORKSPACE_WRAPPER"] = ""
    env["RUSTUP_TOOLCHAIN"] = TOOLCHAIN
    env["CARGO_HOME"] = str(cargo_home)
    env["CARGO_TARGET_DIR"] = str(work / "target")
    return env


def cargo_lock_packages(text: str) -> list[dict]:
    try:
        packages = tomllib.loads(text).get("package")
    except tomllib.TOMLDecodeError as error:
        raise CryptoShimError(f"unreadable Cargo.lock: {error}") from error
    if not isinstance(packages, list):
        raise CryptoShimError("Cargo.lock has no packages")
    return packages


def registry_checksums(packages: list[dict]) -> dict[str, str]:
    checksums = {}
    for package in packages:
        name, version = package.get("name"), package.get("version")
        if not isinstance(name, str) or not isinstance(version, str):
            raise CryptoShimError("Cargo.lock package without a name and version")
        if "source" not in package:
            continue
        if package.get("source") != "registry+https://github.com/rust-lang/crates.io-index":
            raise CryptoShimError(f"crate {name} is not from crates.io")
        checksum = package.get("checksum")
        if not isinstance(checksum, str) or not re.fullmatch(r"[0-9a-f]{64}", checksum):
            raise CryptoShimError(f"crate {name} has no checksum")
        checksums[f"{name}-{version}"] = checksum
    return checksums


def check_locks(sources: locks.SourcesLock, cargo_lock_text: str) -> list[locks.Input]:
    entries = [item for item in sources.inputs if item.role == CRATE_ROLE]
    checksums = registry_checksums(cargo_lock_packages(cargo_lock_text))
    names = {item.name.removeprefix("crate-") for item in entries}
    if names != set(checksums):
        raise CryptoShimError("sources.lock.json crate entries differ from Cargo.lock")
    for item in entries:
        key = item.name.removeprefix("crate-")
        name = key.removesuffix(f"-{item.version}")
        if checksums.get(key) != item.sha256:
            raise CryptoShimError(f"Cargo.lock does not pin {key} at sources.lock.json sha256")
        if item.url != f"https://static.crates.io/crates/{name}/{key}.crate":
            raise CryptoShimError(f"sources.lock.json {item.name} url is not its crates.io archive")
        if item.license not in ALLOWED_LICENSES:
            raise CryptoShimError(f"crate {key} has an unapproved license: {item.license}")
    return entries


def check_vendor(vendor: Path, cargo_lock_text: str, *, patched: bool = True) -> None:
    expected = registry_checksums(cargo_lock_packages(cargo_lock_text))
    present = sorted(path.name for path in vendor.iterdir() if path.is_dir()) if vendor.is_dir() else []
    if present != sorted(expected):
        raise CryptoShimError(f"vendored crates {present} != Cargo.lock {sorted(expected)}; run fetch")
    for name, checksum in expected.items():
        record_path = vendor / name / ".cargo-checksum.json"
        try:
            record = json.loads(record_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            raise CryptoShimError(f"vendored {name} has no checksum record: {error}") from error
        if not isinstance(record, dict) or record.get("package") != checksum:
            raise CryptoShimError(f"vendored {name} does not match its Cargo.lock checksum")
        for crate, source, result, label in (
            (GRAVIOLA_CRATE, GRAVIOLA_FILE, GRAVIOLA_PATCHED_SHA256, "Graviola"),
            (ARGON2_CRATE, ARGON2_FILE, ARGON2_PATCHED_SHA256, "Argon2"),
            (RUSTLS_CRATE, RUSTLS_FILE, RUSTLS_PATCHED_SHA256, "rustls"),
            (RUSTLS_CRATE, RUSTLS_CLIENT_FILE, RUSTLS_CLIENT_PATCHED_SHA256, "rustls client"),
            (RUSTLS_CRATE, RUSTLS_VERIFY_FILE, RUSTLS_VERIFY_PATCHED_SHA256, "rustls verifier"),
            (RUSTLS_CRATE, RUSTLS_FRAGMENT_FILE, RUSTLS_FRAGMENT_PATCHED_SHA256, "rustls fragment size"),
            *((RUSTLS_CRATE, source, result, "rustls CRL lookup") for source, (_, _, result) in RUSTLS_CRL_FILES.items()),
            *((RUSTLS_CRATE, source, result, "rustls certificate size") for source, (_, _, result) in RUSTLS_CERT_FILES.items()),
            (PKCS5_CRATE, PKCS5_FILE, PKCS5_PATCHED_SHA256, "PKCS5"),

            *((RUSTLS_GRAVIOLA_CRATE, source, result, "rustls-graviola") for source, (_, result) in RUSTLS_GRAVIOLA_FILES.items()),

            *((crate, source, result, "PBE cleanup") for crate, source, _, _, result in PBE_SECRET_PATCHES),
        ):
            if name != crate or not patched:
                continue
            if name == GRAVIOLA_CRATE and source in GRAVIOLA_RSA_FILES:
                result = (GRAVIOLA_RSA_FILES | GRAVIOLA_RSA_KEYS_FILES | GRAVIOLA_PRIME_FILES)[source][1]
            if name == RUSTLS_CRATE and source in RUSTLS_ALPN_FILES:
                result = RUSTLS_ALPN_FILES[source][1]
            if name == RUSTLS_CRATE and source in RUSTLS_SIGALG_FILES:
                result = RUSTLS_SIGALG_FILES[source][1]
            if name == RUSTLS_CRATE and source == RUSTLS_KX_FILE:
                result = RUSTLS_IDENTITY_ALERT_SHA256
            if name == RUSTLS_CRATE and source == RUSTLS_TLS12_ALERT_FILE:
                result = RUSTLS_TLS12_ALERT_SHA256
            try:
                actual = hashing.sha256_file(vendor / name / source)
            except OSError as error:
                raise CryptoShimError(f"patched {label} source unavailable: {error}") from error
            files = record.get("files")
            if actual != result or not isinstance(files, dict) or files.get(source) != actual:
                raise CryptoShimError(f"patched {label} source does not match its pinned checksum")
        if name == RUSTLS_CRATE and patched:
            files = record.get("files")
            for source, (_, result) in RUSTLS_ALPN_FILES.items():
                if source == RUSTLS_ALPN_FRAGMENT_FILE:
                    result = RUSTLS_ALPN_FRAGMENT_SHA256
                if source in RUSTLS_SIGALG_FILES:
                    result = RUSTLS_SIGALG_FILES[source][1]
                if source == RUSTLS_KX_FILE:
                    result = RUSTLS_IDENTITY_ALERT_SHA256
                if source == RUSTLS_TLS12_ALERT_FILE:
                    result = RUSTLS_TLS12_ALERT_SHA256
                try:
                    actual = hashing.sha256_file(vendor / name / source)
                except OSError as error:
                    raise CryptoShimError(f"patched rustls ALPN source unavailable: {error}") from error
                if actual != result or not isinstance(files, dict) or files.get(source) != result:
                    raise CryptoShimError(f"patched rustls ALPN source {source} does not match its pinned checksum")
        if name == RUSTLS_CRATE and patched:
            files = record.get("files")
            for source, (_, result) in RUSTLS_SIGALG_FILES.items():
                if source == RUSTLS_KX_FILE:
                    result = RUSTLS_IDENTITY_ALERT_SHA256
                if source == RUSTLS_TLS12_ALERT_FILE:
                    result = RUSTLS_TLS12_ALERT_SHA256
                try:
                    actual = hashing.sha256_file(vendor / name / source)
                except OSError as error:
                    raise CryptoShimError(f"patched rustls signature source unavailable: {error}") from error
                if actual != result or not isinstance(files, dict) or files.get(source) != result:
                    raise CryptoShimError(f"patched rustls signature source {source} does not match its pinned checksum")
        if name == WEBPKI_CRATE and patched:
            files = record.get("files")
            for source, (_, result) in (WEBPKI_FILES | WEBPKI_CRL_FILES | WEBPKI_DIRECT_CRL_FILES | WEBPKI_DIRECTORY_FILES | WEBPKI_BLOCKLIST_FILES | WEBPKI_V1_END_ENTITY_FILES | WEBPKI_V1_WILDCARD_FILES | WEBPKI_SELF_SIGNED_FILES | WEBPKI_PARTIAL_DIRECT_FILES | WEBPKI_PARTIAL_REVOCATION_FILES).items():
                try:
                    actual = hashing.sha256_file(vendor / name / source)
                except OSError as error:
                    raise CryptoShimError(f"patched webpki source unavailable: {error}") from error
                if actual != result or not isinstance(files, dict) or files.get(source) != result:
                    raise CryptoShimError(f"patched webpki source {source} does not match its pinned checksum")
        if name == GRAVIOLA_CRATE and patched:
            files = record.get("files")
            for source, (_, result) in (GRAVIOLA_STREAM_FILES | GRAVIOLA_ED25519_FILES | GRAVIOLA_MLKEM_FILES | GRAVIOLA_ECDSA_FILES).items():
                result = (GRAVIOLA_RSA_FILES | GRAVIOLA_RSA_KEYS_FILES | GRAVIOLA_RSA_LEGACY_FILES | GRAVIOLA_WIDE_EXPONENT_FILES | GRAVIOLA_LEGACY_FACTOR_FILES | GRAVIOLA_PRIME_FILES).get(source, (None, result))[1]
                try:
                    actual = hashing.sha256_file(vendor / name / source)
                except OSError as error:
                    raise CryptoShimError(f"patched Graviola source unavailable: {error}") from error
                if actual != result or not isinstance(files, dict) or files.get(source) != result:
                    raise CryptoShimError(f"patched Graviola source {source} does not match its pinned checksum")
            rsa_results = {source: result for source, (_, result) in (GRAVIOLA_RSA_FILES | GRAVIOLA_RSA_KEYS_FILES).items()}
            if GRAVIOLA_RSA_FILES:
                rsa_results.update({"Cargo.toml": GRAVIOLA_MANIFEST_PATCHED_SHA256,
                                    "src/high/oaep.rs": GRAVIOLA_RSA_KEYS_FILES["src/high/oaep.rs"][1],
                                    "src/high/rsa_prehashed.rs": GRAVIOLA_RSA_KEYS_OVERLAY_SHA256})
            rsa_results.update({source: result for source, (_, result) in (GRAVIOLA_RSA_LEGACY_FILES | GRAVIOLA_WIDE_EXPONENT_FILES | GRAVIOLA_LEGACY_FACTOR_FILES | GRAVIOLA_PRIME_FILES).items()})
            if GRAVIOLA_PRIME_FILES:
                rsa_results["src/high/prime.rs"] = GRAVIOLA_PRIME_OVERLAY_SHA256
            for source, result in rsa_results.items():
                try:
                    actual = hashing.sha256_file(vendor / name / source)
                except OSError as error:
                    raise CryptoShimError(f"patched Graviola RSA source {source} unavailable: {error}") from error
                if actual != result or files.get(source) != result:
                    raise CryptoShimError(f"patched Graviola RSA source {source} does not match its pinned checksum")


def patch_crate(repo_root: Path, vendor: Path, *, crate_name: str, source: str,
                patch: Path, original: str, result: str, label: str) -> None:
    crate = vendor / crate_name
    path = crate / source
    record_path = crate / ".cargo-checksum.json"
    try:
        record = json.loads(record_path.read_text(encoding="utf-8"))
        if not isinstance(record, dict) or not isinstance(record.get("files"), dict):
            raise CryptoShimError(f"original {label} checksum record is invalid")
        if hashing.sha256_file(path) != original or record["files"].get(source) != original:
            raise CryptoShimError(f"original {label} source does not match its pinned checksum")
        node_patches.apply_patch(crate, repo_root / patch)
        if hashing.sha256_file(path) != result:
            raise CryptoShimError(f"patched {label} source does not match its pinned checksum")
        record["files"][source] = result
        record_path.write_text(json.dumps(record, separators=(",", ":")), encoding="utf-8")
    except (OSError, ValueError, KeyError, node_patches.PatchError) as error:
        raise CryptoShimError(f"cannot patch {label}: {error}") from error


def patch_graviola(repo_root: Path, vendor: Path) -> None:
    patch_crate(repo_root, vendor, crate_name=GRAVIOLA_CRATE, source=GRAVIOLA_FILE,
                patch=GRAVIOLA_PATCH, original=GRAVIOLA_ORIGINAL_SHA256,
                result=GRAVIOLA_PATCHED_SHA256, label="Graviola")


def patch_graviola_sources(repo_root: Path, vendor: Path, patch: Path, sources: dict[str, tuple[str, str]], label: str) -> None:
    crate = vendor / GRAVIOLA_CRATE
    record_path = crate / ".cargo-checksum.json"
    try:
        record = json.loads(record_path.read_text(encoding="utf-8"))
        if not isinstance(record, dict) or not isinstance(record.get("files"), dict):
            raise CryptoShimError("original Graviola checksum record is invalid")
        patch_path = repo_root / patch
        targets = {item.path for item in node_patches.parse_patch(patch_path.read_text(encoding="utf-8"))}
        if targets != set(sources):
            raise CryptoShimError(f"Graviola {label} patch targets differ from the pinned files")
        for source, (original, _) in sources.items():
            if hashing.sha256_file(crate / source) != original or record["files"].get(source) != original:
                raise CryptoShimError(f"original Graviola source {source} does not match its pinned checksum")
        node_patches.apply_patch(crate, patch_path)
        for source, (_, result) in sources.items():
            if hashing.sha256_file(crate / source) != result:
                raise CryptoShimError(f"patched Graviola source {source} does not match its pinned checksum")
            record["files"][source] = result
        record_path.write_text(json.dumps(record, separators=(",", ":")), encoding="utf-8")
    except (OSError, ValueError, KeyError, node_patches.PatchError) as error:
        raise CryptoShimError(f"cannot patch Graviola {label}: {error}") from error


def patch_graviola_streaming(repo_root: Path, vendor: Path) -> None:
    patch_graviola_sources(repo_root, vendor, GRAVIOLA_STREAM_PATCH, GRAVIOLA_STREAM_FILES, "streaming")


def patch_graviola_ed25519(repo_root: Path, vendor: Path) -> None:
    patch_graviola_sources(repo_root, vendor, GRAVIOLA_ED25519_PATCH, GRAVIOLA_ED25519_FILES, "Ed25519")


def patch_graviola_rsa(repo_root: Path, vendor: Path) -> None:
    crate = vendor / GRAVIOLA_CRATE
    record_path = crate / ".cargo-checksum.json"
    try:
        record = json.loads(record_path.read_text(encoding="utf-8"))
        files = record["files"]
        patch = repo_root / GRAVIOLA_RSA_PATCH
        targets = {item.path for item in node_patches.parse_patch(patch.read_text(encoding="utf-8"))}
        if targets != set(GRAVIOLA_RSA_FILES):
            raise CryptoShimError("Graviola RSA patch targets differ from the pinned files")
        for source, (original, _) in GRAVIOLA_RSA_FILES.items():
            if hashing.sha256_file(crate / source) != original or files.get(source) != original:
                raise CryptoShimError(f"original Graviola source {source} does not match its pinned checksum")
        manifest = crate / "Cargo.toml"
        if hashing.sha256_file(manifest) != GRAVIOLA_MANIFEST_ORIGINAL_SHA256 or files.get("Cargo.toml") != GRAVIOLA_MANIFEST_ORIGINAL_SHA256:
            raise CryptoShimError("original Graviola manifest does not match its pinned checksum")
        overlay = (repo_root / GRAVIOLA_RSA_OVERLAY).read_bytes()
        if hashlib.sha256(overlay).hexdigest() != GRAVIOLA_RSA_OVERLAY_SHA256:
            raise CryptoShimError("Graviola RSA overlay does not match its pinned checksum")
        overlay_path = crate / "src/high/oaep.rs"
        if overlay_path.exists() or "src/high/oaep.rs" in files:
            raise CryptoShimError("Graviola RSA overlay target already exists")
        node_patches.apply_patch(crate, patch)
        for source, (_, result) in GRAVIOLA_RSA_FILES.items():
            if hashing.sha256_file(crate / source) != result:
                raise CryptoShimError(f"patched Graviola source {source} does not match its pinned checksum")
            files[source] = result
        manifest.write_text(manifest.read_text(encoding="utf-8") + GRAVIOLA_MANIFEST_APPEND, encoding="utf-8")
        if hashing.sha256_file(manifest) != GRAVIOLA_MANIFEST_PATCHED_SHA256:
            raise CryptoShimError("patched Graviola manifest does not match its pinned checksum")
        files["Cargo.toml"] = GRAVIOLA_MANIFEST_PATCHED_SHA256
        overlay_path.write_bytes(overlay)
        files["src/high/oaep.rs"] = GRAVIOLA_RSA_OVERLAY_SHA256
        record_path.write_text(json.dumps(record, separators=(",", ":")), encoding="utf-8")
    except (OSError, ValueError, KeyError, node_patches.PatchError) as error:
        raise CryptoShimError(f"cannot patch Graviola RSA: {error}") from error


def patch_graviola_rsa_keys(repo_root: Path, vendor: Path) -> None:
    patch_graviola_sources(repo_root, vendor, GRAVIOLA_RSA_KEYS_PATCH, GRAVIOLA_RSA_KEYS_FILES, "RSA keys")
    crate = vendor / GRAVIOLA_CRATE
    record_path = crate / ".cargo-checksum.json"
    try:
        record = json.loads(record_path.read_text(encoding="utf-8"))
        files = record["files"]
        overlay = (repo_root / GRAVIOLA_RSA_KEYS_OVERLAY).read_bytes()
        if hashlib.sha256(overlay).hexdigest() != GRAVIOLA_RSA_KEYS_OVERLAY_SHA256:
            raise CryptoShimError("Graviola RSA keys overlay does not match its pinned checksum")
        target = "src/high/rsa_prehashed.rs"
        if (crate / target).exists() or target in files:
            raise CryptoShimError("Graviola RSA keys overlay target already exists")
        (crate / target).write_bytes(overlay)
        files[target] = GRAVIOLA_RSA_KEYS_OVERLAY_SHA256
        record_path.write_text(json.dumps(record, separators=(",", ":")), encoding="utf-8")
    except (OSError, ValueError, KeyError) as error:
        raise CryptoShimError(f"cannot patch Graviola RSA keys: {error}") from error


def patch_graviola_prime(repo_root: Path, vendor: Path) -> None:
    crate = vendor / GRAVIOLA_CRATE
    record_path = crate / ".cargo-checksum.json"
    try:
        record = json.loads(record_path.read_text(encoding="utf-8"))
        files = record["files"]
        overlay = (repo_root / GRAVIOLA_PRIME_OVERLAY).read_bytes()
        if hashlib.sha256(overlay).hexdigest() != GRAVIOLA_PRIME_OVERLAY_SHA256:
            raise CryptoShimError("Graviola prime overlay does not match its pinned checksum")
        target = "src/high/prime.rs"
        if (crate / target).exists() or target in files:
            raise CryptoShimError("Graviola prime overlay target already exists")
        patch_graviola_sources(repo_root, vendor, GRAVIOLA_PRIME_PATCH, GRAVIOLA_PRIME_FILES, "prime check")
        record = json.loads(record_path.read_text(encoding="utf-8"))
        files = record["files"]
        (crate / target).write_bytes(overlay)
        files[target] = GRAVIOLA_PRIME_OVERLAY_SHA256
        record_path.write_text(json.dumps(record, separators=(",", ":")), encoding="utf-8")
    except (OSError, ValueError, KeyError) as error:
        raise CryptoShimError(f"cannot patch Graviola prime: {error}") from error


def patch_webpki(repo_root: Path, vendor: Path, patch: Path, files: dict[str, tuple[str, str]]) -> None:

    crate = vendor / WEBPKI_CRATE
    record_path = crate / ".cargo-checksum.json"
    try:
        record = json.loads(record_path.read_text(encoding="utf-8"))
        if not isinstance(record, dict) or not isinstance(record.get("files"), dict):
            raise CryptoShimError("original webpki checksum record is invalid")
        patch_path = repo_root / patch
        targets = {item.path for item in node_patches.parse_patch(patch_path.read_text(encoding="utf-8"))}
        if targets != set(files):
            raise CryptoShimError("webpki patch targets differ from the pinned files")
        for source, (original, _) in files.items():
            if hashing.sha256_file(crate / source) != original or record["files"].get(source) != original:
                raise CryptoShimError(f"original webpki source {source} does not match its pinned checksum")
        node_patches.apply_patch(crate, patch_path)
        for source, (_, result) in files.items():
            if hashing.sha256_file(crate / source) != result:
                raise CryptoShimError(f"patched webpki source {source} does not match its pinned checksum")
            record["files"][source] = result
        record_path.write_text(json.dumps(record, separators=(",", ":")), encoding="utf-8")
    except (OSError, ValueError, KeyError, node_patches.PatchError) as error:
        raise CryptoShimError(f"cannot patch webpki: {error}") from error


def patch_rustls(repo_root: Path, vendor: Path) -> None:
    patch_crate(repo_root, vendor, crate_name=RUSTLS_CRATE, source=RUSTLS_FILE,
                patch=RUSTLS_PATCH, original=RUSTLS_ORIGINAL_SHA256,
                result=RUSTLS_PATCHED_SHA256, label="rustls")
    patch_crate(repo_root, vendor, crate_name=RUSTLS_CRATE, source=RUSTLS_CLIENT_FILE,
                patch=RUSTLS_CLIENT_PATCH, original=RUSTLS_CLIENT_ORIGINAL_SHA256,
                result=RUSTLS_CLIENT_PATCHED_SHA256, label="rustls client")
    patch_crate(repo_root, vendor, crate_name=RUSTLS_CRATE, source=RUSTLS_VERIFY_FILE,
                patch=RUSTLS_VERIFY_PATCH, original=RUSTLS_VERIFY_ORIGINAL_SHA256,
                result=RUSTLS_VERIFY_PATCHED_SHA256, label="rustls verifier")
    patch_crate(repo_root, vendor, crate_name=RUSTLS_CRATE, source=RUSTLS_FRAGMENT_FILE,
                patch=RUSTLS_FRAGMENT_PATCH, original=RUSTLS_FRAGMENT_ORIGINAL_SHA256,
                result=RUSTLS_FRAGMENT_PATCHED_SHA256, label="rustls fragment size")


def patch_rustls_crl(repo_root: Path, vendor: Path) -> None:
    for source, (patch, original, result) in RUSTLS_CRL_FILES.items():
        patch_crate(repo_root, vendor, crate_name=RUSTLS_CRATE, source=source,
                    patch=patch, original=original, result=result, label="rustls CRL lookup")


def patch_rustls_alpn(repo_root: Path, vendor: Path) -> None:
    crate = vendor / RUSTLS_CRATE
    record_path = crate / ".cargo-checksum.json"
    try:
        record = json.loads(record_path.read_text(encoding="utf-8"))
        if not isinstance(record, dict) or not isinstance(record.get("files"), dict):
            raise CryptoShimError("original rustls ALPN checksum record is invalid")
        patch_path = repo_root / RUSTLS_ALPN_PATCH
        targets = {item.path for item in node_patches.parse_patch(patch_path.read_text(encoding="utf-8"))}
        if targets != set(RUSTLS_ALPN_FILES):
            raise CryptoShimError("rustls ALPN patch targets differ from the pinned files")
        for source, (original, _) in RUSTLS_ALPN_FILES.items():
            if hashing.sha256_file(crate / source) != original or record["files"].get(source) != original:
                raise CryptoShimError(f"original rustls ALPN source {source} does not match its pinned checksum")
        node_patches.apply_patch(crate, patch_path)
        for source, (_, result) in RUSTLS_ALPN_FILES.items():
            if hashing.sha256_file(crate / source) != result:
                raise CryptoShimError(f"patched rustls ALPN source {source} does not match its pinned checksum")
            record["files"][source] = result
        record_path.write_text(json.dumps(record, separators=(",", ":")), encoding="utf-8")
    except (OSError, ValueError, KeyError, node_patches.PatchError) as error:
        raise CryptoShimError(f"cannot patch rustls ALPN: {error}") from error


def patch_rustls_alpn_fragment(repo_root: Path, vendor: Path) -> None:
    patch_crate(repo_root, vendor, crate_name=RUSTLS_CRATE, source=RUSTLS_ALPN_FRAGMENT_FILE,
                patch=RUSTLS_ALPN_FRAGMENT_PATCH,
                original=RUSTLS_ALPN_FILES[RUSTLS_ALPN_FRAGMENT_FILE][1],
                result=RUSTLS_ALPN_FRAGMENT_SHA256, label="rustls ALPN fragment size")


def patch_rustls_sigalgs(repo_root: Path, vendor: Path) -> None:
    crate = vendor / RUSTLS_CRATE
    record_path = crate / ".cargo-checksum.json"
    try:
        record = json.loads(record_path.read_text(encoding="utf-8"))
        if not isinstance(record, dict) or not isinstance(record.get("files"), dict):
            raise CryptoShimError("original rustls signature checksum record is invalid")
        patch_path = repo_root / RUSTLS_SIGALG_PATCH
        targets = {item.path for item in node_patches.parse_patch(patch_path.read_text(encoding="utf-8"))}
        if targets != set(RUSTLS_SIGALG_FILES):
            raise CryptoShimError("rustls signature patch targets differ from the pinned files")
        for source, (original, _) in RUSTLS_SIGALG_FILES.items():
            if hashing.sha256_file(crate / source) != original or record["files"].get(source) != original:
                raise CryptoShimError(f"original rustls signature source {source} does not match its pinned checksum")
        node_patches.apply_patch(crate, patch_path)
        for source, (_, result) in RUSTLS_SIGALG_FILES.items():
            if hashing.sha256_file(crate / source) != result:
                raise CryptoShimError(f"patched rustls signature source {source} does not match its pinned checksum")
            record["files"][source] = result
        record_path.write_text(json.dumps(record, separators=(",", ":")), encoding="utf-8")
    except (OSError, ValueError, KeyError, node_patches.PatchError) as error:
        raise CryptoShimError(f"cannot patch rustls signatures: {error}") from error


def patch_rustls_graviola(repo_root: Path, vendor: Path) -> None:
    crate = vendor / RUSTLS_GRAVIOLA_CRATE
    record_path = crate / ".cargo-checksum.json"
    try:
        record = json.loads(record_path.read_text(encoding="utf-8"))
        files = record["files"]
        patch_path = repo_root / RUSTLS_GRAVIOLA_PATCH
        targets = {item.path for item in node_patches.parse_patch(patch_path.read_text(encoding="utf-8"))}
        if targets != set(RUSTLS_GRAVIOLA_FILES):
            raise CryptoShimError("rustls-graviola patch targets differ from the pinned files")
        for source, (original, _) in RUSTLS_GRAVIOLA_FILES.items():
            if hashing.sha256_file(crate / source) != original or files.get(source) != original:
                raise CryptoShimError(f"original rustls-graviola {source} differs from its pinned checksum")
        node_patches.apply_patch(crate, patch_path)
        for source, (_, result) in RUSTLS_GRAVIOLA_FILES.items():
            if hashing.sha256_file(crate / source) != result:
                raise CryptoShimError(f"patched rustls-graviola {source} differs from its pinned checksum")
            files[source] = result
        record_path.write_text(json.dumps(record, separators=(",", ":")), encoding="utf-8")
    except (OSError, ValueError, KeyError, node_patches.PatchError) as error:
        raise CryptoShimError(f"cannot patch rustls-graviola: {error}") from error


def patch_pkcs5(repo_root: Path, vendor: Path) -> None:
    patch_crate(repo_root, vendor, crate_name=PKCS5_CRATE, source=PKCS5_FILE,
                patch=PKCS5_PATCH, original=PKCS5_ORIGINAL_SHA256,
                result=PKCS5_PATCHED_SHA256, label="PKCS5")


def patch_pbe_secrets(repo_root: Path, vendor: Path) -> None:
    for crate, source, patch, original, result in PBE_SECRET_PATCHES:
        patch_crate(repo_root, vendor, crate_name=crate, source=source,
                    patch=patch, original=original, result=result, label="PBE cleanup")


def patch_argon2(repo_root: Path, vendor: Path) -> None:
    patch_crate(repo_root, vendor, crate_name=ARGON2_CRATE, source=ARGON2_FILE,
                patch=ARGON2_PATCH, original=ARGON2_ORIGINAL_SHA256,
                result=ARGON2_PATCHED_SHA256, label="Argon2")


def check_licenses(vendor: Path, entries: list[locks.Input]) -> None:
    for item in entries:
        key = item.name.removeprefix("crate-")
        try:
            manifest = tomllib.loads((vendor / key / "Cargo.toml").read_text(encoding="utf-8"))
            license_text = manifest["package"]["license"]
        except (OSError, KeyError, tomllib.TOMLDecodeError) as error:
            raise CryptoShimError(f"cannot read license for {key}: {error}") from error
        if license_text != item.license:
            raise CryptoShimError(f"license for {key} differs from sources.lock.json")


def check_closure_text(tree_output: str) -> None:
    packages = set()
    for line in tree_output.splitlines():
        tokens = line.split()
        for index, token in enumerate(tokens):
            if len(token) > 1 and token[0] == "v" and token[1].isdigit() and index > 0:
                packages.add(tokens[index - 1].rstrip(","))
    missing = REQUIRED_CRATES - packages
    present = FORBIDDEN_CRATES & packages
    if missing or present:
        raise CryptoShimError(
            f"dependency closure violated: missing {sorted(missing)}, forbidden {sorted(present)}"
        )


def dependency_closure_text(tree: str) -> list[str]:
    check_closure_text(tree)
    packages = set()
    for line in tree.splitlines():
        match = re.match(r"^(\S+) v(\S+)(?:\s|$)", line)
        if match is None:
            raise CryptoShimError(f"unrecognized cargo tree entry: {line}")
        name, version = match.groups()
        if name != "graviola-node-shim":
            packages.add(f"{name}-{version}")
    return sorted(packages)


def header_functions(header_text: str) -> set[str]:
    header_text = re.sub(r"/\*.*?\*/", "", header_text, flags=re.DOTALL)
    return set(re.findall(r"\b((?:gshim|rustls)_[a-z0-9_]+)\s*\(", header_text))


def check_symbols_text(nm_output: str, header_text: str, *, mach_o: bool) -> None:
    exported: set[str] = set()
    forbidden: set[str] = set()
    for line in nm_output.splitlines():
        parts = line.split()
        if len(parts) < 2 or len(parts[-2]) != 1:
            continue
        kind, name = parts[-2], parts[-1]
        if mach_o:
            name = name.removeprefix("_")
        if name.startswith(FORBIDDEN_SYMBOL_PREFIXES):
            forbidden.add(name)
        if kind not in UNDEFINED_SYMBOL_KINDS:
            exported.add(name if kind == "T" else f"{name} ({kind})")
    if forbidden:
        raise CryptoShimError(f"shim archive references OpenSSL symbols: {sorted(forbidden)[:8]}")
    declared = header_functions(header_text)
    if exported != declared:
        raise CryptoShimError(
            f"shim global definitions differ from {HEADER}: "
            f"undeclared {sorted(exported - declared)[:8]}, missing {sorted(declared - exported)}"
        )


def check_mach_o_symbols_text(nm_output: str, header_text: str) -> None:
    check_symbols_text(nm_output, header_text, mach_o=True)


def check_elf_symbols_text(nm_output: str, header_text: str) -> None:
    check_symbols_text(nm_output, header_text, mach_o=False)


def _llvm_tool(env: dict[str, str], name: str) -> Path:
    sysroot = _run(["rustc", "--print", "sysroot"], Path.cwd(), env, "rustc --print sysroot").strip()
    version = _run(["rustc", "-vV"], Path.cwd(), env, "rustc -vV")
    host = next((line.split(":", 1)[1].strip() for line in version.splitlines() if line.startswith("host:")), None)
    if host is None:
        raise CryptoShimError("rustc -vV reported no host triple")
    tool = Path(sysroot) / "lib" / "rustlib" / host / "bin" / name
    if not tool.is_file():
        raise CryptoShimError(f"pinned toolchain has no {name} (install llvm-tools for {TOOLCHAIN}): {tool}")
    return tool


def self_contained_unwind(triple: str) -> Path:
    env = dict(os.environ)
    env["RUSTUP_TOOLCHAIN"] = TOOLCHAIN
    sysroot = _run(["rustc", "--print", "sysroot"], Path.cwd(), env, "rustc --print sysroot").strip()
    archive = Path(sysroot) / "lib" / "rustlib" / triple / "lib" / "self-contained" / "libunwind.a"
    if not archive.is_file():
        raise CryptoShimError(f"pinned toolchain has no self-contained libunwind for {triple}: {archive}")
    return archive


def _check_toolchain_identity(env: dict[str, str], toolchain: str) -> None:
    sysroot = _run(["rustc", "--print", "sysroot"], Path.cwd(), env, "rustc --print sysroot").strip()
    version = _run(["rustc", "-vV"], Path.cwd(), env, "rustc -vV")
    manifest_path = Path(sysroot) / "lib" / "rustlib" / "multirust-channel-manifest.toml"
    try:
        with manifest_path.open("rb") as file:
            manifest = tomllib.load(file)
        date = manifest["date"]
        compiler = manifest["pkg"]["rustc"]["version"]
        if not isinstance(date, str) or not isinstance(compiler, str):
            raise TypeError("invalid date or compiler version")
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise CryptoShimError(f"cannot read Rust channel manifest {manifest_path}: {error}") from error
    if f"nightly-{date}" != toolchain or "-nightly " not in compiler:
        raise CryptoShimError(f"Rust channel manifest does not match {toolchain}: {date}, {compiler}")
    if not version.splitlines() or version.splitlines()[0] != f"rustc {compiler}":
        raise CryptoShimError(f"rustc version does not match channel manifest: {compiler}")


def toolchain_finding(toolchain: str = TOOLCHAIN) -> DoctorFinding:
    env = dict(os.environ)
    env["RUSTUP_TOOLCHAIN"] = toolchain
    try:
        _check_toolchain_identity(env, toolchain)
        tools = [_llvm_tool(env, name) for name in ("llvm-nm", "llvm-ar", "llvm-objcopy")]
    except CryptoShimError as error:
        detail = " ".join(str(error).split())
        return DoctorFinding("rust", False, f"pinned {toolchain} unusable: {detail[:300]}")
    return DoctorFinding("rust", True, f"{toolchain} with {', '.join(tool.name for tool in tools)}")


def _source_replacement(vendor: Path) -> list[str]:
    return [
        "--config", 'source.crates-io.replace-with="vendored-sources"',
        "--config", f'source.vendored-sources.directory="{vendor}"',
    ]


def check_vendor_lock(build_lock_text: str, vendor_lock_text: str) -> None:
    build = cargo_lock_packages(build_lock_text)
    vendor = cargo_lock_packages(vendor_lock_text)
    for package in build:
        if package.get("name") == "graviola" and package.get("version") == "0.4.4":
            deps = package.get("dependencies")
            if not isinstance(deps, list) or "sha1" not in deps or "subtle" not in deps:
                raise CryptoShimError("build lock does not include Graviola RSA dependencies")
            package["dependencies"] = [dep for dep in deps if dep not in {"sha1", "subtle"}]
        if package.get("name") == "rustls-graviola" and package.get("version") == "0.4.0":
            deps = package.get("dependencies")
            if not isinstance(deps, list) or "zeroize" not in deps:
                raise CryptoShimError("build lock does not include rustls-graviola zeroize")
            package["dependencies"] = [dep for dep in deps if dep != "zeroize"]
    if build != vendor:
        raise CryptoShimError("vendor lock differs from the pre-patch build lock")


def fetch(repo_root: Path) -> Path:
    crate = repo_root / CRATE_DIR
    try:
        rustls.prepare_source(repo_root, rustls.fetch_source(repo_root))
    except rustls.RustlsError as error:
        raise CryptoShimError(str(error)) from error
    cargo_lock_text = (crate / "Cargo.lock").read_text(encoding="utf-8")
    vendor_lock_text = (crate / "Cargo.vendor.lock").read_text(encoding="utf-8")
    check_vendor_lock(cargo_lock_text, vendor_lock_text)
    try:
        entries = check_locks(locks.load_sources(repo_root / "sources.lock.json"), cargo_lock_text)
    except locks.LockError as error:
        raise CryptoShimError(str(error)) from error
    vendor = vendor_dir(repo_root)
    staging = vendor.with_name("vendor.partial")
    if staging.exists():
        shutil.rmtree(staging)
    env = _cargo_env(repo_root)
    plan = work_dir(repo_root) / "vendor-plan"
    if plan.exists():
        shutil.rmtree(plan)
    shutil.copytree(crate, plan)
    (plan / "Cargo.lock").write_text(vendor_lock_text, encoding="utf-8")
    manifest = plan / "Cargo.toml"
    contents = manifest.read_text(encoding="utf-8")
    contents = contents.replace("../build/rustls/source/rustls-ffi-0.15.7",
                                str(repo_root / "build/rustls/source/rustls-ffi-0.15.7"))
    manifest.write_text(contents, encoding="utf-8")
    try:
        _run(["cargo", "vendor", "--locked", "--versioned-dirs", "--manifest-path", str(manifest),
              str(staging)], plan, env, "cargo vendor")
        check_vendor(staging, cargo_lock_text, patched=False)
        check_licenses(staging, entries)
        patch_graviola(repo_root, staging)
        patch_graviola_streaming(repo_root, staging)
        patch_graviola_rsa(repo_root, staging)
        patch_graviola_ed25519(repo_root, staging)
        patch_graviola_rsa_keys(repo_root, staging)
        patch_graviola_sources(repo_root, staging, GRAVIOLA_MLKEM_PATCH, GRAVIOLA_MLKEM_FILES, "ML-KEM")
        patch_graviola_sources(repo_root, staging, GRAVIOLA_ECDSA_PATCH, GRAVIOLA_ECDSA_FILES, "ECDSA")
        patch_graviola_sources(repo_root, staging, GRAVIOLA_RSA_LEGACY_PATCH, GRAVIOLA_RSA_LEGACY_FILES, "RSA legacy import")
        patch_graviola_sources(repo_root, staging, GRAVIOLA_WIDE_EXPONENT_PATCH, GRAVIOLA_WIDE_EXPONENT_FILES, "RSA wide exponent")
        patch_graviola_sources(repo_root, staging, GRAVIOLA_LEGACY_FACTOR_PATCH, GRAVIOLA_LEGACY_FACTOR_FILES, "RSA legacy small factors")
        patch_graviola_prime(repo_root, staging)
        patch_argon2(repo_root, staging)
        patch_webpki(repo_root, staging, WEBPKI_PATCH, WEBPKI_FILES)
        patch_webpki(repo_root, staging, WEBPKI_CRL_PATCH, WEBPKI_CRL_FILES)
        patch_webpki(repo_root, staging, WEBPKI_DIRECT_CRL_PATCH, WEBPKI_DIRECT_CRL_FILES)
        patch_webpki(repo_root, staging, WEBPKI_DIRECTORY_PATCH, WEBPKI_DIRECTORY_FILES)
        patch_webpki(repo_root, staging, WEBPKI_BLOCKLIST_PATCH, WEBPKI_BLOCKLIST_FILES)
        patch_webpki(repo_root, staging, WEBPKI_V1_END_ENTITY_PATCH, WEBPKI_V1_END_ENTITY_FILES)
        patch_webpki(repo_root, staging, WEBPKI_V1_WILDCARD_PATCH, WEBPKI_V1_WILDCARD_FILES)
        patch_webpki(repo_root, staging, WEBPKI_SELF_SIGNED_PATCH, WEBPKI_SELF_SIGNED_FILES)
        patch_webpki(repo_root, staging, WEBPKI_PARTIAL_DIRECT_PATCH, WEBPKI_PARTIAL_DIRECT_FILES)
        patch_webpki(repo_root, staging, WEBPKI_PARTIAL_REVOCATION_PATCH, WEBPKI_PARTIAL_REVOCATION_FILES)
        patch_rustls(repo_root, staging)
        patch_rustls_crl(repo_root, staging)
        patch_rustls_alpn(repo_root, staging)
        patch_rustls_alpn_fragment(repo_root, staging)
        patch_rustls_sigalgs(repo_root, staging)
        patch_crate(repo_root, staging, crate_name=RUSTLS_CRATE, source=RUSTLS_KX_FILE,
                    patch=RUSTLS_KX_PATCH, original=RUSTLS_SIGALG_FILES[RUSTLS_KX_FILE][1],
                    result=RUSTLS_KX_SHA256, label="rustls key exchange preference")
        patch_crate(repo_root, staging, crate_name=RUSTLS_CRATE, source=RUSTLS_KX_FILE,
                    patch=RUSTLS_LEGACY_VERSION_PATCH, original=RUSTLS_KX_SHA256,
                    result=RUSTLS_LEGACY_VERSION_SHA256, label="rustls legacy protocol alert")
        patch_crate(repo_root, staging, crate_name=RUSTLS_CRATE, source=RUSTLS_KX_FILE,
                    patch=RUSTLS_IDENTITY_ALERT_PATCH, original=RUSTLS_LEGACY_VERSION_SHA256,
                    result=RUSTLS_IDENTITY_ALERT_SHA256, label="rustls server identity alert")
        patch_crate(repo_root, staging, crate_name=RUSTLS_CRATE, source=RUSTLS_TLS12_ALERT_FILE,
                    patch=RUSTLS_TLS12_ALERT_PATCH, original=RUSTLS_SIGALG_FILES[RUSTLS_TLS12_ALERT_FILE][1],
                    result=RUSTLS_TLS12_ALERT_SHA256, label="rustls TLS 1.2 client alert")
        for source, (patch, original, result) in RUSTLS_CERT_FILES.items():
            patch_crate(repo_root, staging, crate_name=RUSTLS_CRATE, source=source,
                        patch=patch, original=original, result=result, label="rustls certificate size")
        patch_rustls_graviola(repo_root, staging)
        patch_pkcs5(repo_root, staging)
        patch_pbe_secrets(repo_root, staging)
        check_vendor(staging, cargo_lock_text)
    except CryptoShimError:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    if vendor.exists():
        shutil.rmtree(vendor)
    staging.rename(vendor)
    return vendor


def patch_rustflags(repo_root: Path) -> tuple[str, ...]:
    try:
        return tuple(f"--cfg=node_build_patch_{hashing.sha256_file(repo_root / path)}"
                     for path in (GRAVIOLA_PATCH, GRAVIOLA_STREAM_PATCH, GRAVIOLA_RSA_PATCH,

                                  GRAVIOLA_RSA_OVERLAY, GRAVIOLA_ED25519_PATCH, GRAVIOLA_RSA_KEYS_PATCH,
                                  GRAVIOLA_RSA_KEYS_OVERLAY, GRAVIOLA_MLKEM_PATCH, GRAVIOLA_ECDSA_PATCH, GRAVIOLA_RSA_LEGACY_PATCH, GRAVIOLA_WIDE_EXPONENT_PATCH, GRAVIOLA_LEGACY_FACTOR_PATCH, GRAVIOLA_PRIME_PATCH, GRAVIOLA_PRIME_OVERLAY, ARGON2_PATCH, WEBPKI_PATCH, WEBPKI_CRL_PATCH, WEBPKI_DIRECT_CRL_PATCH, WEBPKI_DIRECTORY_PATCH, WEBPKI_BLOCKLIST_PATCH, WEBPKI_V1_END_ENTITY_PATCH, WEBPKI_V1_WILDCARD_PATCH, WEBPKI_SELF_SIGNED_PATCH, WEBPKI_PARTIAL_DIRECT_PATCH, WEBPKI_PARTIAL_REVOCATION_PATCH, RUSTLS_FFI_SELF_SIGNED_PATCH, RUSTLS_FFI_PARTIAL_PATCH, RUSTLS_FFI_PARTIAL_REVOCATION_PATCH,
                                  RUSTLS_FFI_BLOCKLIST_PATCH, RUSTLS_FFI_DIRECTORY_PATCH, RUSTLS_FFI_ALPN_PATCH, RUSTLS_FFI_SIGALG_PATCH, RUSTLS_FFI_KX_PATCH, RUSTLS_FFI_CERT_COMP_PATCH,
                                  *(item[0] for item in RUSTLS_CRL_FILES.values()),
                                  *(item[0] for item in RUSTLS_CERT_FILES.values()),
                                  *(Path("rust/src") / name for name in ("crl_directory.rs", "crl_name.rs", "owned_crl_lookup.rs")),
                                  PKCS5_PATCH, RUSTLS_PATCH, RUSTLS_CLIENT_PATCH, RUSTLS_VERIFY_PATCH,
                                  RUSTLS_GRAVIOLA_PATCH, RUSTLS_FRAGMENT_PATCH, RUSTLS_ALPN_PATCH, RUSTLS_ALPN_FRAGMENT_PATCH, RUSTLS_SIGALG_PATCH, RUSTLS_KX_PATCH, RUSTLS_LEGACY_VERSION_PATCH, RUSTLS_IDENTITY_ALERT_PATCH, RUSTLS_TLS12_ALERT_PATCH,

                                  *(entry[2] for entry in PBE_SECRET_PATCHES)))
    except OSError as error:
        raise CryptoShimError(f"cannot hash crate patch: {error}") from error


def build_archive(repo_root: Path, triple: str, *, use_kache: bool = False) -> tuple[Path, list[str]]:
    crate = repo_root / CRATE_DIR
    try:
        entry = locks.load_sources(repo_root / "sources.lock.json").get("rustls-ffi-source")
        source = rustls.cached_source(repo_root, entry)
        locks.verify_file(source, entry)
        rustls.prepare_source(repo_root, source)
    except (rustls.RustlsError, locks.LockError, locks.FetchError, OSError) as error:
        raise CryptoShimError(f"rustls source unavailable; run fetch: {error}") from error
    cargo_lock_text = (crate / "Cargo.lock").read_text(encoding="utf-8")
    try:
        entries = check_locks(locks.load_sources(repo_root / "sources.lock.json"), cargo_lock_text)
    except locks.LockError as error:
        raise CryptoShimError(str(error)) from error
    vendor = vendor_dir(repo_root)
    check_vendor(vendor, cargo_lock_text)
    check_licenses(vendor, entries)
    arch = MACH_O_ARCHS.get(triple)
    cpu = ELF_CPUS.get(triple)
    if arch is None and cpu is None:
        raise CryptoShimError(f"unsupported shim target: {triple}")
    recipe = recipes.recipe_for_triple(triple)
    env = _cargo_env(repo_root, use_kache=use_kache)
    env["CARGO_NET_OFFLINE"] = "true"
    rustflags = [
        f"--remap-path-prefix={vendor}=/vendor",
        f"--remap-path-prefix={crate}=/rust",
        f"--remap-path-prefix={rustls.work_dir(repo_root)}=/rustls",
        *patch_rustflags(repo_root),
    ]
    if cpu is not None:
        rustflags.append(f"-Ctarget-cpu={cpu}")
        if triple.startswith("aarch64"):
            rustflags.append("-Ctarget-feature=+aes,+sha2,+neon")
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(rustflags)
    if arch is not None:
        env["MACOSX_DEPLOYMENT_TARGET"] = recipe["deployment_target"]
    manifest = ["--manifest-path", str(crate / "Cargo.toml")]
    offline = ["--offline", "--frozen", *_source_replacement(vendor)]
    tree_command = ["cargo", "tree", *manifest, *offline, "--target", triple, "--edges", "normal,build",
                    "--prefix", "none", "--format", "{p}"]
    closure = dependency_closure_text(_run(tree_command, crate, env, "cargo tree"))
    _run(["cargo", "build", *manifest, *offline, "--release", "--target", triple],
         crate, env, "cargo build")
    if dependency_closure_text(_run(tree_command, crate, env, "cargo tree")) != closure:
        raise CryptoShimError("crypto dependency closure changed during build")
    release = work_dir(repo_root) / "target" / triple / "release"
    built = release / f"lib{LIBRARY}.a"
    if not built.is_file():
        raise CryptoShimError(f"cargo build produced no archive: {built}")
    rustls_header = rustls.work_dir(repo_root) / "source" / "rustls-ffi-0.15.7" / "src" / "rustls.h"
    header_text = (repo_root / HEADER).read_text(encoding="utf-8") + rustls_header.read_text(encoding="utf-8")
    raw_symbols = _run([str(_llvm_tool(env, "llvm-nm")), "-g", str(built)], crate, env, "llvm-nm")
    rustls_symbols = {
        (parts[-1].removeprefix("_") if arch else parts[-1]) for line in raw_symbols.splitlines()
        if len(parts := line.split()) >= 2 and parts[-2] == "T"
        and (parts[-1].removeprefix("_") if arch else parts[-1]).startswith("rustls_")
    }
    declared = header_functions(header_text)
    if not rustls_symbols or rustls_symbols - declared:
        raise CryptoShimError(f"rustls exports not declared in rustls.h: {sorted(rustls_symbols - declared)}")
    exports_set = header_functions((repo_root / HEADER).read_text(encoding="utf-8")) | rustls_symbols
    exports = release / f"{LIBRARY}.exports"
    exports.write_text("".join(f"{'_' if arch else ''}{name}\n" for name in sorted(exports_set)), encoding="utf-8")
    prelinked = release / f"{LIBRARY}.o"
    if arch:
        _run(["clang", "-r", "-nostdlib", "-arch", arch, "-Wl,-S", f"-Wl,-exported_symbols_list,{exports}",
              str(built), "-o", str(prelinked)], crate, env, "prelink")
    else:
        _run(["ld.bfd", "-r", "--whole-archive", str(built), "--no-whole-archive", "-o", str(prelinked)],
             crate, env, "prelink")
        _run([str(_llvm_tool(env, "llvm-objcopy")), "--strip-debug", f"--keep-global-symbols={exports}",
              str(prelinked)], crate, env, "localize symbols")
    symbols = _run([str(_llvm_tool(env, "llvm-nm")), "-g", str(prelinked)], crate, env, "llvm-nm")
    check_symbols_text(symbols, " ".join(f"{name}(" for name in sorted(exports_set)), mach_o=bool(arch))
    archive = release / f"lib{LIBRARY}-prelinked.a"
    archive.unlink(missing_ok=True)
    ar_format = ["--format=darwin"] if arch else []
    _run([str(_llvm_tool(env, "llvm-ar")), "rcsD", *ar_format, str(archive), str(prelinked)],
         crate, env, "llvm-ar")
    digest = hashing.sha256_file(archive)
    staged = work_dir(repo_root) / triple / f"lib{LIBRARY}.a"
    staged.parent.mkdir(parents=True, exist_ok=True)
    if not staged.is_file() or hashing.sha256_file(staged) != digest:
        partial = staged.with_name(f"{staged.name}.partial")
        shutil.copyfile(archive, partial)
        os.replace(partial, staged)
    return staged, closure


def invalidate_stale_links(release: Path, archive_sha256: str, symbols: set[str]) -> list[str]:
    stamp = release / LINK_STAMP
    if stamp.is_file() and stamp.read_text(encoding="utf-8").strip() == archive_sha256:
        return []
    needles = [name.encode() for name in sorted(symbols)]
    removed: list[str] = []
    if release.is_dir():
        for path in sorted(release.iterdir()):
            if path.is_symlink() or not path.is_file() or not os.access(path, os.X_OK):
                continue
            data = path.read_bytes()
            if any(needle in data for needle in needles):
                path.unlink()
                removed.append(path.name)
    release.mkdir(parents=True, exist_ok=True)
    stamp.write_text(f"{archive_sha256}\n", encoding="utf-8")
    return removed



def patch_node(repo_root: Path, source: Path) -> str:
    status = node_patches.apply_series(repo_root, source, CryptoShimError)
    header = (repo_root / HEADER).read_bytes()
    destination = source / NODE_HEADER
    if not destination.is_file() or destination.read_bytes() != header:
        destination.write_bytes(header)
    return status


def install_tls_sources(repo_root: Path, source: Path) -> None:
    target = source / "src" / "crypto" / "rustls"
    target.mkdir(parents=True, exist_ok=True)
    sources = [repo_root / "tls" / name for name in TLS_SOURCES]
    sources.append(rustls.work_dir(repo_root) / "source" / "rustls-ffi-0.15.7" / "src" / "rustls.h")
    for item in sources:
        destination = target / item.name
        data = item.read_bytes()
        if destination.is_symlink():
            raise CryptoShimError(f"TLS source destination is a symlink: {destination}")
        if not destination.is_file() or destination.read_bytes() != data:
            partial = destination.with_name(destination.name + ".partial")
            if partial.is_symlink():
                raise CryptoShimError(f"TLS source staging path is a symlink: {partial}")
            try:
                partial.write_bytes(data)
                os.replace(partial, destination)
            finally:
                partial.unlink(missing_ok=True)


def prepare(repo_root: Path, source: Path, triple: str, *, use_kache: bool = False) -> ShimReceipt:
    archive, closure = build_archive(repo_root, triple, use_kache=use_kache)
    status = patch_node(repo_root, source)
    install_tls_sources(repo_root, source)
    archive_sha256 = hashing.sha256_file(archive)
    invalidate_stale_links(
        source / "out" / "Release", archive_sha256,
        header_functions((repo_root / HEADER).read_text(encoding="utf-8") +
                         (rustls.work_dir(repo_root) / "source" / "rustls-ffi-0.15.7" / "src" / "rustls.h")
                         .read_text(encoding="utf-8")),
    )
    return {
        "archive": str(archive),
        "archive_sha256": archive_sha256,
        "toolchain": TOOLCHAIN,
        "node_patch": str(NODE_PATCH),
        "node_patch_sha256": hashing.sha256_file(repo_root / NODE_PATCH),
        "node_patch_status": status,
        "dependency_closure": closure,
    }
