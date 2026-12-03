import hashlib
import io
import json
import shutil
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from buildsys import (
    notices,
    package,
    product,
    qualify_runner,
    relocate,
    smoke,
    validate_product,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
TRIPLE = "aarch64-apple-darwin"


def archive(path, prefix, files):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(path, "w:gz") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(f"{prefix}/{name}")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return path


def source(name, version, path, role, url, license):
    data = path.read_bytes()
    return {"name": name, "version": version, "role": role, "url": url,
            "sha256": hashlib.sha256(data).hexdigest(), "size": len(data), "license": license}


class NoticeTest(unittest.TestCase):
    def setUp(self):
        scratch = REPO_ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        directory = tempfile.TemporaryDirectory(dir=scratch)
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        cache = self.root / "build/cache"
        node = archive(cache / "node-26.14.0.tar.gz", "node-v26.14.0", {
            "LICENSE": b"Node MIT",
            "deps/LIEF/LICENSE": b"LIEF Apache",
            "deps/LIEF/third-party/mbedtls/LICENSE": b"mbedTLS Apache",
            "deps/LIEF/third-party/mbedtls/tf-psa-crypto/LICENSE": b"PSA Apache",
            "deps/openssl/openssl/LICENSE.txt": b"OpenSSL Apache",
        })
        self.node_archive = node
        rustls = archive(cache / "rustls-ffi-source-0.15.7.tar.gz", "rustls-ffi-0.15.7", {
            "LICENSE": b"rustls-ffi license",
        })
        self.crate = archive(self.root / "build/crypto-shim/cargo-home/registry/cache/index/graviola-0.4.4.crate",
                             "graviola-0.4.4", {
            ".cargo_vcs_info.json": b'{"git":{"sha1":"1b8653c28fafd6deb413e9dfd44ca0917f7fa34a"}}',
            "src/low/asm.rs": b"// Copyright Amazon.com, Inc.\n// SPDX-License-Identifier: Apache-2.0\n",
        })
        fallback = self.root / "notices/upstream/graviola/LICENSE"
        fallback.parent.mkdir(parents=True)
        shutil.copyfile(REPO_ROOT / "notices/upstream/graviola/LICENSE", fallback)
        self.fallback = fallback
        entries = [
            source("node", "26.14.0", node, "source", "https://example.test/node.tar.gz", "MIT"),
            source("rustls-ffi-source", "0.15.7", rustls, "source", "https://example.test/rustls.crate", "MIT"),
            source("crate-graviola-0.4.4", "0.4.4", self.crate, "crate",
                   "https://static.crates.io/crates/graviola/graviola-0.4.4.crate", "Apache-2.0 OR ISC OR MIT-0"),
        ]
        (self.root / "sources.lock.json").write_text(json.dumps({"schema_version": 1, "inputs": entries}), encoding="utf-8")
        (self.root / "rust").mkdir()
        checksum = entries[-1]["sha256"]
        (self.root / "rust/Cargo.lock").write_text(
            f'[[package]]\nname = "graviola"\nversion = "0.4.4"\n'
            f'source = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "{checksum}"\n',
            encoding="utf-8")
        self.selected = {"graviola-0.4.4", "rustls-ffi-0.15.7"}

    def test_collects_verified_archive_and_embedded_attribution_offline(self):
        with patch("socket.socket", side_effect=AssertionError("network access")):
            files = notices.collect(self.root, TRIPLE, self.selected)
        self.assertEqual(files["rustls-ffi-0.15.7/LICENSE"], b"rustls-ffi license")
        self.assertEqual(files["node/deps/LIEF/third-party/mbedtls/LICENSE"], b"mbedTLS Apache")
        self.assertEqual(files["node/deps/openssl/openssl/LICENSE.txt"], b"OpenSSL Apache")
        self.assertIn(b"Copyright Amazon.com, Inc.", files["graviola-0.4.4/SOURCE-ATTRIBUTIONS.txt"])
        self.assertEqual(files["graviola-0.4.4/LICENSE"], self.fallback.read_bytes())
        self.assertIn(b"graviola-0.4.4", files["README.txt"])
        self.assertIn(b"graviola-0.4.4: Apache-2.0 OR ISC OR MIT-0\n  modified locally", files["README.txt"])
        self.assertIn(b"rustls-ffi-0.15.7: MIT\n  modified locally", files["README.txt"])
        self.assertIn(b"LIEF's bundled mbedTLS is a non-OpenSSL exception", files["README.txt"])
        self.assertEqual(files, notices.collect(self.root, TRIPLE, self.selected))

    def test_package_contains_notices_offline_and_is_reproducible(self):
        source_dir = self.root / "source"
        source_dir.mkdir()
        (source_dir / "LICENSE").write_bytes(b"Node license")
        receipt = self.root / "build" / TRIPLE / "build-receipt.json"
        receipt.parent.mkdir(parents=True)
        stage = receipt.parent / "stage" / product.INSTALL_DIRNAME
        node_binary = stage / "bin/node"
        node_binary.parent.mkdir(parents=True)
        node_binary.write_bytes(b"fixture node")
        receipt.write_text(json.dumps({
            "built_node_sha256": hashlib.sha256(node_binary.read_bytes()).hexdigest(),
            "sources_lock_sha256": hashlib.sha256((self.root / "sources.lock.json").read_bytes()).hexdigest(),
            "crypto_shim": {"dependency_closure": sorted(self.selected)},
        }), encoding="utf-8")
        with (patch("socket.socket", side_effect=AssertionError("network access")),
              patch.object(package, "install_to_stage", return_value=stage),
              patch.object(package, "write_hardening_report", return_value={}),
              patch.object(validate_product, "validate_install_tree", return_value=[])):
            first = package.package(self.root, TRIPLE, source_dir)
            first_bytes = Path(first["archive"]).read_bytes()
            with tarfile.open(first["archive"]) as tar:
                name = f"{product.INSTALL_DIRNAME}/licenses/crypto/graviola-0.4.4/SOURCE-ATTRIBUTIONS.txt"
                stream = tar.extractfile(name)
                assert stream is not None
                self.assertIn(b"Copyright Amazon.com", stream.read())
                self.assertIsNotNone(tar.extractfile(
                    f"{product.INSTALL_DIRNAME}/licenses/crypto/node/deps/LIEF/third-party/mbedtls/LICENSE"))
            Path(first["archive"]).unlink()
            second = package.package(self.root, TRIPLE, source_dir)
            self.assertEqual(first_bytes, Path(second["archive"]).read_bytes())
        with (patch.object(validate_product, "validate_install_tree", return_value=[]),
              patch.object(smoke, "run_suite", return_value=[]),
              patch.object(relocate, "verify_relocation", return_value=[])):
            result = qualify_runner.qualify(self.root, TRIPLE)
            self.assertEqual(result["product_checks"], [{
                "name": "crypto-notices", "ok": True, "detail": "verified against build inputs",
            }])
            target = stage / "licenses/crypto/graviola-0.4.4/LICENSE"
            original = target.read_bytes()
            extra = target.parent / "extra.txt"
            for kind in ("altered", "missing", "extra"):
                if kind == "altered":
                    target.write_bytes(b"changed")
                elif kind == "missing":
                    target.unlink()
                else:
                    extra.write_bytes(b"unknown")
                Path(second["archive"]).unlink()
                package.create_archive(stage, Path(second["archive"]))
                with self.subTest(kind=kind), self.assertRaisesRegex(qualify_runner.QualifyError, "notices differ"):
                    qualify_runner.qualify(self.root, TRIPLE)
                target.write_bytes(original)
                extra.unlink(missing_ok=True)

    def test_upstream_notice_must_match_the_crate_revision(self):
        other = archive(self.root / "other.crate", "graviola-0.4.4", {
            ".cargo_vcs_info.json": b'{"git":{"sha1":"different"}}',
            "src/low/asm.rs": b"// Copyright Amazon.com, Inc.\n",
        })
        with self.assertRaisesRegex(notices.NoticeError, "source revision does not match"):
            notices.archive_notices(other, "graviola-0.4.4", graviola=True,
                                    expected_vcs=notices.FALLBACK_VCS["graviola-0.4.4"])

    def test_new_locked_crate_without_license_fails_closed(self):
        crate = archive(self.root / "build/crypto-shim/cargo-home/registry/cache/index/unlicensed-1.0.0.crate",
                        "unlicensed-1.0.0", {"src/lib.rs": b"pub fn example() {}"})
        entry = source("crate-unlicensed-1.0.0", "1.0.0", crate, "crate",
                       "https://static.crates.io/crates/unlicensed/unlicensed-1.0.0.crate", "MIT")
        lock_path = self.root / "sources.lock.json"
        lock = json.loads(lock_path.read_text(encoding="utf-8"))
        lock["inputs"].append(entry)
        lock_path.write_text(json.dumps(lock), encoding="utf-8")
        with (self.root / "rust/Cargo.lock").open("a", encoding="utf-8") as cargo:
            cargo.write(f'\n[[package]]\nname = "unlicensed"\nversion = "1.0.0"\n'
                        f'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                        f'checksum = "{entry["sha256"]}"\n')
        with self.assertRaisesRegex(notices.NoticeError, "no license file for unlicensed"):
            notices.collect(self.root, TRIPLE, self.selected | {"unlicensed-1.0.0"})

    def test_missing_or_altered_inputs_and_unknown_closure_fail(self):
        for item in (self.crate, self.fallback, self.node_archive):
            original = item.read_bytes()
            item.write_bytes(original + b"tampered")
            with self.subTest(path=item), self.assertRaises(notices.NoticeError):
                notices.collect(self.root, TRIPLE, self.selected)
            item.unlink()
            with self.subTest(path=item), self.assertRaises(notices.NoticeError):
                notices.collect(self.root, TRIPLE, self.selected)
            item.write_bytes(original)
        with self.assertRaisesRegex(notices.NoticeError, "unlocked crypto closure"):
            notices.collect(self.root, TRIPLE, self.selected | {"unlocked-1.0.0"})
