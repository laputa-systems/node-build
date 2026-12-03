import ast
import hashlib
import json
import os
import re
import shlex
import shutil
import sys
import tarfile
import tempfile
import tomllib
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from buildlib import locks

from buildsys import crypto_shim, crypto_vectors, node, node_patches, x509_oids

SCRATCH = REPO_ROOT / ".work" / "tmp"
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"


def write_lock(directory: Path, mutate) -> locks.SourcesLock:
    data = json.loads((REPO_ROOT / "sources.lock.json").read_text(encoding="utf-8"))
    mutate(data)
    path = directory / "sources.lock.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return locks.load_sources(path)


def crate_entry(data: dict, name: str) -> dict:
    return next(item for item in data["inputs"] if item["name"].startswith(f"crate-{name}-"))


class LockTest(unittest.TestCase):
    def setUp(self):
        self.cargo_lock = (REPO_ROOT / crypto_shim.CRATE_DIR / "Cargo.lock").read_text(encoding="utf-8")

    def test_direct_dependencies_are_exactly_pinned_in_both_locks(self):
        manifest = tomllib.loads((REPO_ROOT / crypto_shim.CRATE_DIR / "Cargo.toml").read_text(encoding="utf-8"))
        dependencies = manifest["dependencies"]
        entries = crypto_shim.check_locks(locks.load_sources(REPO_ROOT / "sources.lock.json"), self.cargo_lock)
        self.assertEqual({item.name.removeprefix("crate-") for item in entries},
                         set(crypto_shim.registry_checksums(crypto_shim.cargo_lock_packages(self.cargo_lock))))
        self.assertEqual(dependencies["rustls-ffi"]["features"], ["graviola"])
        self.assertFalse(dependencies["rustls-ffi"]["default-features"])
        for name in crypto_shim.LOCKED_CRATES:
            self.assertTrue(dependencies[name]["version"].startswith("="))
            self.assertFalse(dependencies[name]["default-features"])
        for item in entries:
            with self.subTest(crate=item.name):
                self.assertEqual(item.role, "crate")
                self.assertIsNotNone(item.license)
                self.assertIsNotNone(item.purpose)

    def test_lock_drift_is_rejected(self):
        bad_checksum = re.sub(
            r'(name = "graviola"\nversion = "0.4.4"\nsource = "[^"]+"\nchecksum = ")[0-9a-f]',
            r"\g<1>0", self.cargo_lock, count=1,
        )
        self.assertNotEqual(bad_checksum, self.cargo_lock)
        mutations = {
            "missing entry": lambda data: data["inputs"].remove(crate_entry(data, "scrypt")),
            "wrong version": lambda data: crate_entry(data, "sha2").update(version="0.11.0"),
            "foreign url": lambda data: crate_entry(data, "hkdf").update(url="https://example.invalid/hkdf.crate"),
            "unapproved license": lambda data: crate_entry(data, "hkdf").update({"license": "GPL-3.0-only"}),
        }
        with tempfile.TemporaryDirectory(dir=SCRATCH) as scratch:
            for label, mutate in mutations.items():
                with self.subTest(label=label), self.assertRaises(crypto_shim.CryptoShimError):
                    crypto_shim.check_locks(write_lock(Path(scratch), mutate), self.cargo_lock)
            with self.assertRaisesRegex(crypto_shim.CryptoShimError, "graviola-0.4.4"):
                crypto_shim.check_locks(locks.load_sources(REPO_ROOT / "sources.lock.json"), bad_checksum)

    def test_registry_crates_must_come_from_crates_io_with_a_checksum(self):
        good = f'[[package]]\nname = "a"\nversion = "1.0.0"\nsource = "{CRATES_IO}"\nchecksum = "{"ab" * 32}"\n'
        self.assertEqual(crypto_shim.registry_checksums(crypto_shim.cargo_lock_packages(good)), {"a-1.0.0": "ab" * 32})
        for text in (
            good.replace(CRATES_IO, "git+https://example.invalid/a"),
            good.replace(f'checksum = "{"ab" * 32}"\n', ""),
        ):
            with self.subTest(text=text), self.assertRaises(crypto_shim.CryptoShimError):
                crypto_shim.registry_checksums(crypto_shim.cargo_lock_packages(text))


class CargoCacheTest(unittest.TestCase):
    def test_explicit_cache_choice_overrides_inherited_rust_wrappers(self):
        with tempfile.TemporaryDirectory(dir=REPO_ROOT / ".work/tmp") as scratch:
            root = Path(scratch)
            wrappers = {
                "RUSTC_WRAPPER": "/old/rustc-wrapper",
                "RUSTC_WORKSPACE_WRAPPER": "/old/workspace-wrapper",
                "CARGO_BUILD_RUSTC_WRAPPER": "/old/cargo-wrapper",
                "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER": "/old/cargo-workspace-wrapper",
            }
            with patch.dict(os.environ, wrappers):
                for use_kache, expected in ((True, "kache"), (False, "")):
                    env = crypto_shim._cargo_env(root, use_kache=use_kache)
                    self.assertEqual(env["RUSTC_WRAPPER"], expected)
                    self.assertEqual(env["RUSTC_WORKSPACE_WRAPPER"], "")
                    self.assertNotIn("CARGO_BUILD_RUSTC_WRAPPER", env)
                    self.assertNotIn("CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER", env)


class ClosureReceiptTest(unittest.TestCase):
    def test_prepared_shim_records_the_build_closure(self):
        SCRATCH.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=SCRATCH) as scratch:
            root = Path(scratch)
            shutil.copytree(REPO_ROOT / "tls", root / "tls")
            header = root / crypto_shim.HEADER
            header.parent.mkdir(parents=True)
            header.write_text("void gshim_x(void);\n", encoding="utf-8")
            rustls_header = root / "build/rustls/source/rustls-ffi-0.15.7/src/rustls.h"
            rustls_header.parent.mkdir(parents=True)
            rustls_header.write_text("void rustls_x(void);\n", encoding="utf-8")
            patch_path = root / crypto_shim.NODE_PATCH
            patch_path.parent.mkdir(parents=True)
            patch_path.write_text("patch", encoding="utf-8")
            binary = root / "archive.a"
            binary.write_bytes(b"archive")
            closure = ["graviola-0.4.4", "rustls-ffi-0.15.7"]
            with (patch.object(crypto_shim, "build_archive", return_value=(binary, closure)),
                  patch.object(crypto_shim, "patch_node", return_value="applied"),
                  patch.object(crypto_shim, "invalidate_stale_links")):
                receipt = crypto_shim.prepare(root, root / "node", "aarch64-apple-darwin")
            self.assertEqual(receipt["dependency_closure"], closure)
            self.assertEqual(receipt["archive_sha256"], hashlib.sha256(b"archive").hexdigest())


class VendorTest(unittest.TestCase):
    LOCK = (
        f'[[package]]\nname = "local"\nversion = "0.1.0"\n\n'
        f'[[package]]\nname = "a"\nversion = "1.0.0"\nsource = "{CRATES_IO}"\nchecksum = "{"11" * 32}"\n\n'
        f'[[package]]\nname = "b"\nversion = "2.0.0"\nsource = "{CRATES_IO}"\nchecksum = "{"22" * 32}"\n'
    )

    def vendor(self, root: Path, crates: dict[str, str]) -> Path:
        vendor = root / "vendor"
        for name, checksum in crates.items():
            (vendor / name).mkdir(parents=True)
            (vendor / name / ".cargo-checksum.json").write_text(
                json.dumps({"files": {}, "package": checksum}), encoding="utf-8")
        return vendor

    def test_vendored_crates_must_match_cargo_lock(self):
        cases = {
            "exact": ({"a-1.0.0": "11" * 32, "b-2.0.0": "22" * 32}, None),
            "missing": ({"a-1.0.0": "11" * 32}, "vendored crates"),
            "extra": ({"a-1.0.0": "11" * 32, "b-2.0.0": "22" * 32, "c-3.0.0": "33" * 32}, "vendored crates"),
            "tampered": ({"a-1.0.0": "11" * 32, "b-2.0.0": "33" * 32}, "b-2.0.0 does not match"),
        }
        for label, (crates, error) in cases.items():
            with self.subTest(label=label), tempfile.TemporaryDirectory(dir=SCRATCH) as scratch:
                vendor = self.vendor(Path(scratch), crates)
                if error is None:
                    crypto_shim.check_vendor(vendor, self.LOCK)
                else:
                    with self.assertRaisesRegex(crypto_shim.CryptoShimError, error):
                        crypto_shim.check_vendor(vendor, self.LOCK)

    def test_patched_vendor_checks_both_source_and_patched_content(self):
        original = b"before\n"
        changed = b"after\n"
        old_hash = hashlib.sha256(original).hexdigest()
        new_hash = hashlib.sha256(changed).hexdigest()
        cargo = f'[[package]]\nname = "graviola"\nversion = "0.4.4"\nsource = "{CRATES_IO}"\nchecksum = "{"11" * 32}"\n'
        with tempfile.TemporaryDirectory(dir=SCRATCH) as scratch:
            root = Path(scratch)
            vendor = self.vendor(root, {"graviola-0.4.4": "11" * 32})
            crate = vendor / "graviola-0.4.4"
            source = crate / "src/mid/sha3.rs"
            source.parent.mkdir(parents=True)
            source.write_bytes(original)
            record = crate / ".cargo-checksum.json"
            record.write_text(json.dumps({"package": "11" * 32, "files": {"src/mid/sha3.rs": old_hash}}))
            patch_path = root / "patches/graviola/0001-sha3-copy.patch"
            patch_path.parent.mkdir(parents=True)
            patch_path.write_text("--- a/src/mid/sha3.rs\n+++ b/src/mid/sha3.rs\n@@ -1 +1 @@\n-before\n+after\n")
            with patch.object(crypto_shim, "GRAVIOLA_ORIGINAL_SHA256", old_hash), \
                 patch.object(crypto_shim, "GRAVIOLA_PATCHED_SHA256", new_hash), \
                 patch.object(crypto_shim, "GRAVIOLA_STREAM_FILES", {}), \
                 patch.object(crypto_shim, "GRAVIOLA_RSA_FILES", {}), \
                 patch.object(crypto_shim, "GRAVIOLA_RSA_KEYS_FILES", {}), \
                 patch.object(crypto_shim, "GRAVIOLA_MLKEM_FILES", {}), \
                 patch.object(crypto_shim, "GRAVIOLA_ECDSA_FILES", {}), \
                 patch.object(crypto_shim, "GRAVIOLA_RSA_LEGACY_FILES", {}), \
                 patch.object(crypto_shim, "GRAVIOLA_WIDE_EXPONENT_FILES", {}), \
                 patch.object(crypto_shim, "GRAVIOLA_LEGACY_FACTOR_FILES", {}), \
                 patch.object(crypto_shim, "GRAVIOLA_PRIME_FILES", {}), \
                 patch.object(crypto_shim, "GRAVIOLA_ED25519_FILES", {}):
                crypto_shim.patch_graviola(root, vendor)
                self.assertEqual(source.read_bytes(), changed)
                self.assertEqual(json.loads(record.read_text())["files"]["src/mid/sha3.rs"], new_hash)
                crypto_shim.check_vendor(vendor, cargo)
                source.write_bytes(b"tampered\n")
                with self.assertRaisesRegex(crypto_shim.CryptoShimError, "patched Graviola"):
                    crypto_shim.check_vendor(vendor, cargo)
                with self.assertRaisesRegex(crypto_shim.CryptoShimError, "original Graviola"):
                    crypto_shim.patch_graviola(root, vendor)

    def test_streaming_patch_requires_pinned_targets_and_content(self):
        original = b"before\n"
        changed = b"after\n"
        old_hash = hashlib.sha256(original).hexdigest()
        new_hash = hashlib.sha256(changed).hexdigest()
        with tempfile.TemporaryDirectory(dir=SCRATCH) as scratch:
            root = Path(scratch)
            vendor = self.vendor(root, {"graviola-0.4.4": "11" * 32})
            crate = vendor / "graviola-0.4.4"
            source = crate / "src/lib.rs"
            source.parent.mkdir(parents=True)
            source.write_bytes(original)
            digest_source = crate / "src/mid/sha3.rs"
            digest_source.parent.mkdir(parents=True)
            digest_source.write_bytes(b"sha3\n")
            digest_hash = hashlib.sha256(b"sha3\n").hexdigest()
            record = crate / ".cargo-checksum.json"
            record.write_text(json.dumps({"package": "11" * 32, "files": {
                "src/lib.rs": old_hash, "src/mid/sha3.rs": digest_hash}}))
            cargo = f'[[package]]\nname = "graviola"\nversion = "0.4.4"\nsource = "{CRATES_IO}"\nchecksum = "{"11" * 32}"\n'
            patch_path = root / "patches/graviola/0002-streaming-aead.patch"
            patch_path.parent.mkdir(parents=True)
            patch_path.write_text("--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1 @@\n-before\n+after\n")
            with patch.object(crypto_shim, "GRAVIOLA_STREAM_FILES", {"src/lib.rs": (old_hash, new_hash)}), \
                 patch.object(crypto_shim, "GRAVIOLA_PATCHED_SHA256", digest_hash), \
                 patch.object(crypto_shim, "GRAVIOLA_RSA_FILES", {}), \
                 patch.object(crypto_shim, "GRAVIOLA_RSA_KEYS_FILES", {}), \
                 patch.object(crypto_shim, "GRAVIOLA_MLKEM_FILES", {}), \
                 patch.object(crypto_shim, "GRAVIOLA_ECDSA_FILES", {}), \
                 patch.object(crypto_shim, "GRAVIOLA_RSA_LEGACY_FILES", {}), \
                 patch.object(crypto_shim, "GRAVIOLA_WIDE_EXPONENT_FILES", {}), \
                 patch.object(crypto_shim, "GRAVIOLA_LEGACY_FACTOR_FILES", {}), \
                 patch.object(crypto_shim, "GRAVIOLA_PRIME_FILES", {}), \
                 patch.object(crypto_shim, "GRAVIOLA_ED25519_FILES", {}):
                crypto_shim.patch_graviola_streaming(root, vendor)
                self.assertEqual(source.read_bytes(), changed)
                self.assertEqual(json.loads(record.read_text())["files"]["src/lib.rs"], new_hash)
                crypto_shim.check_vendor(vendor, cargo)
                source.write_bytes(b"tampered\n")
                with self.assertRaisesRegex(crypto_shim.CryptoShimError, "patched Graviola"):
                    crypto_shim.check_vendor(vendor, cargo)
                with self.assertRaisesRegex(crypto_shim.CryptoShimError, "original Graviola"):
                    crypto_shim.patch_graviola_streaming(root, vendor)

    def test_ed25519_patch_requires_pinned_targets_and_content(self):
        original = b"before\n"
        changed = b"after\n"
        old_hash = hashlib.sha256(original).hexdigest()
        new_hash = hashlib.sha256(changed).hexdigest()
        with tempfile.TemporaryDirectory(dir=SCRATCH) as scratch:
            root = Path(scratch)
            vendor = self.vendor(root, {"graviola-0.4.4": "11" * 32})
            crate = vendor / "graviola-0.4.4"
            source = crate / "src/high/ed25519.rs"
            source.parent.mkdir(parents=True)
            source.write_bytes(original)
            record = crate / ".cargo-checksum.json"
            record.write_text(json.dumps({"package": "11" * 32, "files": {"src/high/ed25519.rs": old_hash}}))
            patch_path = root / crypto_shim.GRAVIOLA_ED25519_PATCH
            patch_path.parent.mkdir(parents=True)
            patch_path.write_text("--- a/src/high/ed25519.rs\n+++ b/src/high/ed25519.rs\n@@ -1 +1 @@\n-before\n+after\n")
            with patch.object(crypto_shim, "GRAVIOLA_ED25519_FILES", {"src/high/ed25519.rs": (old_hash, new_hash)}):
                crypto_shim.patch_graviola_ed25519(root, vendor)
                self.assertEqual(source.read_bytes(), changed)
                self.assertEqual(json.loads(record.read_text())["files"]["src/high/ed25519.rs"], new_hash)
                with self.assertRaisesRegex(crypto_shim.CryptoShimError, "original Graviola"):
                    crypto_shim.patch_graviola_ed25519(root, vendor)
                source.write_bytes(original)
                record.write_text(json.dumps({"package": "11" * 32, "files": {"src/high/ed25519.rs": old_hash}}))
                patch_path.write_text(patch_path.read_text().replace("src/high/ed25519.rs", "src/mid/ed25519.rs"))
                with self.assertRaisesRegex(crypto_shim.CryptoShimError, "targets differ"):
                    crypto_shim.patch_graviola_ed25519(root, vendor)

    def test_argon2_patch_rejects_tampered_source_and_metadata(self):
        original = b"before\n"
        changed = b"after\n"
        old_hash = hashlib.sha256(original).hexdigest()
        new_hash = hashlib.sha256(changed).hexdigest()
        cargo = f'[[package]]\nname = "argon2"\nversion = "0.6.0"\nsource = "{CRATES_IO}"\nchecksum = "{"11" * 32}"\n'
        with tempfile.TemporaryDirectory(dir=SCRATCH) as scratch:
            root = Path(scratch)
            vendor = self.vendor(root, {"argon2-0.6.0": "11" * 32})
            crate = vendor / "argon2-0.6.0"
            source = crate / "src/lib.rs"
            source.parent.mkdir(parents=True)
            source.write_bytes(original)
            record = crate / ".cargo-checksum.json"
            record.write_text(json.dumps({"package": "11" * 32, "files": {"src/lib.rs": old_hash}}))
            patch_path = root / "patches/argon2/0001-associated-data.patch"
            patch_path.parent.mkdir(parents=True)
            patch_path.write_text("--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1 @@\n-before\n+after\n")
            with patch.object(crypto_shim, "ARGON2_ORIGINAL_SHA256", old_hash), \
                 patch.object(crypto_shim, "ARGON2_PATCHED_SHA256", new_hash):
                crypto_shim.patch_argon2(root, vendor)
                crypto_shim.check_vendor(vendor, cargo)
                record.write_text(json.dumps({"package": "11" * 32, "files": {"src/lib.rs": old_hash}}))
                with self.assertRaisesRegex(crypto_shim.CryptoShimError, "patched Argon2"):
                    crypto_shim.check_vendor(vendor, cargo)
                source.write_bytes(b"tampered\n")
                with self.assertRaisesRegex(crypto_shim.CryptoShimError, "original Argon2"):
                    crypto_shim.patch_argon2(root, vendor)

    def test_rsa_patch_verifies_overlay_and_original_manifest(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as scratch:
            root = Path(scratch)
            vendor = self.vendor(root, {"graviola-0.4.4": "11" * 32})
            crate = vendor / "graviola-0.4.4"
            (crate / "src/high").mkdir(parents=True)
            source = crate / "src/high/mod.rs"
            source.write_text("before\n", encoding="utf-8")
            manifest = crate / "Cargo.toml"
            manifest.write_text("manifest\n", encoding="utf-8")
            def digest(value):
                return hashlib.sha256(value).hexdigest()
            old, new = digest(b"before\n"), digest(b"after\n")
            manifest_old, manifest_new = digest(b"manifest\n"), digest(b"manifest\nextra\n")
            record = crate / ".cargo-checksum.json"
            record.write_text(json.dumps({"package": "11" * 32, "files": {
                "src/high/mod.rs": old, "Cargo.toml": manifest_old}}))
            patch_path = root / crypto_shim.GRAVIOLA_RSA_PATCH
            patch_path.parent.mkdir(parents=True)
            patch_path.write_text("--- a/src/high/mod.rs\n+++ b/src/high/mod.rs\n@@ -1 +1 @@\n-before\n+after\n")
            overlay = root / crypto_shim.GRAVIOLA_RSA_OVERLAY
            overlay.parent.mkdir(parents=True)
            overlay.write_bytes(b"overlay\n")
            with patch.object(crypto_shim, "GRAVIOLA_RSA_FILES", {"src/high/mod.rs": (old, new)}), \
                 patch.object(crypto_shim, "GRAVIOLA_MANIFEST_ORIGINAL_SHA256", manifest_old), \
                 patch.object(crypto_shim, "GRAVIOLA_MANIFEST_PATCHED_SHA256", manifest_new), \
                 patch.object(crypto_shim, "GRAVIOLA_MANIFEST_APPEND", "extra\n"), \
                 patch.object(crypto_shim, "GRAVIOLA_RSA_OVERLAY_SHA256", digest(b"overlay\n")):
                overlay.write_bytes(b"tampered\n")
                with self.assertRaisesRegex(crypto_shim.CryptoShimError, "overlay"):
                    crypto_shim.patch_graviola_rsa(root, vendor)
                overlay.write_bytes(b"overlay\n")
                crypto_shim.patch_graviola_rsa(root, vendor)
                self.assertEqual(source.read_bytes(), b"after\n")
                self.assertEqual((crate / "src/high/oaep.rs").read_bytes(), b"overlay\n")

    def test_prime_patch_verifies_overlay_and_source(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as scratch:
            root = Path(scratch)
            vendor = self.vendor(root, {"graviola-0.4.4": "11" * 32})
            crate = vendor / "graviola-0.4.4"
            source = crate / "src/high/mod.rs"
            source.parent.mkdir(parents=True)
            source.write_bytes(b"before\n")
            digest = lambda value: hashlib.sha256(value).hexdigest()
            old, new = digest(b"before\n"), digest(b"after\n")
            record = crate / ".cargo-checksum.json"
            record.write_text(json.dumps({"package": "11" * 32, "files": {"src/high/mod.rs": old}}))
            patch_path = root / crypto_shim.GRAVIOLA_PRIME_PATCH
            patch_path.parent.mkdir(parents=True)
            patch_path.write_text("--- a/src/high/mod.rs\n+++ b/src/high/mod.rs\n@@ -1 +1 @@\n-before\n+after\n")
            overlay = root / crypto_shim.GRAVIOLA_PRIME_OVERLAY
            overlay.parent.mkdir(parents=True)
            overlay.write_bytes(b"overlay\n")
            with patch.object(crypto_shim, "GRAVIOLA_PRIME_FILES", {"src/high/mod.rs": (old, new)}), \
                 patch.object(crypto_shim, "GRAVIOLA_PRIME_OVERLAY_SHA256", digest(b"overlay\n")):
                overlay.write_bytes(b"tampered\n")
                with self.assertRaisesRegex(crypto_shim.CryptoShimError, "overlay"):
                    crypto_shim.patch_graviola_prime(root, vendor)
                overlay.write_bytes(b"overlay\n")
                crypto_shim.patch_graviola_prime(root, vendor)
                self.assertEqual(source.read_bytes(), b"after\n")
                self.assertEqual((crate / "src/high/prime.rs").read_bytes(), b"overlay\n")
                self.assertEqual(json.loads(record.read_text())["files"]["src/high/prime.rs"], digest(b"overlay\n"))

    def test_rsa_keys_patch_checks_source_and_overlay(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as scratch:
            root = Path(scratch)
            vendor = self.vendor(root, {"graviola-0.4.4": "11" * 32})
            crate = vendor / "graviola-0.4.4"
            source = crate / "src/high/mod.rs"
            source.parent.mkdir(parents=True)
            source.write_bytes(b"before\n")
            digest = lambda value: hashlib.sha256(value).hexdigest()
            old, new = digest(b"before\n"), digest(b"after\n")
            record = crate / ".cargo-checksum.json"
            record.write_text(json.dumps({"package": "11" * 32, "files": {"src/high/mod.rs": old}}))
            patch_path = root / crypto_shim.GRAVIOLA_RSA_KEYS_PATCH
            patch_path.parent.mkdir(parents=True)
            patch_path.write_text("--- a/src/high/mod.rs\n+++ b/src/high/mod.rs\n@@ -1 +1 @@\n-before\n+after\n")
            overlay = root / crypto_shim.GRAVIOLA_RSA_KEYS_OVERLAY
            overlay.parent.mkdir(parents=True)
            overlay.write_bytes(b"overlay\n")
            with patch.object(crypto_shim, "GRAVIOLA_RSA_KEYS_FILES", {"src/high/mod.rs": (old, new)}), \
                 patch.object(crypto_shim, "GRAVIOLA_RSA_KEYS_OVERLAY_SHA256", digest(b"overlay\n")):
                crypto_shim.patch_graviola_rsa_keys(root, vendor)
                self.assertEqual(source.read_bytes(), b"after\n")
                self.assertEqual((crate / "src/high/rsa_prehashed.rs").read_bytes(), b"overlay\n")
                files = json.loads(record.read_text())["files"]
                self.assertEqual(files["src/high/mod.rs"], new)
                self.assertEqual(files["src/high/rsa_prehashed.rs"], digest(b"overlay\n"))

    def test_vendor_lock_only_differs_in_patched_dependencies(self):
        build = (REPO_ROOT / "rust/Cargo.lock").read_text(encoding="utf-8")
        vendor = (REPO_ROOT / "rust/Cargo.vendor.lock").read_text(encoding="utf-8")
        crypto_shim.check_vendor_lock(build, vendor)
        with self.assertRaisesRegex(crypto_shim.CryptoShimError, "vendor lock"):
            crypto_shim.check_vendor_lock(build, vendor.replace('version = "0.11.0"', 'version = "0.11.1"'))

    def test_rustls_hello_patch_rejects_tampered_source(self):
        original = b"before\n"
        changed = b"after\n"
        old_hash = hashlib.sha256(original).hexdigest()
        new_hash = hashlib.sha256(changed).hexdigest()
        cargo = f'[[package]]\nname = "rustls"\nversion = "0.23.46"\nsource = "{CRATES_IO}"\nchecksum = "{"11" * 32}"\n'
        with tempfile.TemporaryDirectory(dir=SCRATCH) as scratch:
            root = Path(scratch)
            vendor = self.vendor(root, {"rustls-0.23.46": "11" * 32})
            crate = vendor / "rustls-0.23.46"
            source = crate / "src/server/server_conn.rs"
            source.parent.mkdir(parents=True)
            source.write_bytes(original)
            client_source = crate / crypto_shim.RUSTLS_CLIENT_FILE
            client_source.parent.mkdir(parents=True)
            client_source.write_bytes(original)
            verify_source = crate / crypto_shim.RUSTLS_VERIFY_FILE
            verify_source.write_bytes(original)
            fragment_source = crate / crypto_shim.RUSTLS_FRAGMENT_FILE
            fragment_source.write_bytes(original)
            record = crate / ".cargo-checksum.json"
            record.write_text(json.dumps({"package": "11" * 32, "files": {
                "src/server/server_conn.rs": old_hash,
                crypto_shim.RUSTLS_CLIENT_FILE: old_hash,
                crypto_shim.RUSTLS_VERIFY_FILE: old_hash,
                crypto_shim.RUSTLS_FRAGMENT_FILE: old_hash}}))
            patch_path = root / crypto_shim.RUSTLS_PATCH
            patch_path.parent.mkdir(parents=True)
            patch_path.write_text("--- a/src/server/server_conn.rs\n+++ b/src/server/server_conn.rs\n@@ -1 +1 @@\n-before\n+after\n")
            client_patch = root / crypto_shim.RUSTLS_CLIENT_PATCH
            client_patch.write_text("--- a/src/client/hs.rs\n+++ b/src/client/hs.rs\n@@ -1 +1 @@\n-before\n+after\n")
            verify_patch = root / crypto_shim.RUSTLS_VERIFY_PATCH
            verify_patch.write_text("--- a/src/verify.rs\n+++ b/src/verify.rs\n@@ -1 +1 @@\n-before\n+after\n")
            fragment_patch = root / crypto_shim.RUSTLS_FRAGMENT_PATCH
            fragment_patch.write_text("--- a/src/common_state.rs\n+++ b/src/common_state.rs\n@@ -1 +1 @@\n-before\n+after\n")
            with patch.object(crypto_shim, "RUSTLS_ORIGINAL_SHA256", old_hash), \
                 patch.object(crypto_shim, "RUSTLS_PATCHED_SHA256", new_hash), \
                 patch.object(crypto_shim, "RUSTLS_CLIENT_ORIGINAL_SHA256", old_hash), \
                 patch.object(crypto_shim, "RUSTLS_CLIENT_PATCHED_SHA256", new_hash), \
                 patch.object(crypto_shim, "RUSTLS_VERIFY_ORIGINAL_SHA256", old_hash), \
                 patch.object(crypto_shim, "RUSTLS_VERIFY_PATCHED_SHA256", new_hash), \
                 patch.object(crypto_shim, "RUSTLS_FRAGMENT_ORIGINAL_SHA256", old_hash), \
                 patch.object(crypto_shim, "RUSTLS_FRAGMENT_PATCHED_SHA256", new_hash), \
                 patch.object(crypto_shim, "RUSTLS_CRL_FILES", {}), \
                 patch.object(crypto_shim, "RUSTLS_CERT_FILES", {}), \
                 patch.object(crypto_shim, "RUSTLS_ALPN_FILES", {}), \
                 patch.object(crypto_shim, "RUSTLS_SIGALG_FILES", {}):
                crypto_shim.patch_rustls(root, vendor)
                crypto_shim.check_vendor(vendor, cargo)
                source.write_bytes(b"tampered\n")
                with self.assertRaisesRegex(crypto_shim.CryptoShimError, "patched rustls"):
                    crypto_shim.check_vendor(vendor, cargo)
                source.write_bytes(changed)
                client_source.write_bytes(b"tampered\n")
                with self.assertRaisesRegex(crypto_shim.CryptoShimError, "patched rustls client"):
                    crypto_shim.check_vendor(vendor, cargo)
                client_source.write_bytes(changed)
                verify_source.write_bytes(b"tampered\n")
                with self.assertRaisesRegex(crypto_shim.CryptoShimError, "patched rustls verifier"):
                    crypto_shim.check_vendor(vendor, cargo)
                verify_source.write_bytes(changed)
                fragment_source.write_bytes(b"tampered\n")
                with self.assertRaisesRegex(crypto_shim.CryptoShimError, "patched rustls fragment size"):
                    crypto_shim.check_vendor(vendor, cargo)

    def test_pkcs5_patch_rejects_tampered_source_and_metadata(self):
        original = b"before\n"
        changed = b"after\n"
        old_hash = hashlib.sha256(original).hexdigest()
        new_hash = hashlib.sha256(changed).hexdigest()
        cargo = f'[[package]]\nname = "pkcs5"\nversion = "0.8.1"\nsource = "{CRATES_IO}"\nchecksum = "{"11" * 32}"\n'
        with tempfile.TemporaryDirectory(dir=SCRATCH) as scratch:
            root = Path(scratch)
            vendor = self.vendor(root, {"pkcs5-0.8.1": "11" * 32})
            crate = vendor / "pkcs5-0.8.1"
            source = crate / "src/pbes2/encryption.rs"
            source.parent.mkdir(parents=True)
            source.write_bytes(original)
            record = crate / ".cargo-checksum.json"
            record.write_text(json.dumps({"package": "11" * 32, "files": {"src/pbes2/encryption.rs": old_hash}}))
            patch_path = root / "patches/pkcs5/0001-zeroize-derived-key.patch"
            patch_path.parent.mkdir(parents=True)
            patch_path.write_text("--- a/src/pbes2/encryption.rs\n+++ b/src/pbes2/encryption.rs\n@@ -1 +1 @@\n-before\n+after\n")
            with patch.object(crypto_shim, "PKCS5_ORIGINAL_SHA256", old_hash), \
                 patch.object(crypto_shim, "PKCS5_PATCHED_SHA256", new_hash):
                crypto_shim.patch_pkcs5(root, vendor)
                crypto_shim.check_vendor(vendor, cargo)
                record.write_text(json.dumps({"package": "11" * 32, "files": {"src/pbes2/encryption.rs": old_hash}}))
                with self.assertRaisesRegex(crypto_shim.CryptoShimError, "patched PKCS5"):
                    crypto_shim.check_vendor(vendor, cargo)
                source.write_bytes(b"tampered\n")
                with self.assertRaisesRegex(crypto_shim.CryptoShimError, "original PKCS5"):
                    crypto_shim.patch_pkcs5(root, vendor)

    def test_pbe_cleanup_patch_requires_original_and_verifies_result(self):
        original, changed = b"before\n", b"after\n"
        old_hash, new_hash = hashlib.sha256(original).hexdigest(), hashlib.sha256(changed).hexdigest()
        cargo = f'[[package]]\nname = "scrypt"\nversion = "0.12.0"\nsource = "{CRATES_IO}"\nchecksum = "{"11" * 32}"\n'
        with tempfile.TemporaryDirectory(dir=SCRATCH) as scratch:
            root = Path(scratch)
            vendor = self.vendor(root, {"scrypt-0.12.0": "11" * 32})
            crate = vendor / "scrypt-0.12.0"
            source = crate / "src/lib.rs"
            source.parent.mkdir(parents=True)
            source.write_bytes(original)
            record = crate / ".cargo-checksum.json"
            record.write_text(json.dumps({"package": "11" * 32, "files": {"src/lib.rs": old_hash}}))
            patch_path = root / "cleanup.patch"
            patch_path.write_text("--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1 @@\n-before\n+after\n")
            entries = (("scrypt-0.12.0", "src/lib.rs", Path("cleanup.patch"), old_hash, new_hash),)
            with patch.object(crypto_shim, "PBE_SECRET_PATCHES", entries):
                crypto_shim.patch_pbe_secrets(root, vendor)
                crypto_shim.check_vendor(vendor, cargo)
                source.write_bytes(b"tampered\n")
                with self.assertRaisesRegex(crypto_shim.CryptoShimError, "patched PBE cleanup"):
                    crypto_shim.check_vendor(vendor, cargo)


    def test_rustls_graviola_patch_checks_both_pinned_files(self):
        old, new = b"before\n", b"after\n"
        before, after = hashlib.sha256(old).hexdigest(), hashlib.sha256(new).hexdigest()
        cargo = f'[[package]]\nname = "rustls-graviola"\nversion = "0.4.0"\nsource = "{CRATES_IO}"\nchecksum = "{"11" * 32}"\n'
        with tempfile.TemporaryDirectory(dir=SCRATCH) as scratch:
            root = Path(scratch)
            vendor = self.vendor(root, {"rustls-graviola-0.4.0": "11" * 32})
            crate = vendor / "rustls-graviola-0.4.0"
            (crate / "src").mkdir()
            for name in ("Cargo.toml", "src/sign.rs"):
                (crate / name).write_bytes(old)
            record = crate / ".cargo-checksum.json"
            record.write_text(json.dumps({"package": "11" * 32, "files": {
                "Cargo.toml": before, "src/sign.rs": before}}))
            path = root / "provider.patch"
            path.write_text("".join(f"--- a/{name}\n+++ b/{name}\n@@ -1 +1 @@\n-before\n+after\n"
                                    for name in ("Cargo.toml", "src/sign.rs")))
            files = {name: (before, after) for name in ("Cargo.toml", "src/sign.rs")}
            with patch.object(crypto_shim, "RUSTLS_GRAVIOLA_PATCH", Path("provider.patch")), \
                 patch.object(crypto_shim, "RUSTLS_GRAVIOLA_FILES", files):
                crypto_shim.patch_rustls_graviola(root, vendor)
                crypto_shim.check_vendor(vendor, cargo)
                (crate / "src/sign.rs").write_bytes(b"tampered\n")
                with self.assertRaisesRegex(crypto_shim.CryptoShimError, "patched rustls-graviola"):
                    crypto_shim.check_vendor(vendor, cargo)

    def test_webpki_crl_patch_rejects_tampering(self):
        original, changed = b"before\n", b"after\n"
        old_hash = hashlib.sha256(original).hexdigest()
        new_hash = hashlib.sha256(changed).hexdigest()
        cargo = f'[[package]]\nname = "rustls-webpki"\nversion = "0.103.17"\nsource = "{CRATES_IO}"\nchecksum = "{"22" * 32}"\n'
        with tempfile.TemporaryDirectory(dir=SCRATCH) as scratch:
            root = Path(scratch)
            vendor = self.vendor(root, {"rustls-webpki-0.103.17": "22" * 32})
            crate = vendor / "rustls-webpki-0.103.17"
            files = {name: (old_hash, new_hash) for name in ("src/crl/mod.rs", "src/crl/types.rs", "src/error.rs")}
            hunks = []
            for name in files:
                source = crate / name
                source.parent.mkdir(parents=True, exist_ok=True)
                source.write_bytes(original)
                hunks.append(f"--- a/{name}\n+++ b/{name}\n@@ -1 +1 @@\n-before\n+after\n")
            record = crate / ".cargo-checksum.json"
            record.write_text(json.dumps({"package": "22" * 32, "files": {name: old_hash for name in files}}))
            patch_path = root / crypto_shim.WEBPKI_CRL_PATCH
            patch_path.parent.mkdir(parents=True)
            patch_path.write_text("".join(hunks))
            with patch.object(crypto_shim, "WEBPKI_FILES", {}), \
                 patch.object(crypto_shim, "WEBPKI_CRL_FILES", files), \
                 patch.object(crypto_shim, "WEBPKI_DIRECT_CRL_FILES", {}), \
                 patch.object(crypto_shim, "WEBPKI_DIRECTORY_FILES", {}), \
                 patch.object(crypto_shim, "WEBPKI_BLOCKLIST_FILES", {}), \
                 patch.object(crypto_shim, "WEBPKI_V1_END_ENTITY_FILES", {}), \
                 patch.object(crypto_shim, "WEBPKI_V1_WILDCARD_FILES", {}), \
                 patch.object(crypto_shim, "WEBPKI_SELF_SIGNED_FILES", {}), \
                 patch.object(crypto_shim, "WEBPKI_PARTIAL_DIRECT_FILES", {}), \
                 patch.object(crypto_shim, "WEBPKI_PARTIAL_REVOCATION_FILES", {}):
                crypto_shim.patch_webpki(root, vendor, crypto_shim.WEBPKI_CRL_PATCH, files)
                crypto_shim.check_vendor(vendor, cargo)
                for name in files:
                    source = crate / name
                    source.write_bytes(b"tampered\n")
                    with self.assertRaisesRegex(crypto_shim.CryptoShimError, "patched webpki"):
                        crypto_shim.check_vendor(vendor, cargo)
                    source.write_bytes(changed)


    def test_rustls_alpn_patch_rejects_tampered_input(self):
        before = b"before\n"
        after = b"after\n"
        old_hash = hashlib.sha256(before).hexdigest()
        new_hash = hashlib.sha256(after).hexdigest()
        paths = ("src/server/server_conn.rs", "src/server/hs.rs", "src/server/tls12.rs")
        with tempfile.TemporaryDirectory(dir=SCRATCH) as scratch:
            root = Path(scratch)
            vendor = self.vendor(root, {crypto_shim.RUSTLS_CRATE: "11" * 32})
            crate = vendor / crypto_shim.RUSTLS_CRATE
            for name in paths:
                source = crate / name
                source.parent.mkdir(parents=True, exist_ok=True)
                source.write_bytes(before)
            record = crate / ".cargo-checksum.json"
            record.write_text(json.dumps({"package": "11" * 32, "files": dict.fromkeys(paths, old_hash)}))
            patch_path = root / crypto_shim.RUSTLS_ALPN_PATCH
            patch_path.parent.mkdir(parents=True, exist_ok=True)
            patch_path.write_text("".join(
                f"--- a/{name}\n+++ b/{name}\n@@ -1 +1 @@\n-before\n+after\n" for name in paths
            ))
            with patch.object(crypto_shim, "RUSTLS_ALPN_FILES", dict.fromkeys(paths, (old_hash, new_hash))):
                (crate / paths[1]).write_bytes(b"tampered\n")
                with self.assertRaisesRegex(crypto_shim.CryptoShimError, "original rustls ALPN"):
                    crypto_shim.patch_rustls_alpn(root, vendor)
                (crate / paths[1]).write_bytes(before)
                crypto_shim.patch_rustls_alpn(root, vendor)
                self.assertEqual([(crate / name).read_bytes() for name in paths], [after] * len(paths))

    def test_patch_rustflags_change_when_patch_changes(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as scratch:
            root = Path(scratch)

            patch_inputs = (crypto_shim.GRAVIOLA_PATCH, crypto_shim.GRAVIOLA_STREAM_PATCH,
                         crypto_shim.GRAVIOLA_RSA_PATCH, crypto_shim.GRAVIOLA_RSA_OVERLAY,
                         crypto_shim.GRAVIOLA_ED25519_PATCH, crypto_shim.GRAVIOLA_RSA_KEYS_PATCH,
                         crypto_shim.GRAVIOLA_RSA_KEYS_OVERLAY, crypto_shim.GRAVIOLA_MLKEM_PATCH, crypto_shim.GRAVIOLA_ECDSA_PATCH, crypto_shim.GRAVIOLA_RSA_LEGACY_PATCH, crypto_shim.GRAVIOLA_WIDE_EXPONENT_PATCH, crypto_shim.GRAVIOLA_LEGACY_FACTOR_PATCH, crypto_shim.GRAVIOLA_PRIME_PATCH, crypto_shim.GRAVIOLA_PRIME_OVERLAY, crypto_shim.ARGON2_PATCH,
                         crypto_shim.WEBPKI_PATCH, crypto_shim.WEBPKI_CRL_PATCH, crypto_shim.WEBPKI_DIRECT_CRL_PATCH, crypto_shim.WEBPKI_DIRECTORY_PATCH, crypto_shim.WEBPKI_BLOCKLIST_PATCH, crypto_shim.WEBPKI_V1_END_ENTITY_PATCH, crypto_shim.WEBPKI_V1_WILDCARD_PATCH, crypto_shim.WEBPKI_SELF_SIGNED_PATCH, crypto_shim.WEBPKI_PARTIAL_DIRECT_PATCH, crypto_shim.WEBPKI_PARTIAL_REVOCATION_PATCH, crypto_shim.RUSTLS_FFI_SELF_SIGNED_PATCH, crypto_shim.RUSTLS_FFI_PARTIAL_PATCH, crypto_shim.RUSTLS_FFI_PARTIAL_REVOCATION_PATCH, crypto_shim.PKCS5_PATCH,
                         crypto_shim.RUSTLS_PATCH, crypto_shim.RUSTLS_CLIENT_PATCH,
                         crypto_shim.RUSTLS_VERIFY_PATCH, crypto_shim.RUSTLS_GRAVIOLA_PATCH, crypto_shim.RUSTLS_FRAGMENT_PATCH,
                         crypto_shim.RUSTLS_FFI_BLOCKLIST_PATCH, crypto_shim.RUSTLS_FFI_DIRECTORY_PATCH, crypto_shim.RUSTLS_FFI_ALPN_PATCH, crypto_shim.RUSTLS_FFI_SIGALG_PATCH, crypto_shim.RUSTLS_FFI_KX_PATCH, crypto_shim.RUSTLS_FFI_CERT_COMP_PATCH, crypto_shim.RUSTLS_ALPN_PATCH, crypto_shim.RUSTLS_ALPN_FRAGMENT_PATCH, crypto_shim.RUSTLS_SIGALG_PATCH, crypto_shim.RUSTLS_KX_PATCH, crypto_shim.RUSTLS_LEGACY_VERSION_PATCH, crypto_shim.RUSTLS_IDENTITY_ALERT_PATCH, crypto_shim.RUSTLS_TLS12_ALERT_PATCH,
                         *(item[0] for item in crypto_shim.RUSTLS_CRL_FILES.values()),
                         *(item[0] for item in crypto_shim.RUSTLS_CERT_FILES.values()),
                         *(Path("rust/src") / name for name in ("crl_directory.rs", "crl_name.rs", "owned_crl_lookup.rs")),
                         *(entry[2] for entry in crypto_shim.PBE_SECRET_PATCHES))
            for path in patch_inputs:
                target = root / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("original", encoding="utf-8")
            before = crypto_shim.patch_rustflags(root)
            self.assertEqual(len(before), len(patch_inputs))
            for path in patch_inputs:
                with self.subTest(path=path):
                    (root / path).write_text("changed", encoding="utf-8")
                    after = crypto_shim.patch_rustflags(root)
                    self.assertEqual(sum(left != right for left, right in zip(before, after, strict=True)), 1)
                    before = after

    def test_license_must_match_the_locked_manifest(self):
        entry = next(item for item in locks.load_sources(REPO_ROOT / "sources.lock.json").inputs
                     if item.name.startswith("crate-hkdf-"))
        with tempfile.TemporaryDirectory(dir=SCRATCH) as scratch:
            vendor = Path(scratch)
            crate = vendor / entry.name.removeprefix("crate-")
            crate.mkdir()
            (crate / "Cargo.toml").write_text('[package]\nlicense = "GPL-3.0-only"\n', encoding="utf-8")
            with self.assertRaisesRegex(crypto_shim.CryptoShimError, "license.*differs"):
                crypto_shim.check_licenses(vendor, [entry])


class ClosureTest(unittest.TestCase):
    TREE = """graviola-node-shim v0.1.0 (/crypto-shim)
├── aes v0.9.4
├── argon2 v0.6.0
├── cbc v0.2.1
├── graviola v0.4.4
│   ├── cfg-if v1.0.5
│   └── getrandom v0.4.3
│       ├── cfg-if v1.0.5
│       └── libc v0.2.191
├── hkdf v0.13.0
│   └── hmac v0.13.0
├── pbkdf2 v0.13.0
│   ├── digest v0.11.3
│   └── hmac v0.13.0 (*)
├── pkcs8 v0.11.0
├── scrypt v0.12.0
│   ├── pbkdf2 v0.13.0 (*)
│   ├── salsa20 v0.11.0
│   └── sha2 v0.11.1
├── sha1 v0.11.0
├── md-5 v0.11.0
├── sha2 v0.11.1 (*)
├── subtle v2.6.1
├── zeroize v1.9.2
├── time v0.3.55
├── x509-parser v0.16.0
└── rustls-ffi v0.15.7
    └── rustls-graviola v0.4.0
"""

    def test_closure_requires_pinned_crates_and_forbids_openssl_and_ring(self):
        crypto_shim.check_closure_text(self.TREE)
        for label, tree in (
            ("ring", self.TREE + "└── ring v0.17.14\n"),
            ("openssl-sys", self.TREE + "    └── openssl-sys v0.9.109\n"),
            ("missing graviola", self.TREE.replace("graviola v0.4.4", "other v1.0.0")),
        ):
            with self.subTest(label=label), self.assertRaises(crypto_shim.CryptoShimError):
                crypto_shim.check_closure_text(tree)

    def test_dependency_closure_records_sorted_exact_package_versions(self):
        flat = "\n".join(re.sub(r"^[│├└─ ]+", "", line) for line in self.TREE.splitlines())
        closure = crypto_shim.dependency_closure_text(flat)
        self.assertEqual(closure, sorted(set(closure)))
        self.assertIn("graviola-0.4.4", closure)
        self.assertIn("rustls-ffi-0.15.7", closure)
        self.assertNotIn("graviola-node-shim-0.1.0", closure)
        with self.assertRaisesRegex(crypto_shim.CryptoShimError, "unrecognized cargo tree entry"):
            crypto_shim.dependency_closure_text(flat + "\ninvalid entry")


class X509ObjectNamesTest(unittest.TestCase):
    def test_generator_preserves_reference_lookup_for_duplicate_identifiers(self):
        source = """static const unsigned char so[9517] = { 0x2b, 0x2a, };
static const ASN1_OBJECT nid_objs[NUM_NID] = {
    {NULL, NULL, NID_undef},
    {"ORG", "org", NID_org, 1, &so[0]},
    {"other", "other long", NID_other, 1, &so[0]},
    {"next", "next long", NID_next, 1, &so[1]},
};
static const unsigned int obj_objs[NUM_OBJ] = { 0, 3, 1, 2, };
"""
        with tempfile.TemporaryDirectory(dir=SCRATCH) as scratch:
            path = Path(scratch) / "obj_dat.h"
            path.write_text(source, encoding="utf-8")
            result = x509_oids.generate(path)
        self.assertIn('(b"\\x2b", Some("ORG"), Some("org"))', result)
        self.assertIn('(b"\\x2a", Some("next"), Some("next long"))', result)
        self.assertNotIn('Some("other")', result)


class SymbolTest(unittest.TestCase):
    def setUp(self):
        self.header = (REPO_ROOT / crypto_shim.HEADER).read_text(encoding="utf-8")
        self.declared = sorted(crypto_shim.header_functions(self.header))

    def test_rust_exports_match_the_header_contract(self):
        source = "\n".join(path.read_text(encoding="utf-8") for path in (REPO_ROOT / crypto_shim.CRATE_DIR / "src").glob("*.rs"))
        exported = re.findall(r'#\[unsafe\(no_mangle\)\]\npub (?:unsafe )?extern "C" fn (\w+)', source)
        self.assertEqual(sorted(exported), self.declared)

        self.assertEqual(len(self.declared), 136)


    def nm(self, names, extra: str = "") -> str:
        lines = ["graviola_node_shim.o:"]
        lines += [f"0000000000001000 T _{name}" for name in names]
        lines += ["                 U _memcpy", "                 U _getentropy"]
        return "\n".join(lines) + "\n" + extra

    def test_symbol_gate_requires_exactly_the_declared_global_definitions(self):
        crypto_shim.check_mach_o_symbols_text(self.nm(self.declared), self.header)
        cases = {
            "missing": (self.nm(self.declared[1:]), "missing"),
            "undeclared": (self.nm([*self.declared, "gshim_debug_dump"]), "undeclared"),
            "rust runtime left global": (
                self.nm(self.declared, extra="0000000000002000 T _rust_eh_personality\n"), "undeclared"),
            "global data": (self.nm(self.declared, extra="0000000000004000 D _gshim_state\n"), "undeclared"),
            "export as data": (
                self.nm(self.declared[1:], extra=f"0000000000004000 D _{self.declared[0]}\n"), "undeclared"),
            "openssl reference": (self.nm(self.declared, extra="                 U _EVP_DigestInit_ex\n"), "OpenSSL"),
            "openssl definition": (
                self.nm(self.declared, extra="0000000000003000 T _OPENSSL_init_crypto\n"), "OpenSSL"),
        }
        for label, (output, error) in cases.items():
            with self.subTest(label=label), self.assertRaisesRegex(crypto_shim.CryptoShimError, error):
                crypto_shim.check_mach_o_symbols_text(output, self.header)

    def test_elf_symbol_gate_requires_only_declared_functions(self):
        output = "\n".join(f"0000000000001000 T {name}" for name in self.declared)
        crypto_shim.check_elf_symbols_text(output + "\n                 U memcpy", self.header)
        for extra in ("0000000000002000 T rust_eh_personality", "                 U EVP_DigestInit_ex"):
            with self.subTest(extra=extra), self.assertRaises(crypto_shim.CryptoShimError):
                crypto_shim.check_elf_symbols_text(output + "\n" + extra, self.header)


PATCH = """--- a/one.c
+++ b/one.c
@@ -1,3 +1,4 @@
 int a;
+int b;
 int c;
 int d;
--- a/two.c
+++ b/two.c
@@ -2,2 +2,2 @@
 x
-y
+z
"""


class PatchApplicationTest(unittest.TestCase):
    def tree(self, root: Path, one: str, two: str) -> Path:
        (root / "one.c").write_text(one, encoding="utf-8")
        (root / "two.c").write_text(two, encoding="utf-8")
        patch = root / "change.patch"
        patch.write_text(PATCH, encoding="utf-8")
        return patch

    def test_applies_once_detects_reapplication_and_rejects_drift(self):
        pristine = ("int a;\nint c;\nint d;\n", "w\nx\ny\n")
        with tempfile.TemporaryDirectory(dir=SCRATCH) as scratch:
            root = Path(scratch)
            patch = self.tree(root, *pristine)
            self.assertTrue(node_patches.apply_patch(root, patch).endswith(": applied"))
            self.assertEqual((root / "one.c").read_text(encoding="utf-8"), "int a;\nint b;\nint c;\nint d;\n")
            self.assertEqual((root / "two.c").read_text(encoding="utf-8"), "w\nx\nz\n")
            self.assertTrue(node_patches.apply_patch(root, patch).endswith(": already applied"))

            (root / "two.c").write_text(pristine[1], encoding="utf-8")
            with self.assertRaisesRegex(node_patches.PatchError, "partially applied"):
                node_patches.apply_patch(root, patch)
            (root / "one.c").write_text(pristine[0], encoding="utf-8")
            (root / "two.c").write_text("w\nx\nq\n", encoding="utf-8")
            with self.assertRaisesRegex(node_patches.PatchError, "does not apply exactly"):
                node_patches.apply_patch(root, patch)
            self.assertEqual((root / "one.c").read_text(encoding="utf-8"), pristine[0])
            (root / "two.c").unlink()
            with self.assertRaisesRegex(node_patches.PatchError, "patch target missing"):
                node_patches.apply_patch(root, patch)

    def test_context_must_be_unique_after_the_previous_hunk(self):
        hunk = node_patches.Hunk(1, 1, ("old\n",), ("new\n",))
        self.assertEqual(node_patches.apply_hunks(["extra\n", "old\n"], (hunk,), reverse=False),
                         ["extra\n", "new\n"])
        with self.assertRaisesRegex(node_patches.PatchError, "ambiguous"):
            node_patches.apply_hunks(["old\n", "old\n"], (hunk,), reverse=False)

    def test_overlay_requires_pinned_upstream_and_cannot_overlap_patch(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as scratch:
            repo = Path(scratch) / "repo"
            source = Path(scratch) / "source"
            source.mkdir()
            self.tree(source, "int a;\nint c;\nint d;\n", "w\nx\ny\n")
            patches = repo / "patches/node"
            patches.mkdir(parents=True)
            (patches / "0001-change.patch").write_text(PATCH, encoding="utf-8")
            overlays = repo / "overlays"
            (overlays / "node").mkdir(parents=True)
            (source / "three.c").write_text("upstream\n", encoding="utf-8")
            (overlays / "node/three.c").write_text("owned\n", encoding="utf-8")
            manifest = overlays / "node.json"
            digest = hashlib.sha256(b"upstream\n").hexdigest()
            manifest.write_text(json.dumps({"one.c": digest}), encoding="utf-8")
            with self.assertRaisesRegex(node_patches.PatchError, "both overlaid and patched"):
                node_patches._apply_series(repo, source)
            manifest.write_text(json.dumps({"three.c": "0" * 64}), encoding="utf-8")
            with self.assertRaisesRegex(node_patches.PatchError, "hash mismatch"):
                node_patches._apply_series(repo, source)
            manifest.write_text(json.dumps({"three.c": digest}), encoding="utf-8")
            node_patches._apply_series(repo, source)
            self.assertEqual((source / "three.c").read_text(encoding="utf-8"), "owned\n")
            node_patches._apply_series(repo, source)

    def test_series_reapplication_checks_the_composed_result(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as scratch:
            root = Path(scratch)
            source = root / "source"
            source.mkdir()
            (source / "one.c").write_text("a\n", encoding="utf-8")
            patches = root / "patches/node"
            patches.mkdir(parents=True)
            for number, old, new in ((1, "a", "b"), (2, "b", "c")):
                (patches / f"{number:04}-change.patch").write_text(
                    f"--- a/one.c\n+++ b/one.c\n@@ -1 +1 @@\n-{old}\n+{new}\n", encoding="utf-8")
            self.assertTrue(node_patches._apply_series(root, source).endswith("applied"))
            self.assertEqual((source / "one.c").read_text(encoding="utf-8"), "c\n")
            self.assertTrue(node_patches._apply_series(root, source).endswith("already applied"))
            (source / "one.c").write_text("a\na\nc\n", encoding="utf-8")
            with self.assertRaisesRegex(node_patches.PatchError, "ambiguous"):
                node_patches._apply_series(root, source)

    def test_malformed_patches_are_rejected(self):
        for label, text in (
            ("stray line", "hello\n" + PATCH),
            ("count mismatch", PATCH.replace("@@ -2,2 +2,2 @@", "@@ -2,3 +2,2 @@")),
            ("no hunks", "--- a/one.c\n+++ b/one.c\n"),
        ):
            with self.subTest(label=label), self.assertRaises(node_patches.PatchError):
                node_patches.parse_patch(text)

    def test_patch_node_stages_the_header_contract(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as scratch:
            repo = Path(scratch) / "repo"
            source = Path(scratch) / "source"
            (repo / crypto_shim.NODE_PATCH).parent.mkdir(parents=True)
            (repo / crypto_shim.HEADER).parent.mkdir(parents=True)
            (repo / crypto_shim.HEADER).write_text("contract v2\n", encoding="utf-8")
            (source / crypto_shim.NODE_HEADER).parent.mkdir(parents=True)
            (source / crypto_shim.NODE_HEADER).write_text("contract v1\n", encoding="utf-8")
            self.tree(source, "int a;\nint c;\nint d;\n", "w\nx\ny\n")
            (repo / crypto_shim.NODE_PATCH).write_text(PATCH, encoding="utf-8")
            self.assertTrue(crypto_shim.patch_node(repo, source).endswith(": applied"))
            self.assertEqual((source / crypto_shim.NODE_HEADER).read_text(encoding="utf-8"), "contract v2\n")

    def test_tls_sources_install_the_pinned_ffi_header_and_refresh_changes(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as scratch:
            repo = Path(scratch) / "repo"
            source = Path(scratch) / "source"
            (repo / "tls").mkdir(parents=True)
            for name in crypto_shim.TLS_SOURCES:
                (repo / "tls" / name).write_text(name, encoding="utf-8")
            ffi = repo / "build/rustls/source/rustls-ffi-0.15.7/src/rustls.h"
            ffi.parent.mkdir(parents=True)
            ffi.write_text("pinned ffi", encoding="utf-8")
            crypto_shim.install_tls_sources(repo, source)
            target = source / "src/crypto/rustls"
            self.assertEqual((target / "rustls.h").read_text(), "pinned ffi")
            (repo / "tls" / "rustls_client.cc").write_text("updated", encoding="utf-8")
            crypto_shim.install_tls_sources(repo, source)
            self.assertEqual((target / "rustls_client.cc").read_text(), "updated")
            (target / "rustls_client.cc").unlink()
            outside = Path(scratch) / "outside"
            outside.write_text("preserved", encoding="utf-8")
            (target / "rustls_client.cc").symlink_to(outside)
            with self.assertRaisesRegex(crypto_shim.CryptoShimError, "symlink"):
                crypto_shim.install_tls_sources(repo, source)
            self.assertEqual(outside.read_text(), "preserved")


class NodePatchTest(unittest.TestCase):
    def test_node_patch_targets_the_crypto_divert_files(self):
        files = node_patches.parse_patch((REPO_ROOT / crypto_shim.NODE_PATCH).read_text(encoding="utf-8"))
        self.assertEqual(sorted(item.path for item in files), [
            "deps/ncrypto/ncrypto.cc",
            "deps/ncrypto/ncrypto.h",
            "src/crypto/crypto_aes.cc",
            "src/crypto/crypto_chacha20_poly1305.cc",
            "src/crypto/crypto_cipher.cc",
        ])
        added = "".join(line for item in files for hunk in item.hunks for line in hunk.new_lines)
        self.assertIn('#include "graviola_shim.h"', added)
        self.assertNotIn("NID_sha1:", added)

    def test_node_patch_applies_exactly_to_the_pinned_source(self):
        entry = locks.load_sources(REPO_ROOT / "sources.lock.json").get("node")
        archive = node.cached_source(REPO_ROOT, entry)
        if not archive.is_file():
            self.skipTest(f"pinned Node source not cached; run build.py fetch: {archive}")
        locks.verify_file(archive, entry)
        wanted = {
            f"node-v{entry.version}/{item.path}"
            for patch in (REPO_ROOT / "patches/node").glob("*.patch")
            for item in node_patches.parse_patch(patch.read_text(encoding="utf-8"))
        }
        with tempfile.TemporaryDirectory(dir=SCRATCH) as scratch:
            root = Path(scratch)
            with tarfile.open(archive, "r:gz") as tar:
                for member in tar:
                    if member.name in wanted:
                        tar.extract(member, root, filter="data")
                        wanted.discard(member.name)
                        if not wanted:
                            break
            self.assertEqual(wanted, set())
            source = root / f"node-v{entry.version}"
            self.assertTrue(node_patches._apply_series(REPO_ROOT, source).endswith(": applied"))
            self.assertTrue(node_patches._apply_series(REPO_ROOT, source).endswith(": already applied"))
            for name in ("src/crypto/crypto_kmac.cc", "src/crypto/crypto_kmac.h"):
                self.assertNotIn(name, (source / "node.gyp").read_text(encoding="utf-8"))
            self.assertNotIn("KMAC_NAMESPACE_LIST", (source / "src/node_crypto.cc").read_text(encoding="utf-8"))
            self.assertNotIn("crypto_kmac.h", (source / "src/node_crypto.h").read_text(encoding="utf-8"))
            for name in ("lib/internal/crypto/mac.js", "lib/internal/crypto/webcrypto.js"):
                content = (source / name).read_text(encoding="utf-8")
                for symbol in ("KmacJob", "kmacGenerateKey", "kmacSignVerify"):
                    self.assertNotIn(symbol, content)
            def conditions(value):
                if isinstance(value, dict):
                    for child in value.values():
                        yield from conditions(child)
                elif isinstance(value, list):
                    if len(value) > 1 and isinstance(value[0], str) and isinstance(value[1], dict):
                        yield value
                    for child in value:
                        yield from conditions(child)

            def gyp_file(name):
                return ast.literal_eval(ast.parse((source / name).read_text(encoding="utf-8")).body[0].value)

            node_gyp = gyp_file("node.gyp")
            ncrypto_gyp = gyp_file("deps/ncrypto/ncrypto.gyp")
            node_conditions = [item for item in conditions(node_gyp)
                               if "src/crypto/crypto_client_hello.cc" in item[1].get("sources", [])]
            ncrypto_conditions = [item for item in conditions(ncrypto_gyp)
                                  if "NCRYPTO_OMIT_SSL_CONNECTION_HELPERS=1" in item[1].get("defines", [])]
            self.assertEqual(len(node_conditions), 1)
            self.assertEqual(len(ncrypto_conditions), 1)
            self.assertEqual((source / "node.gyp").read_text(encoding="utf-8").count(
                "'src/crypto/crypto_client_hello.cc'"), 1)
            for quic in ("false", "true"):
                for dtls in ("false", "true"):
                    variables = {"node_use_quic": quic, "node_use_dtls": dtls}
                    enabled = quic == "true" or dtls == "true"
                    with self.subTest(quic=quic, dtls=dtls):
                        self.assertEqual(eval(node_conditions[0][0], {"__builtins__": {}}, variables), enabled)
                        self.assertEqual(eval(ncrypto_conditions[0][0], {"__builtins__": {}}, variables), not enabled)
            ncrypto = (source / "deps/ncrypto/ncrypto.cc").read_text(encoding="utf-8")
            self.assertIn("gshim_aead_final", ncrypto)
            self.assertIn("gshim_cbc_update", ncrypto)
            transport = (source / "src/crypto/crypto_tls.cc").read_text(encoding="utf-8")
            context = (source / "src/crypto/crypto_context.cc").read_text(encoding="utf-8")
            for symbol in ("SSL_new(", "SSL_set_accept_state(", "SSL_set_connect_state(",
                           "SSL_get_session(", "SSL_set_SSL_CTX("):
                with self.subTest(symbol=symbol):
                    self.assertNotIn(symbol, transport)
                    self.assertNotIn(symbol, context)


class RecipeTest(unittest.TestCase):
    def test_all_recipes_link_the_shim(self):
        for triple in ("aarch64-apple-darwin", "x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl"):
            with self.subTest(triple=triple):
                self.assertTrue(crypto_shim.links_shim(triple))

    def test_leak_prefixes_cover_shim_build_and_crate_paths(self):
        root = Path("/fixture/repo")
        self.assertEqual(crypto_shim.leak_prefixes(root),
                         [b"/fixture/repo/build/crypto-shim", b"/fixture/repo/rust", b"/fixture/repo/build/rustls"])


def passing_outcomes(expected):
    outcomes = {}
    for name, item in expected.items():
        match item:
            case crypto_vectors.Served(tags=tags, output=output):
                outcomes[name] = crypto_vectors.Outcome(output, None, False, tags | {"random"})
            case crypto_vectors.ServedRandom(length=length):
                outcomes[name] = crypto_vectors.Outcome("5a" * length, None, False, frozenset({"random"}))
            case crypto_vectors.Refused(code=code, tags=tags):
                outcomes[name] = crypto_vectors.Outcome(None, code, True, tags)
    return outcomes


class VectorEvaluationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.expected = crypto_vectors.expectations()

    def test_expectations_cover_every_diverted_family_and_unserved_shape(self):
        served = {tag for item in self.expected.values() if isinstance(item, crypto_vectors.Served) for tag in item.tags}
        self.assertEqual(served, {
            "sha1", "md5", "hmac-sha1", "hmac-md5", "pbkdf2-sha1", "hkdf-sha1",
            "sha256", "sha384", "sha512", "sha3-256", "sha3-384", "sha3-512",
            "hmac-sha256", "hmac-sha384", "hmac-sha512",
            "aes-128-gcm", "aes-256-gcm", "chacha20-poly1305",
            "aes-128-cbc", "aes-192-cbc", "aes-256-cbc", "argon2d", "argon2i", "argon2id", "rsa-oaep",
            "pbkdf2-sha256", "pbkdf2-sha384", "pbkdf2-sha512", "hkdf-sha256", "hkdf-sha512", "scrypt",
            "rsa-key", "rsa-signature", "x25519-generate", "x509:new", "x509:spki",
        })
        self.assertIsInstance(self.expected["random-bytes"], crypto_vectors.ServedRandom)
        self.assertIsInstance(self.expected["aes-256-gcm-iv16-refused"], crypto_vectors.Refused)
        self.assertIsInstance(self.expected["hmac-sha224-refused"], crypto_vectors.Refused)
        self.assertIsInstance(self.expected["sha1-abc"], crypto_vectors.Served)
        self.assertIsInstance(self.expected["pbkdf2-sha1-rfc6070-1"], crypto_vectors.Served)

    def test_a_conforming_report_passes(self):
        self.assertEqual(crypto_vectors.evaluate(passing_outcomes(self.expected), self.expected), [])

    def test_each_kind_of_divergence_fails(self):
        def mutated(name, **changes):
            outcomes = passing_outcomes(self.expected)
            outcomes[name] = replace(outcomes[name], **changes)
            return outcomes

        cases = {
            "wrong digest": mutated("sha256-abc", output="00" * 32),
            "served by OpenSSL": mutated("aes-256-gcm-encrypt", tags=frozenset()),
            "served by the wrong primitive": mutated("hkdf-sha256-rfc5869-1", tags=frozenset({"hmac-sha256"})),
            "served primitive failed": mutated("scrypt-rfc7914-2", output=None, errored=True),
            "random without the shim": mutated("random-bytes", tags=frozenset()),
            "constant random": mutated("random-bytes", output="00" * 64),
            "incorrect SHA-1 provider": mutated("sha1-abc", tags=frozenset({"sha256"})),
            "unserved shape succeeded": mutated("aes-256-gcm-iv16-refused", output="00", errored=False),
            "unserved shape fell back": mutated("hmac-sha224-refused", output="00", errored=False),
            "wrong refusal code": mutated("hmac-sha224-refused", error_code="ERR_INVALID_ARG_VALUE"),
        }
        for label, outcomes in cases.items():
            with self.subTest(label=label):
                failures = crypto_vectors.evaluate(outcomes, self.expected)
                self.assertEqual(len(failures), 1, failures)
        outcomes = passing_outcomes(self.expected)
        del outcomes["sha3-512-abc"]
        outcomes["surprise"] = crypto_vectors.Outcome("", None, False, frozenset())
        self.assertEqual(crypto_vectors.evaluate(outcomes, self.expected),
                         ["sha3-512-abc: missing from report", "surprise: unexpected case"])

    def test_report_parsing_validates_shape(self):
        report = {"a": {"output": "00", "error": None, "tags": ["sha256"]},
                  "b": {"output": None, "error": {"code": None, "message": "x"}, "tags": []}}
        self.assertEqual(crypto_vectors.parse_report(json.dumps(report)), {
            "a": crypto_vectors.Outcome("00", None, False, frozenset({"sha256"})),
            "b": crypto_vectors.Outcome(None, None, True, frozenset()),
        })
        for text in ("[]", "{", '{"a": {"output": 1, "error": null, "tags": []}}',
                     '{"a": {"output": null, "error": null, "tags": [1]}}',
                     '{"a": {"output": null, "error": {"code": 7}, "tags": []}}'):
            with self.subTest(text=text), self.assertRaises(crypto_vectors.VectorError):
                crypto_vectors.parse_report(text)


if __name__ == "__main__":
    unittest.main()


class ToolchainFindingTest(unittest.TestCase):
    def test_direct_rustc_must_match_the_requested_manifest_and_version(self):
        SCRATCH.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root = Path(directory)
            binary = root / 'bin'
            binary.mkdir()
            sysroot = root / 'sysroot'
            rustlib = sysroot / 'lib/rustlib'
            tools = rustlib / 'x86_64-unknown-linux-musl/bin'
            tools.mkdir(parents=True)
            for name in ('llvm-nm', 'llvm-ar', 'llvm-objcopy'):
                (tools / name).touch()
            manifest = rustlib / 'multirust-channel-manifest.toml'
            date = crypto_shim.TOOLCHAIN.removeprefix('nightly-')
            manifest.write_text(f'date = "{date}"\n[pkg.rustc]\nversion = "1.102.0-nightly (5b7b37aef 2026-11-08)"\n')
            rustc = binary / 'rustc'
            rustc.write_text('#!/bin/sh\ncase "$1" in\n'
                             f"  --print) printf '%s\\n' {shlex.quote(str(sysroot))} ;;\n"
                             "  -vV) printf '%s\\n' 'rustc 1.102.0-nightly (5b7b37aef 2026-11-08)' "
                             "'host: x86_64-unknown-linux-musl' ;;\n"
                             'esac\n')
            rustc.chmod(0o755)
            with patch.dict(os.environ, {'PATH': str(binary)}):
                self.assertTrue(crypto_shim.toolchain_finding().ok)
                self.assertFalse(crypto_shim.toolchain_finding('node-build-unlinked-toolchain').ok)
                manifest.write_text('date = "0001-01-01"\n[pkg.rustc]\nversion = "1.102.0-nightly (5b7b37aef 2026-11-08)"\n')
                self.assertFalse(crypto_shim.toolchain_finding().ok)
                manifest.write_text(f'date = "{date}"\n[pkg.rustc]\nversion = "1.102.0-nightly (different 2026-11-08)"\n')
                self.assertFalse(crypto_shim.toolchain_finding().ok)
                manifest.write_text('invalid = [')
                self.assertFalse(crypto_shim.toolchain_finding().ok)
                manifest.unlink()
                self.assertFalse(crypto_shim.toolchain_finding().ok)
                manifest.write_text(f'date = "{date}"\n[pkg.rustc]\nversion = "1.102.0-nightly (5b7b37aef 2026-11-08)"\n')
                (tools / 'llvm-ar').unlink()
                self.assertFalse(crypto_shim.toolchain_finding().ok)

    def test_unknown_toolchain_is_reported_unusable(self):
        finding = crypto_shim.toolchain_finding("node-build-unlinked-toolchain")
        self.assertEqual(finding.name, "rust")
        self.assertFalse(finding.ok)
        self.assertIn("node-build-unlinked-toolchain", finding.detail)

    def test_pinned_toolchain_with_llvm_tools_passes(self):
        if shutil.which("rustup") is None:
            self.skipTest("rustup is not installed")
        finding = crypto_shim.toolchain_finding()
        self.assertTrue(finding.ok, finding.detail)
        self.assertIn("llvm-nm", finding.detail)
        self.assertIn("llvm-ar", finding.detail)


class RelinkInvalidationTest(unittest.TestCase):
    def setUp(self):
        SCRATCH.mkdir(parents=True, exist_ok=True)
        self.tmp = tempfile.TemporaryDirectory(dir=SCRATCH)
        self.release = Path(self.tmp.name) / "out" / "Release"
        self.release.mkdir(parents=True)
        self.symbols = {"g_sha256_init", "g_random_fill"}

    def tearDown(self):
        self.tmp.cleanup()

    def executable(self, name: str, content: bytes) -> Path:
        path = self.release / name
        path.write_bytes(content)
        path.chmod(0o755)
        return path

    def test_changed_archive_removes_only_executables_that_carry_shim_code(self):
        node_binary = self.executable("node", b"\x00prefix _g_random_fill suffix")
        torque = self.executable("torque", b"\x00no shim code here")
        library = self.release / "libnode.a"
        library.write_bytes(b"g_sha256_init")
        removed = crypto_shim.invalidate_stale_links(self.release, "a" * 64, self.symbols)
        self.assertEqual(removed, ["node"])
        self.assertFalse(node_binary.exists())
        self.assertTrue(torque.exists())
        self.assertTrue(library.exists())

    def test_unchanged_archive_keeps_links_and_a_new_digest_invalidates_again(self):
        crypto_shim.invalidate_stale_links(self.release, "a" * 64, self.symbols)
        relinked = self.executable("node", b"g_sha256_init")
        self.assertEqual(crypto_shim.invalidate_stale_links(self.release, "a" * 64, self.symbols), [])
        self.assertTrue(relinked.exists())
        self.assertEqual(crypto_shim.invalidate_stale_links(self.release, "b" * 64, self.symbols), ["node"])
        self.assertFalse(relinked.exists())
