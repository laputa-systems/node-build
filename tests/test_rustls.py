import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from buildlib import locks

from buildsys import rustls


class LockEntryTest(unittest.TestCase):
    def test_rustls_ffi_source_pin(self):
        lock = locks.load_sources(REPO_ROOT / "sources.lock.json")
        entry = lock.get("rustls-ffi-source")
        self.assertIsNotNone(entry)
        assert entry is not None
        self.assertEqual(entry.version, "0.15.7")
        self.assertEqual(entry.role, "source")
        self.assertEqual(len(entry.sha256), 64)
        assert entry.size is not None
        self.assertGreater(entry.size, 0)


def scratch_dir() -> Path:
    scratch = REPO_ROOT / ".work" / "tmp"
    scratch.mkdir(parents=True, exist_ok=True)
    return scratch


class ProviderPatchTest(unittest.TestCase):
    def test_patch_series_applies_to_pinned_source(self):
        entry = locks.load_sources(REPO_ROOT / "sources.lock.json").get("rustls-ffi-source")
        assert entry is not None
        archive = rustls.cached_source(REPO_ROOT, entry)
        self.assertTrue(archive.is_file(), "run build.py fetch first")
        with tempfile.TemporaryDirectory(dir=scratch_dir()) as tmp:
            extracted = Path(tmp) / "source"
            extracted.mkdir()
            with tarfile.open(archive, "r:gz") as tar:
                tar.extractall(extracted, filter="data")
            (project,) = [path for path in extracted.iterdir() if path.is_dir()]
            for patch in rustls.patch_paths(REPO_ROOT):
                completed = subprocess.run(
                    ["patch", "--batch", "-p1", "-i", str(patch)],
                    cwd=project, capture_output=True, text=True, check=False,
                )
                self.assertEqual(completed.returncode, 0,
                                 f"{patch.name}:\n{completed.stdout}{completed.stderr}")


class FingerprintTest(unittest.TestCase):
    def test_every_patch_changes_the_fingerprint(self):
        entry = locks.load_sources(REPO_ROOT / "sources.lock.json").get("rustls-ffi-source")
        assert entry is not None
        with tempfile.TemporaryDirectory(dir=scratch_dir()) as tmp:
            root = Path(tmp)
            rustls.patch_dir(root).mkdir(parents=True)
            for patch in rustls.patch_paths(REPO_ROOT):
                shutil.copyfile(patch, rustls.patch_dir(root) / patch.name)
            baseline = rustls.fingerprint(root, entry)
            self.assertEqual(baseline, rustls.fingerprint(REPO_ROOT, entry))
            for patch in rustls.patch_paths(root):
                with self.subTest(patch=patch.name):
                    original = patch.read_bytes()
                    patch.write_bytes(original + b"\n")
                    self.assertNotEqual(rustls.fingerprint(root, entry), baseline)
                    patch.write_bytes(original)

    def test_missing_patches_fail(self):
        entry = locks.load_sources(REPO_ROOT / "sources.lock.json").get("rustls-ffi-source")
        assert entry is not None
        with tempfile.TemporaryDirectory(dir=scratch_dir()) as tmp:
            rustls.patch_dir(Path(tmp)).mkdir(parents=True)
            with self.assertRaises(rustls.RustlsError):
                rustls.fingerprint(Path(tmp), entry)


class SymbolGateTest(unittest.TestCase):
    def test_clean_archive_passes(self):
        rustls.check_symbols_nm(
            "0000000000000000 T _rustls_client_connection_new\n"
            "0000000000000000 T _rustls_graviola_provider\n"
        )

    def test_openssl_symbol_fails(self):
        with self.assertRaises(rustls.RustlsError):
            rustls.check_symbols_nm(
                "0000000000000000 T _rustls_client_connection_new\n"
                "0000000000000000 T _SSL_new\n"
            )
        with self.assertRaises(rustls.RustlsError):
            rustls.check_symbols_nm("0000000000000000 T _OPENSSL_init_ssl\n")


class ClosureGateTest(unittest.TestCase):
    GOOD_TREE = (
        "rustls-ffi v0.15.7\n"
        "├── rustls v0.23.34\n"
        "├── rustls-graviola v0.4.0\n"
        "│   └── graviola v0.4.4\n"
        "└── rustls-webpki v0.103.3\n"
    )

    def test_graviola_closure_passes(self):
        rustls.check_closure_text(self.GOOD_TREE)

    def test_aws_lc_closure_fails(self):
        with self.assertRaises(rustls.RustlsError):
            rustls.check_closure_text(self.GOOD_TREE + "└── aws-lc-rs v1.14.0\n")

    def test_missing_graviola_fails(self):
        with self.assertRaises(rustls.RustlsError):
            rustls.check_closure_text("rustls-ffi v0.15.7\n└── rustls v0.23.34\n")


if __name__ == "__main__":
    unittest.main()
