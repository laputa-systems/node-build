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


class ProviderPatchTest(unittest.TestCase):
    def test_patch_applies_to_pinned_source(self):
        entry = locks.load_sources(REPO_ROOT / "sources.lock.json").get("rustls-ffi-source")
        assert entry is not None
        archive = rustls.cached_source(REPO_ROOT, entry)
        self.assertTrue(archive.is_file(), "run build.py fetch first")
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp) / "source"
            project.mkdir()
            with tarfile.open(archive, "r:gz") as tar:
                tar.extractall(project, filter="data")
            (project / "probe").mkdir(exist_ok=True)
            import subprocess

            completed = subprocess.run(
                ["patch", "--batch", "-p1", "--dry-run", "-i",
                 str(rustls.patch_path(REPO_ROOT))],
                cwd=next(iter([p for p in project.iterdir() if p.is_dir()])),
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)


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
