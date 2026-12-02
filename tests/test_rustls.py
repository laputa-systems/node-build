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


if __name__ == "__main__":
    unittest.main()
