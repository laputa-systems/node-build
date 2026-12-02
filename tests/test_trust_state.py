import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class ContextTrustTest(unittest.TestCase):
    def test_snapshot_add_replace_and_restrictions(self):
        scratch = ROOT / ".work" / "tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            output = Path(directory) / "trust-state"
            subprocess.run(["clang++", "-std=c++20", "-Wall", "-Wextra", "-Werror",
                            "-I", str(ROOT / "tls"), str(ROOT / "tests/tls/trust_state.cc"),
                            "-o", str(output)], check=True, timeout=60)
            subprocess.run([str(output)], check=True, timeout=10)
