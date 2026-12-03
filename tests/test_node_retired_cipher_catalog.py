import os
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class RetiredCipherCatalogTest(unittest.TestCase):
    def test_retired_names_and_options_match_pinned_behavior(self):
        binary = Path(os.environ.get("NODE_BUILD_TEST_BINARY", ROOT / "build/src/node-v26.14.0/out/Release/node"))
        if not binary.is_file():
            self.skipTest("native Node is required")
        fixture = ROOT / "tests/fixtures/crypto/cipher-retired-catalog.cjs"
        env = os.environ.copy()
        env.pop("NODE_OPTIONS", None)
        actual = subprocess.check_output([str(binary), str(fixture)], env=env, text=True, timeout=30)
        baseline = os.environ.get("NODE_CIPHER_BASELINE")
        if baseline:
            expected = subprocess.check_output([baseline, str(fixture)], env=env, text=True, timeout=30)
            self.assertEqual(actual, expected)
