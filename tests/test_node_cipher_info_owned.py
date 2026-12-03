import json
import os
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class OwnedCipherInfoTest(unittest.TestCase):
    def test_cipher_info_aliases_and_options_match_stock(self):
        binary = Path(os.environ.get("NODE_BUILD_TEST_BINARY", ROOT / "build/src/node-v26.14.0/out/Release/node"))
        reference = os.environ.get("NODE_REFERENCE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and stock NODE_REFERENCE are required")
        fixture = ROOT / "tests/fixtures/crypto/cipher-info-owned.cjs"
        env = os.environ.copy()
        env.pop("NODE_OPTIONS", None)
        actual = json.loads(subprocess.check_output([str(binary), str(fixture)], env=env, text=True, timeout=30))
        expected = json.loads(subprocess.check_output([reference, str(fixture), "--reference"],
                                                      env=env, text=True, timeout=30))
        self.assertEqual(actual, expected)
