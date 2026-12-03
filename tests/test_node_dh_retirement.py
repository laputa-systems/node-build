import os
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class DhRetirementTest(unittest.TestCase):
    def test_retired_dh_and_retained_key_agreement(self):
        binary = Path(os.environ.get("NODE_BUILD_TEST_BINARY", ROOT / "build/src/node-v26.14.0/out/Release/node"))
        reference = os.environ.get("NODE_REFERENCE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        env = os.environ.copy()
        env.pop("NODE_OPTIONS", None)
        subprocess.run([str(binary), str(ROOT / "tests/fixtures/crypto/retired-finite-dh.cjs"), reference],
                       env=env, check=True, timeout=30)
