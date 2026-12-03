import os
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class PrimeRetirementTest(unittest.TestCase):
    def test_retired_generation_and_prime_checks(self):
        binary = Path(os.environ.get("NODE_BUILD_TEST_BINARY", ROOT / "build/src/node-v26.14.0/out/Release/node"))
        if not binary.is_file():
            self.skipTest("native Node artifact is required")
        env = os.environ.copy()
        env.pop("NODE_OPTIONS", None)
        subprocess.run([str(binary), str(ROOT / "tests/fixtures/crypto/retired-prime-generation.cjs")],
                       env=env, check=True, timeout=30)
