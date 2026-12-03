import os
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class SecureHeapRetirementTest(unittest.TestCase):
    def test_heap_reporting_and_uuid_generation(self):
        binary = Path(os.environ.get("NODE_BUILD_TEST_BINARY", ROOT / "build/src/node-v26.14.0/out/Release/node"))
        if not binary.is_file():
            self.skipTest("native Node artifact is required")
        fixture = ROOT / "tests/fixtures/crypto/retired-secure-heap.cjs"
        env = os.environ.copy()
        env.pop("NODE_OPTIONS", None)
        subprocess.run([str(binary), "--expose-internals", str(fixture)], env=env, check=True, timeout=30)
