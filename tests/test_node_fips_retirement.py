import os
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class FipsRetirementTest(unittest.TestCase):
    def test_internal_activation_and_indicator_are_unavailable(self):
        binary = Path(os.environ.get("NODE_BUILD_TEST_BINARY", ROOT / "build/src/node-v26.14.0/out/Release/node"))
        if not binary.is_file():
            self.skipTest("native Node artifact is required")
        env = os.environ.copy()
        env.pop("NODE_OPTIONS", None)
        fixture = ROOT / "tests/fixtures/crypto/retired-fips-internals.cjs"
        subprocess.run([str(binary), "--expose-internals", str(fixture)], env=env, check=True, timeout=30)
        cache_fixture = ROOT / "tests/fixtures/crypto/retired-fips-cache.cjs"
        subprocess.run([str(binary), str(cache_fixture)], env=env, check=True, timeout=30)
        for flag in ("--enable-fips", "--force-fips", "--enable-fips-indicator-events"):
            result = subprocess.run([str(binary), flag, "-e", "0"], check=False, env=env,
                                    capture_output=True, text=True, timeout=30)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("not supported", result.stderr)
