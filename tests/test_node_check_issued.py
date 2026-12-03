import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tests/fixtures/x509/check-issued.js"
FIXTURES = ROOT / "tests/fixtures/tls/crl"


class CheckIssuedTest(unittest.TestCase):
    def test_issuer_checks_match_stock_and_use_owned_matcher(self):
        binary = Path(os.environ.get("NODE_BUILD_TEST_BINARY", ROOT / "build/src/node-v26.14.0/out/Release/node"))
        reference = os.environ.get("NODE_REFERENCE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        expected = [True, True, True, False, False, False, False, True, True, True, True, False, True, "ERR_INVALID_ARG_TYPE"]
        scratch = ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            marker = Path(directory) / "marker"
            for runtime in (reference, str(binary)):
                with self.subTest(runtime=runtime):
                    env = {**os.environ, "GRAVIOLA_SHIM_MARKER": str(marker)}
                    result = subprocess.run([runtime, str(SCRIPT), str(FIXTURES)], env=env,
                                            check=True, capture_output=True, text=True, timeout=15)
                    self.assertEqual(json.loads(result.stdout), expected)
            self.assertIn("x509:check-issued", marker.read_text().splitlines())
            for case in ("sha3", "md5", "unrelated"):
                with self.subTest(owned_case=case):
                    marker.unlink(missing_ok=True)
                    result = subprocess.run([str(binary), str(SCRIPT), str(FIXTURES), case], env=env,
                                            check=True, capture_output=True, text=True, timeout=15)
                    self.assertTrue(json.loads(result.stdout))
                    self.assertIn("x509:check-issued", marker.read_text().splitlines())
            for case, expected_result in (("unsupported", True), ("authority", False)):
                with self.subTest(fallback_case=case):
                    marker.unlink(missing_ok=True)
                    result = subprocess.run([str(binary), str(SCRIPT), str(FIXTURES), case], env=env,
                                            check=True, capture_output=True, text=True, timeout=15)
                    self.assertEqual(json.loads(result.stdout), expected_result)
                    self.assertNotIn("x509:check-issued", marker.read_text().splitlines())


if __name__ == "__main__":
    unittest.main()
