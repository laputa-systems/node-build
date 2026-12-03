import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tests/fixtures/x509/verify-certificate.js"


class X509VerifyTest(unittest.TestCase):
    def test_public_signature_verification_matches_stock(self):
        binary = Path(os.environ.get("NODE_BUILD_TEST_BINARY", ROOT / "build/src/node-v26.14.0/out/Release/node"))
        reference = os.environ.get("NODE_REFERENCE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        expected = [[name, True, False, False, "ERR_INVALID_ARG_VALUE", index == 0]
                    for index, name in enumerate(("rsa", "rsa", "rsa-pss", "ec", "ec", "ed25519"))]
        expected.insert(3, ["pss-key-restrictions", False])
        expected += [["pss-constraints", False], ["pss-constraints", False]]
        scratch = ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            marker = Path(directory) / "marker"
            for runtime in (reference, str(binary)):
                env = {**os.environ, "GRAVIOLA_SHIM_MARKER": str(marker)}
                result = subprocess.run([runtime, str(SCRIPT)], env=env,
                                        check=True, capture_output=True, text=True, timeout=30)
                self.assertEqual(json.loads(result.stdout), expected)
            marks = marker.read_text().splitlines()
            self.assertIn("x509:verify-rsa", marks)
            self.assertIn("x509:verify-ecdsa", marks)
            self.assertIn("ed25519-verify", marks)


if __name__ == "__main__":
    unittest.main()
