import json
import os
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tests/fixtures/tls/node-verify-servername.js"
FIXTURES = ROOT / "tests/fixtures/tls"


class TlsVerificationStateTest(unittest.TestCase):
    def test_public_verification_and_servername_match_stock(self):
        reference = os.environ.get("NODE_REFERENCE")
        if not reference:
            self.skipTest("NODE_REFERENCE is required")
        binary = Path(os.environ.get("NODE_BUILD_TEST_BINARY", ROOT / "build/src/node-v26.14.0/out/Release/node"))
        if not binary.is_file():
            self.skipTest("native Node artifact not built")
        states = []
        for node in (reference, str(binary)):
            result = subprocess.run([node, str(SCRIPT), str(FIXTURES)], capture_output=True,
                                    text=True, check=True, timeout=30)
            states.append(json.loads(result.stdout))
        self.assertEqual(states[0], states[1])
        self.assertEqual(states[0]["before"], [{"servername": None, "authorized": False, "error": None}] * 2)
        self.assertEqual(states[0]["earlyClose"], {"secure": False, "code": "ECONNRESET"})
        self.assertEqual(states[0]["earlyCloseServer"], {"secure": False, "code": "ECONNRESET"})


if __name__ == "__main__":
    unittest.main()
