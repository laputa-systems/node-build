import os
import subprocess
import unittest
from pathlib import Path

from buildsys import ratchets

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tests/fixtures/timing-safe-equal.cjs"
KEY = ROOT / "tests/fixtures/tls/ed25519-key.der"


class ConstantTimeComparisonTest(unittest.TestCase):
    def test_node_objects_do_not_reference_openssl_comparison(self):
        source = ROOT / "build/src/node-v26.14.0"
        release = source / "out/Release"
        if not any((release / name).is_file() for name in
                   ("libopenssl.a", "obj.target/deps/openssl/libopenssl.a")):
            self.skipTest("native Node objects and OpenSSL archive are required")
        self.assertNotIn("CRYPTO_memcmp", ratchets.census(source))

    def test_timing_and_verification_match_stock(self):
        reference = os.environ.get("NODE_REFERENCE")
        if not reference:
            self.skipTest("NODE_REFERENCE is required")
        binary = Path(os.environ.get("NODE_BUILD_TEST_BINARY", ROOT / "build/src/node-v26.14.0/out/Release/node"))
        if not binary.is_file():
            self.skipTest("native Node artifact not built")
        outputs = []
        for node in (reference, str(binary)):
            result = subprocess.run([node, "--turbo-fast-api-calls", str(SCRIPT), str(KEY)],
                                    capture_output=True, text=True, check=True, timeout=30)
            outputs.append(result.stdout.strip())
        self.assertEqual(outputs, ["ok", "ok"])


if __name__ == "__main__":
    unittest.main()
