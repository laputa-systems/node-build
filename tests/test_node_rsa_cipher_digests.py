import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class RsaCipherDigestTest(unittest.TestCase):
    def test_stock_owned_digest_interoperability_and_errors(self):
        node = Path(os.environ.get("NODE_BUILD_TEST_BINARY", ROOT / "build/src/node-v26.14.0/out/Release/node"))
        reference = os.environ.get("NODE_REFERENCE")
        if not node.is_file() or not reference:
            self.skipTest("native Node and pinned stock reference are required")
        fixture = ROOT / "tests/fixtures/crypto/rsa-cipher-digests.cjs"
        scratch = ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        env = os.environ.copy()
        env.pop("NODE_OPTIONS", None)
        env.pop("GRAVIOLA_SHIM_MARKER", None)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            marker = Path(directory) / "services"
            for producer, producer_mode, verifier, verifier_mode in (
                (reference, "stock", str(node), "product"),
                (str(node), "product", reference, "stock"),
            ):
                result = subprocess.run([producer, str(fixture), "produce", producer_mode],
                                        env=env | {"GRAVIOLA_SHIM_MARKER": str(marker)},
                                        capture_output=True, text=True, check=True, timeout=90)
                verified = subprocess.run([verifier, str(fixture), "verify", verifier_mode],
                                          input=result.stdout, env=env | {"GRAVIOLA_SHIM_MARKER": str(marker)},
                                          capture_output=True, text=True, check=True, timeout=90)
                self.assertEqual(verified.stdout, "RSA cipher digest interoperability passed\n")
            self.assertTrue({"rsa-key", "rsa-oaep", "rsa-signature"}.issubset(set(marker.read_text().splitlines())))
