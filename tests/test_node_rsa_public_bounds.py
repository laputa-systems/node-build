import os
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class RsaPublicOperationBoundsTest(unittest.TestCase):
    def test_stock_public_operation_limits_and_private_operations(self):
        product = os.environ.get("NODE_BUILD_TEST_BINARY")
        reference = os.environ.get("NODE_REFERENCE")
        if not product or not reference:
            self.skipTest("native Node and stock reference are required")
        fixture = ROOT / "tests/fixtures/crypto/rsa-public-operation-bounds.cjs"
        env = os.environ.copy()
        env.pop("NODE_OPTIONS", None)
        for binary, mode in ((reference, "stock"), (product, "product")):
            with self.subTest(mode=mode):
                result = subprocess.run([binary, str(fixture), mode], env=env, check=True,
                                        capture_output=True, text=True, timeout=90)
                self.assertEqual(result.stdout, "RSA public operation boundaries passed\n")
