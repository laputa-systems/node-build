import json
import os
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SUPPORTED = sorted([
    "ecdhe-ecdsa-aes128-gcm-sha256",
    "ecdhe-ecdsa-aes256-gcm-sha384",
    "ecdhe-ecdsa-chacha20-poly1305",
    "ecdhe-rsa-aes128-gcm-sha256",
    "ecdhe-rsa-aes256-gcm-sha384",
    "ecdhe-rsa-chacha20-poly1305",
    "tls_aes_128_gcm_sha256",
    "tls_aes_256_gcm_sha384",
    "tls_chacha20_poly1305_sha256",
])
SCRIPT = """
const tls = require('node:tls');
const first = tls.getCiphers();
const value = [...first];
first.push('mutated');
console.log(JSON.stringify([value, tls.getCiphers()]));
"""


class NodeTlsCiphersTest(unittest.TestCase):
    def test_product_ciphers_are_supported_stock_names(self):
        binary = Path(os.environ.get("NODE_BUILD_TEST_BINARY", ROOT / "build/src/node-v26.14.0/out/Release/node"))
        reference = os.environ.get("NODE_REFERENCE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        results = []
        for runtime in (reference, str(binary)):
            output = subprocess.check_output([runtime, "-e", SCRIPT], text=True, timeout=15)
            values, repeated = json.loads(output)
            self.assertEqual(values, repeated)
            self.assertEqual(values, sorted(set(values)))
            self.assertTrue(all(value == value.lower() for value in values))
            results.append(values)
        stock, product = results
        self.assertTrue(set(SUPPORTED).issubset(stock))
        self.assertIn("tls_aes_128_ccm_sha256", stock)
        self.assertIn("ecdhe-rsa-aes128-sha", stock)
        self.assertEqual(product, SUPPORTED)


if __name__ == "__main__":
    unittest.main()
