import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / 'tests/fixtures/crypto/rsa-small-factor-range.cjs'


class NodeRsaLegacySmallFactorNativeTest(unittest.TestCase):
    def test_one_byte_private_factors_and_in_range_factors_match_stock(self):
        node = os.environ.get('NODE_BUILD_TEST_BINARY')
        reference = os.environ.get('NODE_REFERENCE')
        if not node or not reference:
            self.skipTest('native Node and NODE_REFERENCE are required')
        env = os.environ.copy()
        env.pop('NODE_OPTIONS', None)
        env.pop('GRAVIOLA_SHIM_MARKER', None)
        scratch = ROOT / '.work/tmp'
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            marker = Path(directory) / 'services'
            stock = subprocess.run([reference, str(FIXTURE)], capture_output=True, text=True,
                                   check=True, timeout=300, env=env).stdout
            product = subprocess.run([node, str(FIXTURE)], capture_output=True, text=True,
                                     check=True, timeout=300, env=env | {'GRAVIOLA_SHIM_MARKER': str(marker)}).stdout
            self.assertEqual(stock, product)
            services = marker.read_text().splitlines()
            for service, expected in (('rsa-key', 11), ('rsa-signature', 20), ('rsa-oaep', 10)):
                self.assertGreaterEqual(services.count(service), expected)

    def test_invalid_crt_and_composite_factor_are_rejected(self):
        node = os.environ.get('NODE_BUILD_TEST_BINARY')
        if not node:
            self.skipTest('native Node is required')
        result = subprocess.run([node, str(FIXTURE), 'invalid'], capture_output=True, text=True,
                                check=True, timeout=120)
        self.assertEqual(result.stdout, 'invalid factors and CRT rejected\n')

    def test_tls_identity_does_not_adopt_legacy_factor_range(self):
        node = os.environ.get('NODE_BUILD_TEST_BINARY')
        reference = os.environ.get('NODE_REFERENCE')
        if not node or not reference:
            self.skipTest('native Node and NODE_REFERENCE are required')
        stock = subprocess.run([reference, str(FIXTURE), 'tls-stock'], capture_output=True, text=True,
                               check=True, timeout=15)
        self.assertEqual(stock.stdout, 'small factor TLS identity accepted\n')
        result = subprocess.run([node, str(FIXTURE), 'tls'], capture_output=True, text=True,
                                check=True, timeout=15)
        self.assertEqual(result.stdout, 'small factor TLS identity rejected\n')
