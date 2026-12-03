import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / 'tests/fixtures/crypto/rsa-wide-factor-range.cjs'


class NodeRsaWideFactorNativeTest(unittest.TestCase):
    def test_unbalanced_private_import_and_operations_match_stock(self):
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
            for service in ('rsa-key', 'rsa-signature', 'rsa-oaep'):
                self.assertGreaterEqual(services.count(service), 6)

    def test_invalid_crt_and_composite_factor_are_rejected(self):
        node = os.environ.get('NODE_BUILD_TEST_BINARY')
        if not node:
            self.skipTest('native Node is required')
        result = subprocess.run([node, str(FIXTURE), 'invalid'], capture_output=True, text=True,
                                check=True, timeout=120)
        self.assertEqual(result.stdout, 'invalid factors and CRT rejected\n')
