import json
import os
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class OwnedKdfBoundaryTest(unittest.TestCase):
    def test_frozen_behavior_and_stock_supported_digests(self):
        binary = Path(os.environ.get('NODE_BUILD_TEST_BINARY', ROOT / 'build/src/node-v26.14.0/out/Release/node'))
        frozen = os.environ.get('NODE_FROZEN_REFERENCE')
        stock = os.environ.get('NODE_REFERENCE')
        if not binary.is_file() or not frozen or not stock:
            self.skipTest('product, frozen product and stock Node binaries are required')
        fixture = ROOT / 'tests/fixtures/crypto/owned-kdf-boundary.cjs'
        env = os.environ.copy()
        env.pop('NODE_OPTIONS', None)
        env.pop('GRAVIOLA_SHIM_MARKER', None)
        def run(node):
            output = subprocess.check_output([str(node), str(fixture)], env=env, text=True, timeout=45)
            return json.loads(output)
        actual, previous, reference = run(binary), run(frozen), run(stock)
        self.assertEqual(actual, previous)
        supported = {'sha1', 'SHA-1', '1.3.14.3.2.26', 'RSA-SHA256',
                     'sha256WithRSAEncryption', '2.16.840.1.101.3.4.2.1',
                     'sha384', 'sha512', 'foo', 'HKDF', 'PBKDF2'}
        self.assertEqual([r for r in actual if r[0] in supported],
                         [r for r in reference if r[0] in supported])


if __name__ == '__main__':
    unittest.main()
