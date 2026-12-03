import json
import os
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / 'tests/fixtures/tls'


class RawTLSSocketTest(unittest.TestCase):
    def test_client_options_and_strict_tls_connect(self):
        reference = os.environ.get('NODE_REFERENCE')
        binary = Path(os.environ.get('NODE_BUILD_TEST_BINARY', ROOT / 'build/src/node-v26.14.0/out/Release/node'))
        if not reference or not binary.is_file():
            self.skipTest('native Node and NODE_REFERENCE are required')
        env = os.environ.copy()
        env.pop('NODE_OPTIONS', None)
        def run(node):
            process = subprocess.run([str(node), str(FIXTURES / 'raw-client-options.cjs'), str(FIXTURES)],
                                     capture_output=True, text=True, check=True, timeout=25, env=env)
            return json.loads(process.stdout)
        stock, product = run(reference), run(binary)
        self.assertEqual(product, stock)
        self.assertEqual([row['verify'] for row in product['raw']],
                         ['UNABLE_TO_VERIFY_LEAF_SIGNATURE', None, None, 'UNABLE_TO_VERIFY_LEAF_SIGNATURE'])
        for row in product['raw']:
            self.assertEqual((row['data'], row['ended']), ('hello', True))
        self.assertEqual(product['strictUntrusted'], 'UNABLE_TO_VERIFY_LEAF_SIGNATURE')
        self.assertIsNone(product['strictTrusted'])
        self.assertIsNone(product['strictEagerTrusted'])
        self.assertEqual(product['strictEagerUntrusted'], 'UNABLE_TO_VERIFY_LEAF_SIGNATURE')


if __name__ == '__main__':
    unittest.main()
