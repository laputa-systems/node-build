import json
import os
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class OwnedRawJwkTest(unittest.TestCase):
    def test_owned_imports_match_stock(self):
        binary = Path(os.environ.get('NODE_BUILD_TEST_BINARY', ROOT / 'build/src/node-v26.14.0/out/Release/node'))
        reference = os.environ.get('NODE_REFERENCE')
        if not binary.is_file() or not reference:
            self.skipTest('native Node and NODE_REFERENCE are required')
        fixture = ROOT / 'tests/fixtures/crypto/owned-raw-jwk.cjs'
        env = os.environ.copy()
        env.pop('NODE_OPTIONS', None)
        actual, expected = [json.loads(subprocess.check_output([runtime, str(fixture)], text=True, env=env, timeout=30))
                            for runtime in (str(binary), reference)]
        self.assertEqual(actual, expected)


    def test_retired_raw_jwk_keys_are_rejected(self):
        binary = Path(os.environ.get('NODE_BUILD_TEST_BINARY', ROOT / 'build/src/node-v26.14.0/out/Release/node'))
        reference = os.environ.get('NODE_REFERENCE')
        if not binary.is_file() or not reference:
            self.skipTest('native Node and NODE_REFERENCE are required')
        fixture = ROOT / 'tests/fixtures/crypto/retired-raw-jwk.cjs'
        env = os.environ.copy()
        env.pop('NODE_OPTIONS', None)
        keys = subprocess.check_output([reference, str(fixture)], text=True,
                                       env=env | {'GENERATE_KEYS': '1'}, timeout=30)
        stock = json.loads(subprocess.check_output([reference, str(fixture)], input=keys, text=True, env=env, timeout=30))
        for name, outcome in stock.items():
            if name.endswith('-mismatch'):
                self.assertEqual(outcome['code'], 'ERR_CRYPTO_INVALID_JWK')
            else:
                self.assertEqual(outcome, 'accepted')
        actual = json.loads(subprocess.check_output([str(binary), str(fixture)], input=keys, text=True, env=env, timeout=30))
        self.assertEqual(set(actual), set(stock))
        for name, outcome in actual.items():
            if name.startswith('slh-dsa-'):
                self.assertEqual(outcome, stock[name])
            else:
                self.assertEqual(outcome['code'], 'ERR_CRYPTO_UNSUPPORTED_OPERATION')


if __name__ == '__main__':
    unittest.main()
