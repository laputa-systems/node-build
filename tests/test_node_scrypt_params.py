import json
import os
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class ScryptParamsTest(unittest.TestCase):
    def test_parameter_diagnostics_match_stock(self):
        binary = Path(os.environ.get('NODE_BUILD_TEST_BINARY', ROOT / 'build/src/node-v26.14.0/out/Release/node'))
        reference = os.environ.get('NODE_REFERENCE')
        if not binary.is_file() or not reference:
            self.skipTest('native Node and NODE_REFERENCE are required')
        fixture = ROOT / 'tests/fixtures/crypto/scrypt-validation.cjs'
        env = os.environ.copy()
        env.pop('NODE_OPTIONS', None)
        actual, expected = [json.loads(subprocess.check_output([runtime, str(fixture)], text=True, env=env, timeout=30))
                            for runtime in (str(binary), reference)]
        self.assertEqual(actual, expected)


if __name__ == '__main__':
    unittest.main()
