import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class GenericHmacPolicyTest(unittest.TestCase):
    def test_retired_digests_never_reach_hmac_provider(self):
        binary = Path(os.environ.get('NODE_BUILD_TEST_BINARY', ROOT / 'build/src/node-v26.14.0/out/Release/node'))
        reference = os.environ.get('NODE_REFERENCE')
        if not binary.is_file() or not reference:
            self.skipTest('native Node and NODE_REFERENCE are required')
        fixture = ROOT / 'tests/fixtures/crypto/generic-hmac-policy.cjs'
        scratch = ROOT / '.work/tmp'
        scratch.mkdir(parents=True, exist_ok=True)
        env = os.environ.copy()
        env.pop('NODE_OPTIONS', None)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            marker = Path(directory) / 'services'
            env['GRAVIOLA_SHIM_MARKER'] = str(marker)
            actual = json.loads(subprocess.check_output([str(binary), str(fixture)], env=env, text=True, timeout=30))
            self.assertEqual(len(actual['retired']), 204)
            self.assertEqual({item['phase'] for item in actual['retired']}, {'cold', 'cached'})
            for outcome in actual['retired']:
                self.assertEqual(outcome.get('code'), 'ERR_CRYPTO_UNSUPPORTED_OPERATION', outcome)
                self.assertNotIn('value', outcome)
            if marker.exists():
                self.assertFalse(any(line.startswith('hmac-') for line in marker.read_text().splitlines()))
            env.pop('GRAVIOLA_SHIM_MARKER')
            expected = json.loads(subprocess.check_output([reference, str(fixture), '--reference'], env=env,
                                                          text=True, timeout=30))
            self.assertEqual(actual['compatible'], expected['compatible'])


if __name__ == '__main__':
    unittest.main()
