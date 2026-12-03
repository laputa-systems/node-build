import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class OwnedHashBoundaryTest(unittest.TestCase):
    def test_webcrypto_options_and_retired_digests(self):
        binary = Path(os.environ.get('NODE_BUILD_TEST_BINARY', ROOT / 'build/src/node-v26.14.0/out/Release/node'))
        reference = os.environ.get('NODE_REFERENCE')
        if not binary.is_file() or not reference:
            self.skipTest('native Node and NODE_REFERENCE are required')
        fixture = ROOT / 'tests/fixtures/crypto/owned-hash-boundary.cjs'
        scratch = ROOT / '.work/tmp'
        scratch.mkdir(parents=True, exist_ok=True)
        env = os.environ.copy()
        env.pop('NODE_OPTIONS', None)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            marker = Path(directory) / 'services'
            env['GRAVIOLA_SHIM_MARKER'] = str(marker)
            actual = json.loads(subprocess.check_output([str(binary), str(fixture)], env=env, text=True, timeout=30))
            self.assertEqual(len(actual['retired']), 64)
            self.assertTrue(all(item.get('code') == 'ERR_OSSL_EVP_UNSUPPORTED' and 'value' not in item
                                for item in actual['retired']))
            services = set(marker.read_text().splitlines())
            self.assertTrue({'sha1', 'sha256', 'sha384', 'sha512', 'sha3-256', 'sha3-384', 'sha3-512'} <= services)
            env.pop('GRAVIOLA_SHIM_MARKER')
            expected = json.loads(subprocess.check_output([reference, str(fixture), '--reference'], env=env,
                                                          text=True, timeout=30))
            self.assertEqual(actual['compatible'], expected['compatible'])


if __name__ == '__main__':
    unittest.main()
