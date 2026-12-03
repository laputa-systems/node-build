import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class X509RsaPublicTest(unittest.TestCase):
    def test_certificate_public_key_matches_stock_and_uses_owned_rsa(self):
        binary = Path(os.environ.get('NODE_BUILD_TEST_BINARY', ROOT / 'build/src/node-v26.14.0/out/Release/node'))
        reference = os.environ.get('NODE_REFERENCE')
        if not binary.is_file() or not reference:
            self.skipTest('native Node and NODE_REFERENCE are required')
        scratch = ROOT / '.work/tmp'
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            root = Path(directory)
            env = os.environ.copy()
            env.pop('NODE_OPTIONS', None)
            env.pop('GRAVIOLA_SHIM_MARKER', None)
            for algorithm in ('rsa', 'rsa-pss'):
                fixture = root / f'{algorithm}.json'
                subprocess.run([reference, str(ROOT / 'tests/fixtures/x509/rsa-public-fixture.js'),
                                str(fixture), algorithm], env=env, check=True,
                               capture_output=True, text=True, timeout=30)
                marker = root / f'{algorithm}.marker'
                outputs = []
                for runtime in (reference, str(binary)):
                    run_env = {**env, 'GRAVIOLA_SHIM_MARKER': str(marker)}
                    result = subprocess.run([runtime, str(ROOT / 'tests/fixtures/x509/rsa-public-key.js'), str(fixture)],
                                            env=run_env, capture_output=True, text=True, check=True, timeout=30)
                    outputs.append(json.loads(result.stdout))
                self.assertEqual(outputs[0], outputs[1])
                expected_spki = json.loads(fixture.read_text())['spki']
                for value in outputs[1]:
                    self.assertEqual((value['type'], value['algorithm'], value['spki']),
                                     ('public', algorithm, expected_spki))
                    self.assertTrue(value['verified'] and value['rejectsWrongMessage'])
                    self.assertEqual(value['publicSign'], 'ERR_CRYPTO_INVALID_KEY_OBJECT_TYPE')
                    self.assertIsNotNone(value['privateExport'])
                marks = marker.read_text().splitlines()
                self.assertEqual(marks.count('rsa-key'), 2)
                self.assertEqual(marks.count('rsa-signature'), 2)


if __name__ == '__main__':
    unittest.main()
