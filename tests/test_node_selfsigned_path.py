import json
import os
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class SelfSignedPathTest(unittest.TestCase):
    def test_server_client_certificate_authorization_matches_stock(self):
        reference = os.environ.get('NODE_REFERENCE')
        binary = Path(os.environ.get('NODE_BUILD_TEST_BINARY', ROOT / 'build/src/node-v26.14.0/out/Release/node'))
        source = Path(os.environ.get('NODE_SOURCE', ROOT / 'build/src/node-v26.14.0'))
        keys = source / 'test/fixtures/keys'
        if not reference or not binary.is_file() or not keys.is_dir():
            self.skipTest('native Node, locked Node fixtures and NODE_REFERENCE are required')
        env = os.environ.copy()
        env.pop('NODE_OPTIONS', None)
        outputs = []
        for runtime in (reference, str(binary)):
            run = subprocess.run([runtime, str(ROOT / 'tests/fixtures/tls/selfsigned-client-path.cjs'),
                                  str(keys), str(ROOT / 'tests/fixtures/tls')],
                                 capture_output=True, text=True, check=True, timeout=60, env=env)
            outputs.append(json.loads(run.stdout))
        self.assertEqual(outputs[0], outputs[1])

    def test_selected_v1_root_has_specific_diagnostic(self):
        reference = os.environ.get('NODE_REFERENCE')
        binary = Path(os.environ.get('NODE_BUILD_TEST_BINARY', ROOT / 'build/src/node-v26.14.0/out/Release/node'))
        source = Path(os.environ.get('NODE_SOURCE', ROOT / 'build/src/node-v26.14.0'))
        keys = source / 'test/fixtures/keys'
        if not reference or not binary.is_file() or not keys.is_dir():
            self.skipTest('native Node, locked Node fixtures and NODE_REFERENCE are required')
        env = os.environ.copy()
        env.pop('NODE_OPTIONS', None)
        outputs = []
        for runtime in (reference, str(binary)):
            run = subprocess.run([runtime, str(ROOT / 'tests/fixtures/tls/selfsigned-path.cjs'), str(keys)],
                                 capture_output=True, text=True, check=True, timeout=60, env=env)
            outputs.append({(r['version'], r['scenario'], r['strict']): r for r in json.loads(run.stdout)})
        stock, product = outputs
        for version in ('TLSv1.2', 'TLSv1.3'):
            for strict in (True, False):
                for scenario in ('selfsigned', 'missing', 'trusted', 'revoked'):
                    with self.subTest(version=version, strict=strict, scenario=scenario):
                        actual = product[version, scenario, strict]
                        expected = stock[version, scenario, strict]
                        self.assertEqual(actual['authorized'], expected['authorized'])
                        self.assertEqual(actual['error'], expected['error'])
                for scenario in ('missing-v1-root', 'bad-root-signature', 'selfsigned-crl'):
                    with self.subTest(version=version, strict=strict, scenario=scenario):
                        actual = product[version, scenario, strict]
                        self.assertFalse(actual['authorized'])
                        self.assertNotEqual(actual['error'], 'SELF_SIGNED_CERT_IN_CHAIN')


if __name__ == '__main__':
    unittest.main()
