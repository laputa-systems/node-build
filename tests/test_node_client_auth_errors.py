import json
import os
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / 'tests/fixtures/tls'


class ClientAuthErrorTest(unittest.TestCase):
    def outputs(self):
        reference = os.environ.get('NODE_REFERENCE')
        binary = Path(os.environ.get('NODE_BUILD_TEST_BINARY', ROOT / 'build/src/node-v26.14.0/out/Release/node'))
        if not reference or not binary.is_file():
            self.skipTest('native Node and NODE_REFERENCE are required')
        env = os.environ.copy()
        env.pop('NODE_OPTIONS', None)
        results = []
        for runtime in (reference, str(binary)):
            result = subprocess.run([runtime, str(FIXTURES / 'client-auth-diagnostics.cjs'), str(FIXTURES)],
                                    capture_output=True, text=True, check=True, timeout=60, env=env)
            results.append({(row['version'], row['scenario']): row for row in json.loads(result.stdout)})
        return results

    def test_missing_and_untrusted_client_errors_preserve_strict_and_relaxed_behavior(self):
        stock, product = self.outputs()
        for version in ('TLSv1.2', 'TLSv1.3'):
            with self.subTest(version=version):
                for scenario in ('missing', 'untrusted', 'trusted', 'relaxed'):
                    expected, actual = stock[version, scenario], product[version, scenario]
                    self.assertEqual(actual['server'], expected['server'])
                    self.assertEqual(actual['serverSecure'], expected['serverSecure'])
                    self.assertEqual(actual['serverAuthorized'], expected['serverAuthorized'])
                self.assertEqual(product[version, 'untrusted']['client'], 'received fatal alert: UnknownCA')
                self.assertNotEqual(product[version, 'server-untrusted']['client'], 'ECONNRESET')
        self.assertEqual(product['TLSv1.3', 'missing']['client'], stock['TLSv1.3', 'missing']['client'])
        self.assertEqual(product['TLSv1.2', 'missing']['client'], stock['TLSv1.2', 'missing']['client'])

    def test_wire_alerts_with_stock_peer_and_unrelated_handshake_failure(self):
        reference = os.environ.get('NODE_REFERENCE')
        binary = Path(os.environ.get('NODE_BUILD_TEST_BINARY', ROOT / 'build/src/node-v26.14.0/out/Release/node'))
        if not reference or not binary.is_file():
            self.skipTest('native Node and NODE_REFERENCE are required')
        fixture = str(FIXTURES / 'client-auth-wire.cjs')
        env = os.environ.copy()
        env.pop('NODE_OPTIONS', None)
        def run(server, client, version, scenario):
            output = subprocess.run([str(server), fixture, str(FIXTURES), 'server', version, scenario, str(client)],
                                    capture_output=True, text=True, check=True, timeout=15, env=env)
            return json.loads(output.stdout)
        for version in ('TLSv1.2', 'TLSv1.3'):
            for scenario in ('strict', 'relaxed'):
                with self.subTest(version=version, scenario=scenario):
                    stock = run(reference, reference, version, scenario)
                    product_server = run(binary, reference, version, scenario)
                    product_client = run(reference, binary, version, scenario)
                    self.assertEqual(product_server, stock)
                    self.assertEqual(product_client['client'], stock['client'])
        stock = run(reference, reference, 'TLSv1.2', 'cipher')
        self.assertEqual(stock['client']['error'], 'ERR_SSL_SSL/TLS_ALERT_HANDSHAKE_FAILURE')
        self.assertEqual(run(reference, binary, 'TLSv1.2', 'cipher')['client'], stock['client'])

    def test_v1_peer_diagnostics_with_owned_v1_admission(self):
        if os.environ.get('NODE_BUILD_TEST_V1_ADMISSION') != '1':
            self.skipTest('requires separately integrated webpki v1 leaf admission')
        stock, product = self.outputs()
        for version in ('TLSv1.2', 'TLSv1.3'):
            for scenario in ('v1-untrusted', 'v1-trusted'):
                with self.subTest(version=version, scenario=scenario):
                    for field in ('server', 'serverSecure', 'serverAuthorized'):
                        self.assertEqual(product[version, scenario][field], stock[version, scenario][field])

    def test_empty_client_roots_with_crl_is_configuration_failure(self):
        _, product = self.outputs()
        for version in ('TLSv1.2', 'TLSv1.3'):
            with self.subTest(version=version):
                result = product[version, 'empty-roots-crl']
                self.assertEqual(result['server'], 'invalid peer certificate: UnknownIssuer')
                self.assertFalse(result['serverSecure'])


if __name__ == '__main__':
    unittest.main()
