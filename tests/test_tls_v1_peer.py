import json
import os
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class V1PeerCertificateTest(unittest.TestCase):
    def test_strict_verification_for_each_role(self):
        source = Path(os.environ.get('NODE_SOURCE', ROOT / 'build/src/node-v26.14.0'))
        binary = Path(os.environ.get('NODE_BUILD_TEST_BINARY', source / 'out/Release/node'))
        reference = os.environ.get('NODE_REFERENCE')
        keys = source / 'test/fixtures/keys'
        if not keys.is_dir() or not binary.is_file() or not reference:
            self.skipTest('native Node, locked source and NODE_REFERENCE are required')
        expected = [
            {'role': role, 'version': version, 'trust': trust, 'validSignature': valid,
             'accepted': trust and valid}
            for role in ('server', 'client')
            for version in ('TLSv1.2', 'TLSv1.3')
            for trust, valid in ((True, True), (False, True), (True, False))
        ]
        expected.append({'role': 'server', 'version': 'TLSv1.3', 'trust': 'leaf',
                         'validSignature': True, 'accepted': False})
        expected.extend([
            {'label': 'good.allowed.test', 'accepted': True},
            {'label': 'intermediate:good.allowed.test', 'accepted': True},
            {'label': 'fail.blocked.allowed.test', 'accepted': False},
            {'label': 'intermediate:fail.blocked.allowed.test', 'accepted': False},
            {'label': 'other.test', 'accepted': False},
            {'label': 'intermediate:other.test', 'accepted': False},
            {'label': 'partial-wildcard', 'accepted': True},
            {'label': 'partial-excluded', 'accepted': False},
            {'label': 'partial-outside', 'accepted': False},
            {'label': 'partial-malformed', 'accepted': False},
            {'label': 'partial-exact-excluded', 'accepted': False},
            {'label': 'partial-exact-permitted', 'accepted': False},
            {'label': 'multiple-wild', 'accepted': False},
            {'label': 'multiple-cn', 'accepted': False},
            {'label': 'client:partial', 'accepted': True},
            {'label': 'client:partial-exact-excluded', 'accepted': False},
            {'label': 'client:partial-exact-permitted', 'accepted': False},
            {'label': 'client:multiple-wild', 'accepted': False},
            {'label': 'client:partial-excluded', 'accepted': False},
            {'label': 'client:multiple-cn', 'accepted': False},
            {'label': 'client:good', 'accepted': True},
            {'label': 'client:excluded', 'accepted': False},
            {'label': 'client:other', 'accepted': False},
            {'label': 'client:nocn-dns', 'accepted': True},
            {'label': 'client:nocn-nondns', 'accepted': True},
            {'label': 'client:nondns', 'accepted': True},
            {'label': 'server:nondns', 'accepted': True},
            {'label': 'v1-intermediate', 'accepted': False},
            {'label': 'self-trusted', 'accepted': True},
            {'label': 'expired', 'accepted': False},
            {'label': 'crl-clear', 'accepted': True},
            {'label': 'crl-revoked', 'accepted': False},
        ])
        for runtime in (reference, str(binary)):
            result = subprocess.run(
                [runtime, str(ROOT / 'tests/fixtures/tls/node-v1-peer-certificate.cjs'), str(keys),
                 *(['positive'] if runtime == reference else [])],
                capture_output=True, text=True, timeout=30, check=True,
            )
            actual = json.loads(result.stdout)
            self.assertEqual(actual, [row for row in expected if row['accepted']] if runtime == reference else expected, runtime)


if __name__ == '__main__':
    unittest.main()
