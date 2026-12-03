import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class OwnedSignatureDigestTest(unittest.TestCase):
    def test_sign_verify_and_webcrypto_match_stock(self):
        binary = os.environ.get('NODE_BUILD_TEST_BINARY')
        reference = os.environ.get('NODE_REFERENCE')
        if not binary or not reference:
            self.skipTest('native Node and stock Node are required')
        fixture = ROOT / 'tests/fixtures/crypto/owned-signature-digest.cjs'
        env = os.environ.copy()
        env.pop('NODE_OPTIONS', None)
        env.pop('GRAVIOLA_SHIM_MARKER', None)
        scratch = ROOT / '.work/tmp'
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            marker = Path(directory) / 'services'
            for node in (reference, binary):
                node_env = env if node == reference else env | {'GRAVIOLA_SHIM_MARKER': str(marker)}
                with self.subTest(node=node):
                    result = subprocess.run([node, str(fixture)], capture_output=True, text=True,
                                            env=node_env, check=True, timeout=60)
                    self.assertEqual(result.stdout, 'signature digest behavior passed\n')
            services = marker.read_text().splitlines()
            for service in ('rsa-signature', 'ec-sign-digest', 'ec-verify-digest', 'sha256'):
                self.assertIn(service, services)
