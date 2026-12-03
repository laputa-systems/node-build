import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class OwnedTlsChainTest(unittest.TestCase):
    def test_certificate_getter_snapshot_against_stock(self):
        binary = Path(os.environ.get('NODE_BUILD_TEST_BINARY', ROOT / 'build/src/node-v26.14.0/out/Release/node'))
        reference = os.environ.get('NODE_REFERENCE')
        if not binary.is_file() or not reference:
            self.skipTest('native Node and stock Node are required')
        fixture = ROOT / 'tests/fixtures/tls/context-certificate-snapshot.cjs'
        for node in (reference, str(binary)):
            with self.subTest(node=node):
                subprocess.run([node, str(fixture)], check=True, timeout=30)

    def test_chain_and_fallback_against_stock(self):
        binary = Path(os.environ.get('NODE_BUILD_TEST_BINARY', ROOT / 'build/src/node-v26.14.0/out/Release/node'))
        reference = os.environ.get('NODE_REFERENCE')
        if not binary.is_file() or not reference:
            self.skipTest('native Node and stock Node are required')
        fixture = ROOT / 'tests/fixtures/tls/owned-certificate-chain.cjs'
        env = os.environ.copy()
        env.pop('NODE_OPTIONS', None)
        for command in ([reference, str(fixture), '--stock'], [str(binary), str(fixture)]):
            with self.subTest(node=command[0]):
                subprocess.run(command, env=env, check=True, timeout=30)

    def test_repeated_slot_updates_keep_the_existing_wire_chain(self):
        binary = Path(os.environ.get('NODE_BUILD_TEST_BINARY', ROOT / 'build/src/node-v26.14.0/out/Release/node'))
        reference = os.environ.get('NODE_REFERENCE')
        openssl = shutil.which('openssl')
        if not binary.is_file() or not reference or not openssl:
            self.skipTest('native Node, stock Node and openssl s_client are required')
        fixture = ROOT / 'tests/fixtures/tls/certificate-chain-replacement.cjs'
        env = os.environ.copy()
        env.pop('NODE_OPTIONS', None)
        env.pop('OPENSSL_CONF', None)
        expected = []
        for kind in ('ec', 'rsa'):
            expected.extend([
                [kind, 'leaf', ['leaf', 'issuer'], 'ok', 'SELF_SIGNED_CERT_IN_CHAIN'],
                [kind, 'other', ['leaf', 'issuer', 'other'], 'ok', 'SELF_SIGNED_CERT_IN_CHAIN'],
                [kind, 'newleaf', ['leaf', 'issuer'], 'ok',
                 'UNABLE_TO_VERIFY_LEAF_SIGNATURE' if kind == 'ec' else 'SELF_SIGNED_CERT_IN_CHAIN'],
            ])
        product_expected = [row.copy() for row in expected]
        product_expected[2][4] = 'SELF_SIGNED_CERT_IN_CHAIN'
        for node, result in ((reference, expected), (str(binary), product_expected)):
            with self.subTest(node=node):
                actual = subprocess.check_output([node, str(fixture), openssl], env=env, text=True, timeout=30)
                self.assertEqual(json.loads(actual), result)

    def test_strict_input_uses_owned_parser_and_other_input_falls_back(self):
        binary = Path(os.environ.get('NODE_BUILD_TEST_BINARY', ROOT / 'build/src/node-v26.14.0/out/Release/node'))
        if not binary.is_file():
            self.skipTest('native Node artifact is required')
        scratch = ROOT / '.work/tmp'
        scratch.mkdir(parents=True, exist_ok=True)
        script = ("const tls = require('node:tls'), fs = require('node:fs'); "
                  "const leaf = fs.readFileSync(process.argv[1]); "
                  "const issuer = fs.readFileSync(process.argv[2]); "
                  "const prefix = process.argv[3] === 'fallback' ? 'comment\\n' : ''; "
                  "tls.createSecureContext({cert: Buffer.concat([Buffer.from(prefix), leaf, issuer])});")
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            for name, expected in (('strict', 1), ('fallback', 0)):
                with self.subTest(input=name):
                    marker = Path(directory) / name
                    env = os.environ.copy()
                    env.pop('NODE_OPTIONS', None)
                    env['GRAVIOLA_SHIM_MARKER'] = str(marker)
                    subprocess.run([str(binary), '-e', script, str(ROOT / 'tests/fixtures/tls/server.pem'),
                                    str(ROOT / 'tests/fixtures/tls/ca.pem'), name], env=env, check=True, timeout=30)
                    rows = marker.read_text().splitlines() if marker.exists() else []
                    self.assertEqual(rows.count('x509:input'), expected)
                    self.assertEqual(rows.count('x509:other'), expected)
