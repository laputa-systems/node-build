import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class OwnedTlsChainTest(unittest.TestCase):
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
