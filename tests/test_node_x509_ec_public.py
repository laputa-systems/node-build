import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class X509EcPublicTest(unittest.TestCase):
    def test_certificate_public_key_matches_stock_and_uses_owned_ec(self):
        binary = Path(os.environ.get('NODE_BUILD_TEST_BINARY', ROOT / 'build/src/node-v26.14.0/out/Release/node'))
        reference = os.environ.get('NODE_REFERENCE')
        if not binary.is_file() or not reference:
            self.skipTest('native Node and NODE_REFERENCE are required')
        scratch = ROOT / '.work/tmp'
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            root = Path(directory)
            p384_cert = root / 'p384.der'
            p384_key = root / 'p384-key.pem'
            subprocess.run([reference, str(ROOT / 'tests/fixtures/x509/signed.js'),
                            str(p384_cert), str(p384_key), 'p384'],
                           check=True, capture_output=True, text=True, timeout=30)
            cases = [
                ('p256', ROOT / 'tests/fixtures/tls/server.pem', ROOT / 'tests/fixtures/tls/server-key.pem', 'sha256'),
                ('p384', p384_cert, p384_key, 'sha384'),
            ]
            for curve, cert, key, digest in cases:
                marker = root / f'{curve}-marker'
                outputs = []
                for runtime in (reference, str(binary)):
                    env = {**os.environ, 'GRAVIOLA_SHIM_MARKER': str(marker)}
                    result = subprocess.run([runtime, str(ROOT / 'tests/fixtures/x509/ec-public-key.js'),
                                             str(cert), str(key), digest], env=env,
                                            capture_output=True, text=True, check=True, timeout=30)
                    outputs.append(json.loads(result.stdout))
                self.assertEqual(outputs[0], outputs[1])
                for value in outputs[1]:
                    self.assertEqual(value['type'], 'public')
                    self.assertTrue(value['matches'] and value['verified'] and value['rejectsWrongMessage'])
                    self.assertIsNotNone(value['privateExport'])
                    self.assertIsNotNone(value['publicSign'])
                marks = marker.read_text().splitlines()
                self.assertEqual(marks.count(f'x509:{curve}'), 2)
                self.assertEqual(marks.count('ec-verify-digest'), 4)
            script = (
                "const c=require('node:crypto'),f=require('node:fs');"
                "const k=new c.X509Certificate(f.readFileSync(process.argv[1])).publicKey;"
                "console.log(JSON.stringify([k.type,k.asymmetricKeyType,k.export({format:'pem',type:'spki'})]));"
            )
            for cert in (ROOT / 'tests/fixtures/test-cert.pem', ROOT / 'tests/fixtures/tls/ed25519-cert.pem'):
                outputs = [subprocess.run([runtime, '-e', script, str(cert)], capture_output=True,
                                          text=True, check=True, timeout=30).stdout
                           for runtime in (reference, str(binary))]
                self.assertEqual(outputs[0], outputs[1])
            invalid = ROOT / 'tests/fixtures/x509/ec-invalid-public.js'
            diagnostic = [subprocess.run([runtime, str(invalid), str(ROOT / 'tests/fixtures/tls/server.pem')],
                                         capture_output=True, text=True, check=True, timeout=30).stdout
                          for runtime in (reference, str(binary))]
            self.assertEqual(diagnostic, ['ERR_OSSL_EVP_DECODE_ERROR\n'] * 2)
            unsupported = ROOT / 'tests/fixtures/crypto/retired-keys/ec-certificate.pem'
            script = ("const c=require('node:crypto'),f=require('node:fs');"
                      "try{void new c.X509Certificate(f.readFileSync(process.argv[1])).publicKey;}"
                      "catch(e){console.log(e.code)}")
            result = subprocess.run([str(binary), '-e', script, str(unsupported)],
                                    capture_output=True, text=True, check=True, timeout=30)
            self.assertEqual(result.stdout, 'ERR_CRYPTO_UNSUPPORTED_OPERATION\n')


if __name__ == '__main__':
    unittest.main()
