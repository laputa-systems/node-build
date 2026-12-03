import json
import os
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class X509PssInputTest(unittest.TestCase):
    def test_standalone_pss_matches_stock_without_legacy_input_parsing(self):
        reference = os.environ.get('NODE_REFERENCE')
        binary = Path(os.environ.get('NODE_BUILD_TEST_BINARY', ROOT / 'build/src/node-v26.14.0/out/Release/node'))
        if not reference or not binary.is_file():
            self.skipTest('native Node and NODE_REFERENCE are required')
        env = os.environ.copy()
        env.pop('NODE_OPTIONS', None)
        env.pop('GRAVIOLA_SHIM_MARKER', None)
        scratch = ROOT / '.work/tmp'
        scratch.mkdir(parents=True, exist_ok=True)
        for name in ('restricted', 'unrestricted'):
            fixture = ROOT / 'tests/fixtures/x509/pss' / f'{name}.pem'
            marker = scratch / f'x509-pss-{name}.marker'
            marker.unlink(missing_ok=True)
            outputs = []
            for runtime in (reference, str(binary)):
                result = subprocess.run(
                    [runtime, str(ROOT / 'tests/fixtures/x509/pss/inspect.cjs'), str(fixture)],
                    env={**env, 'GRAVIOLA_SHIM_MARKER': str(marker)},
                    capture_output=True, text=True, check=True, timeout=30,
                )
                outputs.append(json.loads(result.stdout))
            self.assertEqual(outputs[0], outputs[1])
            self.assertTrue(all(value['verifies'] and value['issued'] for value in outputs[1]))
            self.assertTrue(all(value['signatureAlgorithm'] == 'rsassaPss' for value in outputs[1]))
            marks = marker.read_text().splitlines()
            self.assertGreaterEqual(marks.count('x509:input'), 3)
            self.assertGreaterEqual(marks.count('rsa-key'), 2)

    def test_truncated_pss_certificate_diagnostic_matches_stock(self):
        reference = os.environ.get('NODE_REFERENCE')
        binary = Path(os.environ.get('NODE_BUILD_TEST_BINARY', ROOT / 'build/src/node-v26.14.0/out/Release/node'))
        if not reference or not binary.is_file():
            self.skipTest('native Node and NODE_REFERENCE are required')
        script = (
            "const c=require('crypto'),f=require('fs');"
            "const d=new c.X509Certificate(f.readFileSync(process.argv[1])).raw;"
            "try{new c.X509Certificate(d.subarray(0,d.length-1));console.log('accepted')}"
            "catch(e){console.log(JSON.stringify([e.name,e.code,e.message]))}"
        )
        fixture = ROOT / 'tests/fixtures/x509/pss/restricted.pem'
        env = os.environ.copy()
        env.pop('NODE_OPTIONS', None)
        results = [subprocess.run([runtime, '-e', script, str(fixture)], env=env,
                                  capture_output=True, text=True, check=True, timeout=30).stdout
                   for runtime in (reference, str(binary))]
        self.assertNotEqual(results[0].strip(), 'accepted')
        self.assertEqual(results[0], results[1])


if __name__ == '__main__':
    unittest.main()
