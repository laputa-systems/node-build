import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class OwnedPrimeTest(unittest.TestCase):
    def test_reference_behavior_input_ownership_and_shutdown(self):
        binary = Path(os.environ.get('NODE_BUILD_TEST_BINARY', ROOT / 'build/src/node-v26.14.0/out/Release/node'))
        frozen = os.environ.get('NODE_FROZEN_REFERENCE')
        stock = os.environ.get('NODE_REFERENCE')
        if not binary.is_file() or not frozen or not stock:
            self.skipTest('product, frozen product and stock Node binaries are required')
        fixture = ROOT / 'tests/fixtures/crypto/owned-prime-check.cjs'
        scratch = ROOT / '.work/tmp'
        scratch.mkdir(parents=True, exist_ok=True)
        env = os.environ.copy()
        env.pop('NODE_OPTIONS', None)
        env.pop('GRAVIOLA_SHIM_MARKER', None)
        def run(node, environment):
            return json.loads(subprocess.check_output([str(node), str(fixture)], env=environment, text=True, timeout=45))
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            marker = Path(directory) / 'services'
            actual = run(binary, env | {'GRAVIOLA_SHIM_MARKER': str(marker)})
            previous = run(frozen, env)
            reference = run(stock, env)
            self.assertEqual(actual, previous)
            self.assertEqual([r for r in actual if r[0] != 'retired-generation'],
                             [r for r in reference if r[0] != 'retired-generation'])
            self.assertIn('prime-check', marker.read_text().splitlines())

    def test_entropy_failure_is_reported(self):
        binary = Path(os.environ.get('NODE_BUILD_TEST_BINARY', ROOT / 'build/src/node-v26.14.0/out/Release/node'))
        compiler = shutil.which('clang')
        if sys.platform != 'darwin' or not binary.is_file() or not compiler:
            self.skipTest('macOS product Node and clang are required')
        scratch = ROOT / '.work/tmp'
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            interposer = Path(directory) / 'entropy-fail.dylib'
            subprocess.run([compiler, '-dynamiclib', '-o', str(interposer),
                            str(ROOT / 'tests/fixtures/crypto/prime-entropy-fail.c')], check=True, timeout=30)
            env = os.environ.copy()
            env.pop('NODE_OPTIONS', None)
            env['DYLD_INSERT_LIBRARIES'] = str(interposer)
            script = r"""const c = require('crypto');
process.env.NODE_PRIME_TEST_ENTROPY_FAIL = '1';
try { c.checkPrimeSync(101n); throw new Error('unexpected success'); }
catch (e) { if (e.code !== 'ERR_CRYPTO_OPERATION_FAILED') throw e; }
c.checkPrime(101n, (e, value) => {
  if (!e || e.code !== 'ERR_CRYPTO_OPERATION_FAILED' || value !== undefined)
    throw new Error('async entropy failure was not reported');
});"""
            subprocess.run([str(binary), '-e', script], env=env, check=True, timeout=30)


if __name__ == '__main__':
    unittest.main()
