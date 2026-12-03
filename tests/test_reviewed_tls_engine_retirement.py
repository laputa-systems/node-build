import contextlib
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import build
from buildsys import ratchets

ROOT = Path(__file__).resolve().parents[1]


class ReviewedTlsEngineRetirementTest(unittest.TestCase):
    def setUp(self):
        scratch = ROOT / '.work/tmp'
        scratch.mkdir(parents=True, exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(dir=scratch)
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / 'source'
        self.binary = self.source / 'out/Release/node'
        self.binary.parent.mkdir(parents=True)
        self.binary.write_bytes(b'binary')
        self.proof = self.root / 'tests/fixtures/crypto/reviewed-tls-engines.cjs'
        self.proof.parent.mkdir(parents=True)
        shutil.copyfile(ROOT / 'tests/fixtures/crypto/reviewed-tls-engines.cjs', self.proof)
        self.tap = ''
        for name in ratchets._TLS_ENGINE_TESTS:
            test_file = self.source / f'test/{name}.js'
            test_file.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / 'tests/fixtures/node-stock' / test_file.name, test_file)
            short = 'keyengine' if 'keyengine' in name else 'clientcertengine'
            self.tap += (ROOT / f'tests/fixtures/node-stock/tls-{short}-failure.tap').read_text()
        self.suite = ratchets.SuiteResult(set(ratchets._TLS_ENGINE_TESTS), self.tap, '', self.binary,
                                          ratchets._sha256(self.binary))

    def command(self, args, source, timeout):
        if args[-1].endswith('reviewed-tls-engines.cjs'):
            self.assertEqual(args[1:-1], ['--expose-internals', '--no-warnings'])
            return subprocess.CompletedProcess(args, 0, ratchets._TLS_ENGINE_PROOF, '')
        self.assertEqual(args[1:-1], ['--expose-internals'])
        name = 'parallel/' + Path(args[-1]).stem
        short = 'keyengine' if 'keyengine' in name else 'clientcertengine'
        tap = (ROOT / f'tests/fixtures/node-stock/tls-{short}-failure.tap').read_text()
        stack = tap.split('  stack: |-\n', 1)[1].rsplit('  ...', 1)[0]
        return subprocess.CompletedProcess(args, 1, '', '\n'.join(line[4:] for line in stack.splitlines()) + '\n')

    def test_both_cases_and_each_independently_require_exact_proof(self):
        names = set(ratchets._TLS_ENGINE_TESTS)
        with patch.object(ratchets, '_run_suite_command', side_effect=self.command):
            self.assertEqual(ratchets.reviewed_retirements(self.source, self.root, self.suite)[0], names)
            name = next(iter(names))
            (self.source / f'test/{name}.js').write_text('changed')
            self.assertEqual(ratchets.reviewed_retirements(self.source, self.root, self.suite)[0], names - {name})
            self.proof.write_text("console.log('reviewed-retirement:tls-engines')")
            self.assertEqual(ratchets.reviewed_retirements(self.source, self.root, self.suite)[0], set())

    def test_rejects_changed_or_extra_failures_and_environment(self):
        for altered in (self.tap.replace('TLS engine keys is not supported', 'other failure', 1),
                        self.tap.replace('exitcode: 1', 'exitcode: -6', 1),
                        self.tap + self.tap,
                        self.tap.replace('operator: \'throws\',', "operator: 'other',", 1)):
            with self.subTest(altered=altered[:100]), patch.object(ratchets, '_run_suite_command', side_effect=self.command):
                suite = ratchets.SuiteResult(set(ratchets._TLS_ENGINE_TESTS), altered, '', self.binary, self.suite.binary_sha256)
                self.assertNotEqual(ratchets.reviewed_retirements(self.source, self.root, suite)[0], set(ratchets._TLS_ENGINE_TESTS))
        with patch.dict(os.environ, {'NODE_OPTIONS': '--require=untrusted.js'}):
            self.assertEqual(ratchets.reviewed_retirements(self.source, self.root, self.suite)[0], set())

    def test_changed_binary_and_wrong_proof_result_do_not_qualify(self):
        with patch.object(ratchets, '_run_suite_command', side_effect=self.command):
            self.binary.write_bytes(b'changed')
            self.assertEqual(ratchets.reviewed_retirements(self.source, self.root, self.suite)[0], set())
            self.binary.write_bytes(b'binary')
            with patch.object(ratchets, '_run_suite_command', return_value=subprocess.CompletedProcess([], 0, '', '')):
                self.assertEqual(ratchets.reviewed_retirements(self.source, self.root, self.suite)[0], set())

    def test_runner_keeps_raw_output_and_unrelated_failures(self):
        baseline = self.root / 'baselines/node-suite-aarch64-apple-darwin.json'
        baseline.parent.mkdir(parents=True)
        baseline.write_text('{}')
        raw = self.tap.replace('not ok 299 ', 'not ok 1 ').replace('not ok 383 ', 'not ok 2 ')
        raw = 'TAP version 13\n1..3\n' + raw + 'not ok 3 parallel/test-crypto-unrelated\n'
        def command(args, source, timeout):
            if len(args) > 1 and args[1] == 'tools/test.py':
                return subprocess.CompletedProcess(args, 1, raw, '')
            return self.command(args, source, timeout)
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.object(build, 'REPO_ROOT', self.root), \
             patch.object(build.node, 'source_dir', return_value=self.source), \
             patch.object(ratchets, '_run_suite_command', side_effect=command), \
             contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            result = build.main(['node-suite', '--target', 'aarch64-apple-darwin'])
        self.assertEqual(result, 2)
        self.assertEqual(json.loads(stdout.getvalue()), ['parallel/test-crypto-unrelated'])
        self.assertEqual(baseline.read_text(), '{}')
        paths = list((self.root / '.work/node-suite').glob('*/stdout.tap'))
        self.assertEqual(len(paths), 1)
        self.assertEqual(paths[0].read_text(), raw)
        self.assertIn('reviewed TLS engine retirement proved', stderr.getvalue())

    def test_live_frozen_suite_when_supplied(self):
        source, tap_path, binary = (os.environ.get(k) for k in ('NODE_TEST_SOURCE', 'NODE_FROZEN_TAP', 'NODE_BUILD_TEST_BINARY'))
        if not source or not tap_path or not binary:
            self.skipTest('frozen TAP, Node source and binary required')
        binary_path = Path(binary)
        suite = ratchets.SuiteResult(set(ratchets._TLS_ENGINE_TESTS), Path(tap_path).read_text(), '',
                                     binary_path, ratchets._sha256(binary_path))
        proved, report = ratchets.reviewed_retirements(Path(source), ROOT, suite)
        self.assertEqual(proved, set(ratchets._TLS_ENGINE_TESTS), report)


if __name__ == '__main__':
    unittest.main()
