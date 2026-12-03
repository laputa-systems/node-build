import contextlib
import io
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
NAME = 'parallel/test-crypto-keygen-dh-classic'
STACK = '''node:internal/crypto/keygen:259
      return new DhKeyPairGenJob(
      ^

Error: finite-field DH is not supported by this Node.js build
    at createJob (node:internal/crypto/keygen:259:13)
    at Object.<anonymous> (/source/test/parallel/test-crypto-keygen-dh-classic.js:19:3)
    at node:internal/main/run_main_module:33:47 {
  code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION'
}

Node.js v26.14.0
'''


def tap(stack=STACK):
    indented = ''.join('    ' + line + '\n' for line in stack.rstrip().splitlines())
    return (f'TAP version 13\n1..1\nnot ok 1 {NAME}\n  ---\n  duration_ms: 5.000\n'
            f'  severity: fail\n  exitcode: 1\n  stack: |-\n{indented}  ...\n')


class ReviewedDhRetirementTest(unittest.TestCase):
    def setUp(self):
        scratch = ROOT / '.work/tmp'
        scratch.mkdir(parents=True, exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(dir=scratch)
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / 'source'
        self.test_file = self.source / f'test/{NAME}.js'
        self.test_file.parent.mkdir(parents=True)
        shutil.copyfile(ROOT / 'tests/fixtures/node-stock/test-crypto-keygen-dh-classic.js', self.test_file)
        self.binary = self.source / 'out/Release/node'
        self.binary.parent.mkdir(parents=True)
        self.binary.write_bytes(b'test binary')
        self.proof = self.root / 'tests/fixtures/crypto/reviewed-dh-keygen.cjs'
        self.proof.parent.mkdir(parents=True)
        shutil.copyfile(ROOT / 'tests/fixtures/crypto/reviewed-dh-keygen.cjs', self.proof)
        self.suite = ratchets.SuiteResult({NAME}, tap(), '', self.binary, ratchets._sha256(self.binary))

    @staticmethod
    def command(command, _source, timeout):
        if command[-1].endswith('reviewed-dh-keygen.cjs'):
            return subprocess.CompletedProcess(command, 0, ratchets._DH_PROOF, '')
        return subprocess.CompletedProcess(command, 1, '', STACK)

    def test_proof_requires_exact_source_output_and_same_binary(self):
        with patch.object(ratchets, '_run_suite_command', side_effect=self.command):
            self.assertEqual(ratchets.reviewed_retirements(self.source, self.root, self.suite)[0], {NAME})
            self.test_file.write_text('changed')
            self.assertEqual(ratchets.reviewed_retirements(self.source, self.root, self.suite)[0], set())
            shutil.copyfile(ROOT / 'tests/fixtures/node-stock/test-crypto-keygen-dh-classic.js', self.test_file)
            self.binary.write_bytes(b'other binary')
            self.assertEqual(ratchets.reviewed_retirements(self.source, self.root, self.suite)[0], set())
            self.binary.write_bytes(b'test binary')
            with patch.dict(os.environ, {'NODE_OPTIONS': '--require=untrusted.js'}):
                self.assertEqual(ratchets.reviewed_retirements(self.source, self.root, self.suite)[0], set())
            self.proof.unlink()
            self.assertEqual(ratchets.reviewed_retirements(self.source, self.root, self.suite)[0], set())

    def test_dsa_and_dh_are_qualified_independently(self):
        from tests.test_reviewed_retirement import NAME as dsa_name
        from tests.test_reviewed_retirement import STACK as dsa_stack
        from tests.test_reviewed_retirement import tap as dsa_tap

        dsa_file = self.source / f'test/{dsa_name}.js'
        shutil.copyfile(ROOT / 'tests/fixtures/node-stock/test-crypto-keygen-async-dsa-key-object.js', dsa_file)
        dsa_proof = self.root / 'tests/fixtures/crypto/reviewed-dsa-keygen.cjs'
        shutil.copyfile(ROOT / 'tests/fixtures/crypto/reviewed-dsa-keygen.cjs', dsa_proof)
        suite = ratchets.SuiteResult({NAME, dsa_name}, tap() + dsa_tap(), '', self.binary, self.suite.binary_sha256)

        def command(args, source, timeout):
            if args[-1].endswith('reviewed-dsa-keygen.cjs'):
                return subprocess.CompletedProcess(args, 0, ratchets._DSA_PROOF, '')
            if args[-1].endswith('test-crypto-keygen-async-dsa-key-object.js'):
                return subprocess.CompletedProcess(args, 1, '', dsa_stack)
            return self.command(args, source, timeout)

        with patch.object(ratchets, '_run_suite_command', side_effect=command):
            self.assertEqual(ratchets.reviewed_retirements(self.source, self.root, suite)[0], {NAME, dsa_name})
            dsa_proof.unlink()
            self.assertEqual(ratchets.reviewed_retirements(self.source, self.root, suite)[0], {NAME})

    def test_marker_only_proof_does_not_qualify(self):
        self.proof.write_text("console.log('reviewed-retirement:dh-async-keygen');")
        with patch.object(ratchets, '_run_suite_command', side_effect=self.command):
            proved, _ = ratchets.reviewed_retirements(self.source, self.root, self.suite)
        self.assertEqual(proved, set())

    def test_unrelated_failure_and_mixed_or_malformed_tap_do_not_qualify(self):
        variants = [tap(STACK.replace('finite-field DH is not supported', 'other failure')),
                    tap(STACK + '\nError: unrelated\n'), tap().replace('exitcode: 1', 'exitcode: -6'),
                    tap().replace('severity: fail', 'severity: timeout'), tap() + tap(),
                    tap().replace('test-crypto-keygen-dh-classic.js:19:3',
                                  'test-crypto-keygen-dh-classic.js:20:3')]
        with patch.object(ratchets, '_run_suite_command', side_effect=self.command):
            for output in variants:
                with self.subTest(output=output):
                    suite = ratchets.SuiteResult({NAME}, output, '', self.binary, self.suite.binary_sha256)
                    self.assertEqual(ratchets.reviewed_retirements(self.source, self.root, suite)[0], set())

    def test_wrong_stock_or_product_result_and_timeout_do_not_qualify(self):
        for results in (
            [subprocess.CompletedProcess([], 0, '', '')],
            [subprocess.CompletedProcess([], -6, '', STACK)],
            [subprocess.CompletedProcess([], 1, '', STACK + 'Error: unrelated\n')],
            [subprocess.CompletedProcess([], 1, '', STACK), subprocess.CompletedProcess([], 1, '', '')],
            [subprocess.CompletedProcess([], 1, '', STACK), subprocess.CompletedProcess([], 0, '', '')],
            [subprocess.TimeoutExpired('node', 30)],
        ):
            with self.subTest(results=results), patch.object(ratchets, '_run_suite_command', side_effect=results):
                self.assertEqual(ratchets.reviewed_retirements(self.source, self.root, self.suite)[0], set())

    def test_node_suite_entry_keeps_raw_failure_and_baseline_and_qualifies_only_proved_case(self):
        baselines = self.root / 'baselines'
        baselines.mkdir()
        (baselines / 'node-suite-aarch64-apple-darwin.json').write_text('{}')
        runner = subprocess.CompletedProcess([], 1, tap(), '')
        def command(args, source, timeout):
            if len(args) > 1 and args[1] == 'tools/test.py':
                return runner
            return self.command(args, source, timeout)
        def run():
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                result = build.main(['node-suite', '--target', 'aarch64-apple-darwin'])
            return result, stdout.getvalue(), stderr.getvalue()
        with patch.object(build, 'REPO_ROOT', self.root), patch.object(build.node, 'source_dir', return_value=self.source), \
             patch.object(ratchets, '_run_suite_command', side_effect=command):
            result, stdout, stderr = run()
            self.assertEqual((result, stdout.strip()), (0, '[]'))
            self.assertIn(NAME, stderr)
            self.assertIn('reviewed DH retirement proved', stderr)
            raw = list((self.root / '.work/node-suite').glob('*/stdout.tap'))
            self.assertEqual(len(raw), 1)
            self.assertEqual(raw[0].read_text(), tap())
            self.proof.unlink()
            result, stdout, stderr = run()
            self.assertEqual(result, 2)
            self.assertIn(NAME, stdout)
            self.assertIn('proof is missing', stderr)
            shutil.copyfile(ROOT / 'tests/fixtures/crypto/reviewed-dh-keygen.cjs', self.proof)
            mixed = tap().replace('1..1', '1..2') + 'not ok 2 parallel/test-crypto-unrelated\n'
            runner.stdout = mixed
            result, stdout, stderr = run()
            self.assertEqual(result, 2)
            self.assertIn('parallel/test-crypto-unrelated', stdout)
            self.assertNotIn(NAME, stdout)
            self.assertIn(NAME, stderr)
            self.assertEqual((baselines / 'node-suite-aarch64-apple-darwin.json').read_text(), '{}')


if __name__ == '__main__':
    unittest.main()
