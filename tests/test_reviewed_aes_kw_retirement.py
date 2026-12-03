import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from buildsys import ratchets

ROOT = Path(__file__).resolve().parents[1]
NAME = 'parallel/test-webcrypto-aes-kw-short-input'
STACK = '''node:internal/crypto/util:733
    throw lazyDOMException('Unrecognized algorithm name', 'NotSupportedError');
          ^

DOMException [NotSupportedError]: Unrecognized algorithm name
    at normalizeAlgorithm (node:internal/crypto/util:733:11)
    at SubtleCrypto.generateKeyImpl (node:internal/crypto/webcrypto:189:31)
    at callSubtleCryptoMethod (node:internal/crypto/webcrypto:98:20)
    at SubtleCrypto.generateKey (node:internal/crypto/webcrypto:174:10)
    at /source/test/parallel/test-webcrypto-aes-kw-short-input.js:18:38

Node.js v26.14.0
'''


def tap(stack=STACK):
    indented = ''.join('    ' + line + '\n' for line in stack.rstrip().splitlines())
    return (f'TAP version 13\n1..1\nnot ok 1 {NAME}\n  ---\n  duration_ms: 5.000\n'
            f'  severity: fail\n  exitcode: 1\n  stack: |-\n{indented}  ...\n')


class ReviewedAesKwRetirementTest(unittest.TestCase):
    def setUp(self):
        scratch = ROOT / '.work/tmp'
        scratch.mkdir(parents=True, exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(dir=scratch)
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / 'source'
        self.test_file = self.source / f'test/{NAME}.js'
        self.test_file.parent.mkdir(parents=True)
        shutil.copyfile(ROOT / 'tests/fixtures/node-stock/test-webcrypto-aes-kw-short-input.js', self.test_file)
        self.binary = self.source / 'out/Release/node'
        self.binary.parent.mkdir(parents=True)
        self.binary.write_bytes(b'test binary')
        self.proof = self.root / 'tests/fixtures/crypto/reviewed-aes-kw.cjs'
        self.proof.parent.mkdir(parents=True)
        shutil.copyfile(ROOT / 'tests/fixtures/crypto/reviewed-aes-kw.cjs', self.proof)
        self.suite = ratchets.SuiteResult({NAME}, tap(), '', self.binary, ratchets._sha256(self.binary))

    @staticmethod
    def command(command, _source, timeout):
        if command[-1].endswith('reviewed-aes-kw.cjs'):
            return subprocess.CompletedProcess(command, 0, ratchets._AES_KW_PROOF, '')
        return subprocess.CompletedProcess(command, 1, '', STACK)

    def test_qualifies_only_exact_case_and_unchanged_inputs(self):
        with patch.object(ratchets, '_run_suite_command', side_effect=self.command):
            self.assertEqual(ratchets.reviewed_retirements(self.source, self.root, self.suite)[0], {NAME})
            self.test_file.write_text('changed')
            self.assertEqual(ratchets.reviewed_retirements(self.source, self.root, self.suite)[0], set())
            shutil.copyfile(ROOT / 'tests/fixtures/node-stock/test-webcrypto-aes-kw-short-input.js', self.test_file)
            self.binary.write_bytes(b'changed')
            self.assertEqual(ratchets.reviewed_retirements(self.source, self.root, self.suite)[0], set())
            self.binary.write_bytes(b'test binary')
            with patch.dict(os.environ, {'NODE_OPTIONS': '--require=other.js'}):
                self.assertEqual(ratchets.reviewed_retirements(self.source, self.root, self.suite)[0], set())
            self.proof.write_text("console.log('reviewed-retirement:aes-kw-short-input')")
            self.assertEqual(ratchets.reviewed_retirements(self.source, self.root, self.suite)[0], set())

    def test_mixed_or_changed_failure_does_not_qualify(self):
        variants = [tap(STACK.replace('Unrecognized algorithm name', 'other failure')),
                    tap(STACK.replace('test-webcrypto-aes-kw-short-input.js:18:38',
                                      'test-webcrypto-aes-kw-short-input.js:19:38')),
                    tap(STACK + '\nError: unrelated\n'), tap().replace('exitcode: 1', 'exitcode: -6'),
                    tap().replace('severity: fail', 'severity: timeout'), tap() + tap()]
        with patch.object(ratchets, '_run_suite_command', side_effect=self.command):
            for output in variants:
                with self.subTest(output=output):
                    suite = ratchets.SuiteResult({NAME}, output, '', self.binary, self.suite.binary_sha256)
                    self.assertEqual(ratchets.reviewed_retirements(self.source, self.root, suite)[0], set())

    def test_wrong_direct_result_or_product_proof_does_not_qualify(self):
        for results in ([subprocess.CompletedProcess([], 0, '', '')],
                        [subprocess.CompletedProcess([], 1, '', STACK + 'Error: unrelated\n')],
                        [subprocess.CompletedProcess([], 1, '', STACK), subprocess.CompletedProcess([], 0, '', '')],
                        [subprocess.TimeoutExpired('node', 30)]):
            with self.subTest(results=results), patch.object(ratchets, '_run_suite_command', side_effect=results):
                self.assertEqual(ratchets.reviewed_retirements(self.source, self.root, self.suite)[0], set())

    def test_separate_retirement_still_remains_unresolved(self):
        other = 'parallel/test-webcrypto-normalization-boundary'
        suite = ratchets.SuiteResult({NAME, other}, tap(), '', self.binary, self.suite.binary_sha256)
        with patch.object(ratchets, '_run_suite_command', side_effect=self.command):
            self.assertEqual(ratchets.reviewed_retirements(self.source, self.root, suite)[0], {NAME})
            self.assertEqual(ratchets.compare_suite(suite.failures - {NAME}, {}), {other})
