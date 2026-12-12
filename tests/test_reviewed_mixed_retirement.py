import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from buildsys import ratchets

ROOT = Path(__file__).resolve().parents[1]
CASES = {
    "parallel/test-crypto-keygen": ("reviewed-keygen.cjs", ratchets._KEYGEN_PROOF, ratchets._KEYGEN_RETIRED, """node:internal/crypto/keygen:274
      return new EcKeyPairGenJob(
             ^

Error: elliptic curve is not supported by this Node.js build
    at createJob (node:internal/crypto/keygen:274:14)
    at generateKeyPair (node:internal/crypto/keygen:77:15)
    at Object.<anonymous> (/source/test/parallel/test-crypto-keygen.js:526:5)
    at Module._compile (node:internal/modules/cjs/loader:1968:14)
    at node:internal/main/run_main_module:33:47 {
  code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION'
}

Node.js v26.14.0
"""),
    "parallel/test-crypto-dh-stateless": ("reviewed-dh-stateless.cjs", ratchets._DH_STATELESS_PROOF,
                                          ratchets._DH_STATELESS_RETIRED, """node:internal/crypto/keys:984
  handle.init(kKeyTypePrivate, data, format ?? null,
         ^

Error: key algorithm is not supported by this Node.js build
    at Object.createPrivateKey (node:internal/crypto/keys:984:10)
    at Object.<anonymous> (/source/test/parallel/test-crypto-dh-stateless.js:246:34)
    at Module._compile (node:internal/modules/cjs/loader:1968:14)
    at node:internal/main/run_main_module:33:47 {
  code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION'
}

Node.js v26.14.0
"""),
}


def tap(name, stack):
    indented = ''.join('    ' + line + '\n' for line in stack.rstrip().splitlines())
    return (f'not ok 1 {name}\n  ---\n  duration_ms: 5.000\n'
            f'  severity: fail\n  exitcode: 1\n  stack: |-\n{indented}  ...\n')


class ReviewedMixedRetirementTest(unittest.TestCase):
    def setUp(self):
        scratch = ROOT / '.work/tmp'
        scratch.mkdir(parents=True, exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(dir=scratch)
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / 'source'
        (self.source / 'test/common').mkdir(parents=True)
        (self.source / 'test/fixtures').mkdir()
        self.tap = ''
        for name, (proof, _, _, stack) in CASES.items():
            test_file = self.source / f'test/{name}.js'
            test_file.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / 'tests/fixtures/node-stock' / test_file.name, test_file)
            destination = self.root / 'tests/fixtures/crypto' / proof
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / 'tests/fixtures/crypto' / proof, destination)
            self.tap += tap(name, stack)
        self.binary = self.source / 'out/Release/node'
        self.binary.parent.mkdir(parents=True)
        self.binary.write_bytes(b'test binary')
        self.suite = ratchets.SuiteResult(set(CASES), self.tap, '', self.binary, ratchets._sha256(self.binary))
        self.remainders = {}

    def command(self, args, _source, timeout, remainder_result=(0, '', '')):
        path = Path(args[-1])
        for name, (proof, output, _, stack) in CASES.items():
            if path.name == proof:
                return subprocess.CompletedProcess(args, 0, output, '')
            if path == self.source / f'test/{name}.js':
                return subprocess.CompletedProcess(args, 1, '', stack)
            if path.name == Path(name).name + '.js':
                self.assertEqual((path.parent.parent / 'common').resolve(), (self.source / 'test/common').resolve())
                self.assertEqual((path.parent.parent / 'fixtures').resolve(), (self.source / 'test/fixtures').resolve())
                self.remainders[name] = path.read_text()
                return subprocess.CompletedProcess(args, *remainder_result)
        self.fail(f'unexpected command {args}')

    def test_each_case_qualifies_with_only_its_retired_blocks_removed(self):
        with patch.object(ratchets, '_run_suite_command', side_effect=self.command):
            self.assertEqual(ratchets.reviewed_retirements(self.source, self.root, self.suite)[0], set(CASES))
        for name, (_, _, blocks, _) in CASES.items():
            with self.subTest(name=name):
                lines = (self.source / f'test/{name}.js').read_text().splitlines(keepends=True)
                retired = {number for block in blocks for number in range(block.first_line, block.last_line + 1)}
                self.assertEqual(self.remainders[name],
                                 ''.join(line for number, line in enumerate(lines, 1) if number not in retired))
        keygen = self.remainders['parallel/test-crypto-keygen']
        self.assertNotIn('secp256k1', keygen)
        self.assertNotIn('Unknown DH group', keygen)
        self.assertIn("code: 'ERR_MISSING_OPTION'", keygen)
        dh = self.remainders['parallel/test-crypto-dh-stateless']
        self.assertNotIn('x448', dh)
        self.assertNotIn('BEGIN PRIVATE KEY', dh)
        self.assertIn('Incompatible key types (ec + x25519)', dh)

    def test_failing_remainder_leaves_the_case_unresolved(self):
        for result in ((1, '', 'AssertionError'), (0, 'output', ''), (0, '', 'warning')):
            with self.subTest(result=result), patch.object(
                    ratchets, '_run_suite_command',
                    side_effect=lambda args, source, timeout, result=result: self.command(args, source, timeout, result)):
                proved, report = ratchets.reviewed_retirements(self.source, self.root, self.suite)
                self.assertEqual(proved, set())
                for name in CASES:
                    self.assertEqual(report[name], 'stock test without its retired blocks did not pass cleanly')

    def test_changed_source_or_failure_site_does_not_qualify(self):
        with patch.object(ratchets, '_run_suite_command', side_effect=self.command):
            name = 'parallel/test-crypto-keygen'
            test_file = self.source / f'test/{name}.js'
            test_file.write_text(test_file.read_text() + '\n')
            self.assertEqual(ratchets.reviewed_retirements(self.source, self.root, self.suite)[0],
                             set(CASES) - {name})
            shutil.copyfile(ROOT / 'tests/fixtures/node-stock' / test_file.name, test_file)
            moved = self.tap.replace('test-crypto-keygen.js:526:5', 'test-crypto-keygen.js:527:5')
            suite = ratchets.SuiteResult(set(CASES), moved, '', self.binary, self.suite.binary_sha256)
            self.assertEqual(ratchets.reviewed_retirements(self.source, self.root, suite)[0], set(CASES) - {name})
            with patch.dict(os.environ, {'NODE_OPTIONS': '--require=other.js'}):
                self.assertEqual(ratchets.reviewed_retirements(self.source, self.root, self.suite)[0], set())

    def test_block_outside_the_stock_file_does_not_qualify(self):
        outside = (ratchets.RetiredBlock('outside', 900, 901),)
        with patch.object(ratchets, '_run_suite_command', side_effect=self.command), \
                patch.object(ratchets, '_KEYGEN_RETIRED', outside):
            proved, report = ratchets.reviewed_retirements(self.source, self.root, self.suite)
        self.assertNotIn('parallel/test-crypto-keygen', proved)
        self.assertIn('retired block lies outside', report['parallel/test-crypto-keygen'])


if __name__ == '__main__':
    unittest.main()
