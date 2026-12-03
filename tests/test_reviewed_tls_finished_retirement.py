import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from buildsys import ratchets

ROOT = Path(__file__).resolve().parents[1]
NAME = "parallel/test-tls-finished"
STACK = """node:internal/tls/wrap:1190
      return ReflectApply(this._handle[name], this._handle, args);
             ^

Error: TLS finished messages are not supported
    at TLSSocket.socketMethodProxy [as getPeerFinished] (node:internal/tls/wrap:1190:14)
    at Server.<anonymous> (/source/test/parallel/test-tls-finished.js:49:16)
    at Server.<anonymous> (/source/test/common/index.js:512:15)
    at Server.wrapper (node:events:639:12)
    at Server.emit (node:events:514:20)
    at emitListeningNT (node:net:2486:10)
    at process.processTicksAndRejections (node:internal/process/task_queues:89:21) {
  code: 'ERR_CRYPTO_OPERATION_FAILED'
}

Node.js v26.14.0
"""
PROOF_OUTPUT = "reviewed-retirement:tls-finished\n"


def tap(stack=STACK):
    indented = "".join("    " + line + "\n" for line in stack.rstrip().splitlines())
    return (f"TAP version 13\n1..1\nnot ok 1 {NAME}\n  ---\n  duration_ms: 5.000\n"
            f"  severity: fail\n  exitcode: 1\n  stack: |-\n{indented}  ...\n")


class ReviewedTlsFinishedRetirementTest(unittest.TestCase):
    def setUp(self):
        scratch = ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(dir=scratch)
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "source"
        self.test_file = self.source / f"test/{NAME}.js"
        self.test_file.parent.mkdir(parents=True)
        shutil.copyfile(ROOT / "tests/fixtures/node-stock/test-tls-finished.js", self.test_file)
        self.binary = self.source / "out/Release/node"
        self.binary.parent.mkdir(parents=True)
        self.binary.write_bytes(b"test binary")
        self.proof = self.root / "tests/fixtures/crypto/reviewed-tls-finished.cjs"
        self.proof.parent.mkdir(parents=True)
        shutil.copyfile(ROOT / "tests/fixtures/crypto/reviewed-tls-finished.cjs", self.proof)
        self.suite = ratchets.SuiteResult({NAME}, tap(), "", self.binary,
                                          ratchets._sha256(self.binary))

    @staticmethod
    def command(command, _source, timeout):
        if command[-1].endswith("reviewed-tls-finished.cjs"):
            return subprocess.CompletedProcess(command, 0, PROOF_OUTPUT, "")
        return subprocess.CompletedProcess(command, 1, "", STACK)

    def test_qualifies_only_exact_inputs_and_failure(self):
        with patch.object(ratchets, "_run_suite_command", side_effect=self.command):
            self.assertEqual(ratchets.reviewed_retirements(self.source, self.root, self.suite)[0],
                             {NAME})
            self.test_file.write_text("changed")
            self.assertEqual(ratchets.reviewed_retirements(self.source, self.root, self.suite)[0],
                             set())
            shutil.copyfile(ROOT / "tests/fixtures/node-stock/test-tls-finished.js",
                            self.test_file)
            with patch.dict(os.environ, {"NODE_OPTIONS": "--require=untrusted.js"}):
                self.assertEqual(
                    ratchets.reviewed_retirements(self.source, self.root, self.suite)[0], set())
            variants = [
                tap(STACK.replace("TLS finished messages are not supported", "unrelated error")),
                tap(STACK + "\nError: unrelated\n"),
                tap().replace("exitcode: 1", "exitcode: -6"),
                tap().replace("severity: fail", "severity: timeout"),
                tap().replace("test-tls-finished.js:49:16", "test-tls-finished.js:50:16"),
                tap() + tap(),
            ]
            for output in variants:
                suite = ratchets.SuiteResult({NAME}, output, "", self.binary,
                                             self.suite.binary_sha256)
                self.assertEqual(ratchets.reviewed_retirements(
                    self.source, self.root, suite)[0], set())

    def test_requires_consistent_proxy_location_after_handle_reinitialization_change(self):
        updated = STACK.replace("wrap:1190", "wrap:1185")
        self.assertTrue(ratchets._tls_finished_tap_failure(tap(updated)))
        self.assertFalse(ratchets._tls_finished_tap_failure(tap(STACK.replace("wrap:1190", "wrap:1185", 1))))
        self.assertFalse(ratchets._tls_finished_tap_failure(tap(STACK.replace("wrap:1190", "wrap:1186"))))

    def test_rejects_marker_only_or_wrong_product_proof(self):
        with patch.object(ratchets, "_run_suite_command", side_effect=self.command):
            self.proof.write_text("console.log('reviewed-retirement:tls-finished');")
            self.assertEqual(ratchets.reviewed_retirements(
                self.source, self.root, self.suite)[0], set())

        shutil.copyfile(ROOT / "tests/fixtures/crypto/reviewed-tls-finished.cjs", self.proof)
        results = [
            subprocess.CompletedProcess([], 1, "", STACK),
            subprocess.CompletedProcess([], 0, "reviewed-retirement:other\n", ""),
            subprocess.TimeoutExpired("node", 30),
        ]
        for result in results:
            with self.subTest(result=result), patch.object(
                    ratchets, "_run_suite_command", side_effect=[results[0], result]):
                self.assertEqual(ratchets.reviewed_retirements(
                    self.source, self.root, self.suite)[0], set())

    def test_unrelated_retirement_remains_unresolved(self):
        other = "parallel/test-tls-session-reuse"
        suite = ratchets.SuiteResult({NAME, other}, tap(), "", self.binary,
                                     self.suite.binary_sha256)
        with patch.object(ratchets, "_run_suite_command", side_effect=self.command):
            self.assertEqual(ratchets.reviewed_retirements(
                self.source, self.root, suite)[0], {NAME})
            self.assertEqual(ratchets.compare_suite(suite.failures - {NAME}, {}), {other})
