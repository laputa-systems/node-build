import os
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class KmacRetirementTest(unittest.TestCase):
    def test_public_errors_and_retained_macs(self):
        binary = Path(os.environ.get('NODE_BUILD_TEST_BINARY', ROOT / 'build/src/node-v26.14.0/out/Release/node'))
        if not binary.is_file():
            self.skipTest('native Node artifact is required')
        env = os.environ.copy()
        env.pop('NODE_OPTIONS', None)
        subprocess.run([str(binary), str(ROOT / 'tests/fixtures/crypto/retired-kmac-job.cjs')],
                       env=env, check=True, timeout=30)

    def test_native_job_is_not_registered(self):
        binary = Path(os.environ.get('NODE_BUILD_TEST_BINARY', ROOT / 'build/src/node-v26.14.0/out/Release/node'))
        if not binary.is_file():
            self.skipTest('native Node artifact is required')
        env = os.environ.copy()
        env.pop('NODE_OPTIONS', None)
        script = ("const assert = require('node:assert/strict'); "
                  "const { internalBinding } = require('internal/test/binding'); "
                  "assert.equal(internalBinding('crypto').KmacJob, undefined);")
        subprocess.run([str(binary), '--expose-internals', '--no-warnings', '-e', script],
                       env=env, check=True, timeout=30)
