import os
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class SpkacRetirementTest(unittest.TestCase):
    def test_native_binding_and_public_methods_refuse_spkac(self):
        binary = Path(os.environ.get("NODE_BUILD_TEST_BINARY", ROOT / "build/src/node-v26.14.0/out/Release/node"))
        if not binary.is_file():
            self.skipTest("native Node artifact not built")
        script = """
const assert = require('node:assert/strict');
const {Certificate} = require('node:crypto');
const crypto = require('internal/test/binding').internalBinding('crypto');
for (const [binding, method] of [
  ['certVerifySpkac', 'verifySpkac'],
  ['certExportPublicKey', 'exportPublicKey'],
  ['certExportChallenge', 'exportChallenge'],
]) {
  for (const fn of [crypto[binding], Certificate[method], new Certificate()[method]]) {
    assert.throws(() => fn(Buffer.alloc(0)), {code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION'});
  }
}
"""
        subprocess.run([binary, "--expose-internals", "-e", script], check=True, timeout=15)
