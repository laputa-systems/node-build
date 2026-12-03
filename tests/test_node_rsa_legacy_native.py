import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class NodeRsaLegacyNativeTest(unittest.TestCase):
    def test_legacy_import_interoperability_and_tls_floor(self):
        node = Path(os.environ.get("NODE_BUILD_TEST_BINARY", ROOT / "build/src/node-v26.14.0/out/Release/node"))
        reference = os.environ.get("NODE_REFERENCE")
        if not node.is_file() or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        fixture = ROOT / "tests/fixtures/crypto/rsa-legacy-import.cjs"
        tls_fixture = ROOT / "tests/fixtures/crypto/rsa-legacy-tls.cjs"
        env = os.environ.copy()
        env.pop("NODE_OPTIONS", None)
        env.pop("GRAVIOLA_SHIM_MARKER", None)
        scratch = ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            marker = Path(directory) / "services"
            for producer, verifier in ((reference, str(node)), (str(node), reference)):
                result = subprocess.run([producer, str(fixture), "produce"], capture_output=True,
                                        text=True, check=True, env=env, timeout=120)
                verify_env = env | {"GRAVIOLA_SHIM_MARKER": str(marker)}
                verified = subprocess.run([verifier, str(fixture), "verify"], input=result.stdout,
                                          capture_output=True, text=True, check=True, env=verify_env, timeout=120)
                self.assertEqual(verified.stdout, "legacy RSA interoperability passed\n")
            self.assertTrue({"rsa-key", "rsa-signature", "rsa-oaep"}.issubset(
                set(marker.read_text().splitlines())))
            invalid = """const c = require('crypto');
for (const [n, e] of [['Aw', 'Aw'], ['Aw', 'BQ'], ['DQ', 'AQ'], ['DQ', 'Ag']]) {
  require('assert').throws(() => c.createPublicKey({key:{kty:'RSA', n, e},format:'jwk'}));
}
"""
            subprocess.run([str(node), "-e", invalid], check=True, env=env, timeout=30)
            for binary in (reference, str(node)):
                result = subprocess.run([binary, str(tls_fixture)], capture_output=True, text=True,
                                        check=True, env=env, timeout=30)
                self.assertEqual(result.stdout, "legacy TLS key rejected\n")
