import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class NodeRsaWideExponentNativeTest(unittest.TestCase):
    def test_import_metadata_and_cross_provider_operations(self):
        binary = Path(os.environ.get("NODE_BUILD_TEST_BINARY", ROOT / "build/src/node-v26.14.0/out/Release/node"))
        reference = os.environ.get("NODE_REFERENCE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        fixture = ROOT / "tests/fixtures/crypto/rsa-wide-exponents.cjs"
        env = os.environ.copy()
        env.pop("NODE_OPTIONS", None)
        env.pop("GRAVIOLA_SHIM_MARKER", None)
        scratch = ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            marker = Path(directory) / "services"
            for producer, verifier in ((reference, str(binary)), (str(binary), reference)):
                data = subprocess.run([producer, str(fixture), "produce"], capture_output=True, text=True,
                                      check=True, env=env, timeout=120).stdout
                test_env = env | {"GRAVIOLA_SHIM_MARKER": str(marker)}
                result = subprocess.run([verifier, str(fixture), "verify"], input=data, capture_output=True,
                                        text=True, check=True, env=test_env, timeout=120)
                self.assertEqual(result.stdout, "wide exponent interoperability passed\n")
            self.assertTrue({"rsa-key", "rsa-signature", "rsa-oaep"}.issubset(set(marker.read_text().splitlines())))
            invalid = """const c=require('crypto'),assert=require('assert'),k=require('./tests/fixtures/crypto/rsa-wide-exponents.json')[0];
for(const e of ['AQ','Ag',k.n]) assert.throws(()=>c.createPublicKey({key:{kty:'RSA',n:k.n,e},format:'jwk'}));
const bad={...k,dp:k.dq};assert.throws(()=>c.createPrivateKey({key:bad,format:'jwk'}));
const wrongExponent={...k,e:'AQAAAAM'};assert.throws(()=>c.createPrivateKey({key:wrongExponent,format:'jwk'}));
"""
            subprocess.run([str(binary), "-e", invalid], cwd=ROOT, env=env, check=True, timeout=30)
