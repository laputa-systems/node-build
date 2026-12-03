import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class NodeRsaWideExponentNativeTest(unittest.TestCase):
    def test_wide_modulus_full_width_exponent_matches_reference(self):
        node = os.environ.get("NODE_BUILD_TEST_BINARY")
        reference = os.environ.get("NODE_REFERENCE")
        if not node or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        fixture = ROOT / "tests/fixtures/crypto/rsa-wide-full-exponent.cjs"
        outputs = [subprocess.run([binary, str(fixture)], capture_output=True, text=True,
                                  check=True, timeout=60).stdout for binary in (reference, node)]
        self.assertEqual(outputs[0], outputs[1])

    def test_public_exponent_operation_boundary(self):
        node = os.environ.get("NODE_BUILD_TEST_BINARY")
        reference = os.environ.get("NODE_REFERENCE")
        if not node or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        fixture = ROOT / "tests/fixtures/crypto/rsa-exponent-operation-boundary.cjs"
        for binary in (reference, node):
            result = subprocess.run([binary, str(fixture)], capture_output=True, text=True,
                                    check=True, timeout=120)
            self.assertEqual(result.stdout, "public exponent boundary passed\n")

    def test_large_public_exponent_operation_limit_matches_reference(self):
        node = os.environ.get("NODE_BUILD_TEST_BINARY")
        reference = os.environ.get("NODE_REFERENCE")
        if not node or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        fixture = ROOT / "tests/fixtures/crypto/rsa-wide-65bit-guard.cjs"
        outputs = [subprocess.run([binary, str(fixture)], capture_output=True, text=True,
                                  check=True, timeout=300).stdout for binary in (reference, node)]
        self.assertEqual(outputs[0], outputs[1])

    def test_8192_bit_unbalanced_factor_matches_reference(self):
        node = os.environ.get("NODE_BUILD_TEST_BINARY")
        reference = os.environ.get("NODE_REFERENCE")
        if not node or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        fixture = ROOT / "tests/fixtures/crypto/rsa8192-unbalanced.cjs"
        outputs = [subprocess.run([binary, str(fixture)], capture_output=True, text=True,
                                  check=True, timeout=300).stdout for binary in (reference, node)]
        self.assertEqual(outputs[0], outputs[1])

    def test_wide_modulus_and_exponent_match_reference(self):
        node = os.environ.get("NODE_BUILD_TEST_BINARY")
        reference = os.environ.get("NODE_REFERENCE")
        if not node or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        fixture = ROOT / "tests/fixtures/crypto/rsa-wide-8256-exponent.cjs"
        outputs = [subprocess.run([binary, str(fixture)], capture_output=True, text=True,
                                  check=True, timeout=300).stdout for binary in (reference, node)]
        self.assertEqual(outputs[0], outputs[1])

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

    def test_tls_keeps_strict_wide_exponent_boundary(self):
        binary = Path(os.environ.get("NODE_BUILD_TEST_BINARY", ROOT / "build/src/node-v26.14.0/out/Release/node"))
        reference = os.environ.get("NODE_REFERENCE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        fixture = ROOT / "tests/fixtures/crypto/rsa-wide-exponent-tls.cjs"
        env = os.environ.copy()
        env.pop("NODE_OPTIONS", None)
        env.pop("GRAVIOLA_SHIM_MARKER", None)
        env["TLS_SERVER_NODE"] = reference
        result = subprocess.run([reference, str(fixture)], capture_output=True, text=True,
                                check=True, env=env, timeout=30)
        self.assertIn("CLIENT_ACCEPT true", result.stdout)
        self.assertIn("SERVER_SECURE", result.stderr)
        scratch = ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            marker = Path(directory) / "services"
            for insecure in (False, True):
                test_env = env | {"GRAVIOLA_SHIM_MARKER": str(marker)}
                if insecure:
                    test_env["TLS_INSECURE"] = "1"
                result = subprocess.run([str(binary), str(fixture)], capture_output=True, text=True,
                                        check=True, env=test_env, timeout=30)
                self.assertIn("invalid peer certificate: BadSignature", result.stdout)
                self.assertNotIn("CLIENT_ACCEPT", result.stdout)
            services = marker.read_text().splitlines()
            self.assertIn("rsa-key", services)
            self.assertGreaterEqual(services.count("x509:verify-rsa"), 4)
        env["TLS_SERVER_NODE"] = str(binary)
        result = subprocess.run([reference, str(fixture)], capture_output=True, text=True,
                                check=True, env=env, timeout=30)
        self.assertIn("CLIENT_REJECT ECONNRESET", result.stdout)
        self.assertIn("SERVER_ERROR", result.stderr)
