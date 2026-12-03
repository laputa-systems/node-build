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

    def test_exponent_bit_patterns_match_stock_signatures(self):
        binary = Path(os.environ.get("NODE_BUILD_TEST_BINARY", ROOT / "build/src/node-v26.14.0/out/Release/node"))
        reference = os.environ.get("NODE_REFERENCE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        fixture = ROOT / "tests/fixtures/crypto/rsa-exponent-window.cjs"
        for node in (reference, str(binary)):
            result = subprocess.run([node, str(fixture)], capture_output=True, text=True, check=True, timeout=30)
            self.assertEqual(result.stdout, "verified 24 exponent vectors\n")

    def test_tls_accepts_wide_exponents_within_stock_public_operation_bounds(self):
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
                self.assertIn("CLIENT_ACCEPT true", result.stdout)
                self.assertIn("SERVER_SECURE", result.stderr)
            services = marker.read_text().splitlines()
            self.assertIn("rsa-key", services)
            self.assertGreaterEqual(services.count("x509:verify-rsa"), 4)
        env["TLS_SERVER_NODE"] = str(binary)
        result = subprocess.run([reference, str(fixture)], capture_output=True, text=True,
                                check=True, env=env, timeout=30)
        self.assertIn("CLIENT_ACCEPT true", result.stdout)
        self.assertIn("SERVER_SECURE", result.stderr)
        for setting, error in (("TLS_UNTRUSTED", "DEPTH_ZERO_SELF_SIGNED_CERT"),
                               ("TLS_WRONG_HOST", "ERR_TLS_CERT_ALTNAME_INVALID")):
            test_env = env | {"TLS_SERVER_NODE": reference, setting: "1"}
            result = subprocess.run([str(binary), str(fixture)], capture_output=True, text=True,
                                    check=True, env=test_env, timeout=30)
            self.assertIn(error, result.stdout)
            self.assertNotIn("CLIENT_ACCEPT", result.stdout)
        for label in ("wide", "3074-64"):
            for sigalgs in ("rsa_pkcs1_sha256", "rsa_pkcs1_sha384", "rsa_pkcs1_sha512",
                            "rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384", "rsa_pss_rsae_sha512"):
                for client, server in ((reference, str(binary)), (str(binary), reference)):
                    test_env = env | {"TLS_SERVER_NODE": server, "TLS_VERSION": "TLSv1.2", "TLS_SIGALGS": sigalgs}
                    if label != "wide":
                        test_env.update({"TLS_IDENTITY": label, "TLS_SKIP_X509": "1"})
                    result = subprocess.run([client, str(fixture)], capture_output=True, text=True,
                                            check=True, env=test_env, timeout=30)
                    self.assertIn("CLIENT_ACCEPT true", result.stdout)
                    self.assertIn("SERVER_SECURE", result.stderr)
        for client, server in ((reference, str(binary)), (str(binary), reference)):
            test_env = env | {"TLS_IDENTITY": "chain", "TLS_SERVER_NODE": server,
                              "TLS_SKIP_X509": "1"}
            result = subprocess.run([client, str(fixture)], capture_output=True, text=True,
                                    check=True, env=test_env, timeout=30)
            self.assertIn("CLIENT_ACCEPT true", result.stdout)
            self.assertIn("SERVER_SECURE", result.stderr)
        for label in ("2048-full", "3072-65", "3074-64", "3074-65"):
            for client, server in ((reference, str(binary)), (str(binary), reference)):
                test_env = env | {"TLS_IDENTITY": label, "TLS_SERVER_NODE": server,
                                  "TLS_SKIP_X509": "1"}
                result = subprocess.run([client, str(fixture)], capture_output=True, text=True,
                                        check=True, env=test_env, timeout=30)
                if label == "3074-65":
                    if client == reference:
                        self.assertIn("ERR_SSL_BAD_E_VALUE", result.stdout)
                    else:
                        self.assertIn("BadSignature", result.stdout)
                    self.assertNotIn("CLIENT_ACCEPT", result.stdout)
                else:
                    self.assertIn("CLIENT_ACCEPT true", result.stdout)
                    self.assertIn("SERVER_SECURE", result.stderr)
