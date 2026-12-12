import base64
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))
from buildsys import rustls_adapter
from tests.test_node_x509_native import tlv

RSA_ENCRYPTION = bytes.fromhex("300d06092a864886f70d0101010500")


def pkcs8_der(pkcs1_pem: bytes) -> bytes:
    lines = pkcs1_pem.strip().splitlines()
    if lines[0] != b"-----BEGIN RSA PRIVATE KEY-----" or lines[-1] != b"-----END RSA PRIVATE KEY-----":
        raise ValueError("expected a PEM PKCS#1 RSA private key")
    pkcs1 = base64.b64decode(b"".join(lines[1:-1]), validate=True)
    return tlv(0x30, tlv(0x02, b"\x00") + RSA_ENCRYPTION + tlv(0x04, pkcs1))


class RsaV1IdentityTest(unittest.TestCase):
    def test_local_identity_key_matching(self):
        reason = rustls_adapter.unavailable_reason(REPO_ROOT)
        if reason is not None:
            self.skipTest(reason)
        headers = rustls_adapter.header_dir(REPO_ROOT)
        libraries = rustls_adapter.host_libraries()
        assert headers is not None and libraries is not None
        fixtures = REPO_ROOT / "tests/fixtures/tls"
        cert = fixtures / "rsa-v1-cert.pem"
        key = fixtures / "rsa-v1-key.pem"
        wrong = fixtures / "rsa-v1-other-key.pem"
        scratch = REPO_ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as temp:
            der = Path(temp) / "key.der"
            binary = Path(temp) / "identity"
            der.write_bytes(pkcs8_der(key.read_bytes()))
            subprocess.run([
                "clang++", "-std=c++20", "-O1", "-Wall", "-Wextra", "-Werror",
                "-fno-exceptions", "-fno-rtti", "-pthread", "-I", str(REPO_ROOT / "tls"),
                "-I", str(headers), *(str(REPO_ROOT / "tls" / name) for name in
                                    ("rustls_client.cc", "rustls_identity.cc", "rustls_server.cc", "trust_store.cc")),
                str(REPO_ROOT / "tests/tls/rsa_v1_identity.cc"),
                str(rustls_adapter.archive_path(REPO_ROOT)), *libraries, "-o", str(binary),
            ], check=True, timeout=300)
            subprocess.run([str(binary), str(cert), str(key), str(der), str(wrong)],
                           cwd=REPO_ROOT, check=True, timeout=30)

    def test_peer_certificate_verdict_and_handshake_signature(self):
        reason = rustls_adapter.unavailable_reason(REPO_ROOT)
        if reason is not None:
            self.skipTest(reason)
        binary = rustls_adapter.build_loopback(REPO_ROOT)
        fixtures = REPO_ROOT / "tests/fixtures/tls"
        for version in ("12", "13"):
            for verify, key, expected in (
                ("record", "rsa-v1-key.pem", "complete"),
                ("enforce", "rsa-v1-key.pem", "failed"),
                ("record", "rsa-v1-other-key.pem", "failed"),
            ):
                with self.subTest(version=version, verify=verify, key=key):
                    report = rustls_adapter.run_loopback(
                        binary, ca=fixtures / "ca.pem", cert=fixtures / "rsa-v1-cert.pem",
                        key=fixtures / key, server_name="localhost", versions=version, verify=verify,
                    )
                    self.assertEqual(report["client.handshake"], expected, report)
                    if expected == "complete":
                        self.assertNotEqual(report["client.verdict_chain"], "ok", report)
                        self.assertNotEqual(report["client.verdict_name"], "ok", report)
                        self.assertEqual(report["client.peer_chain"], "match", report)
                    elif verify == "record":
                        self.assertEqual(report["client.error_code"], "7127", report)
                        self.assertEqual(report["client.received"], "0", report)
                    else:
                        self.assertNotEqual(report["client.error_code"], "0", report)
                        self.assertEqual(report["client.received"], "0", report)

    def test_pkcs8_wrapper_matches_stock_export(self):
        reference = os.environ.get("NODE_REFERENCE")
        if not reference:
            self.skipTest("NODE_REFERENCE is not set")
        key = REPO_ROOT / "tests/fixtures/tls/rsa-v1-key.pem"
        script = ("const crypto = require('node:crypto'), fs = require('node:fs'); "
                  "process.stdout.write(crypto.createPrivateKey(fs.readFileSync(process.argv[1]))"
                  ".export({type: 'pkcs8', format: 'der'}).toString('hex'));")
        stock = subprocess.run([reference, "-e", script, str(key)], capture_output=True, text=True,
                               check=True, timeout=30)
        self.assertEqual(bytes.fromhex(stock.stdout), pkcs8_der(key.read_bytes()))

    def test_reference_node_accepts_matching_identity(self):
        reference = os.environ.get("NODE_REFERENCE")
        if not reference:
            self.skipTest("NODE_REFERENCE is not set")
        fixtures = REPO_ROOT / "tests/fixtures/tls"
        subprocess.run([reference, str(fixtures / "node-rsa-v1-identity.cjs"),
                        *(str(fixtures / name) for name in
                          ("rsa-v1-cert.pem", "rsa-v1-key.pem", "rsa-v1-other-key.pem"))],
                       check=True, timeout=30)
