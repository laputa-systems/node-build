import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))
from buildsys import rustls_adapter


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
            subprocess.run(["openssl", "pkcs8", "-topk8", "-nocrypt", "-in", str(key),
                            "-outform", "DER", "-out", str(der)], check=True, timeout=30)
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

    def test_reference_node_accepts_matching_identity(self):
        reference = os.environ.get("NODE_REFERENCE")
        if not reference:
            self.skipTest("NODE_REFERENCE is not set")
        fixtures = REPO_ROOT / "tests/fixtures/tls"
        subprocess.run([reference, str(fixtures / "node-rsa-v1-identity.cjs"),
                        *(str(fixtures / name) for name in
                          ("rsa-v1-cert.pem", "rsa-v1-key.pem", "rsa-v1-other-key.pem"))],
                       check=True, timeout=30)
