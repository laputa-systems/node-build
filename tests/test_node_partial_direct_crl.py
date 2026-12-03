import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class PartialDirectCrlTest(unittest.TestCase):
    def test_issuer_backed_revocation_in_both_roles(self):
        node = os.environ.get("NODE_BUILD_TEST_BINARY")
        reference = os.environ.get("NODE_REFERENCE")
        if not node or not reference:
            self.skipTest("native Node and pinned stock reference are required")
        fixture = ROOT / "tests/fixtures/tls/partial-direct-crl.cjs"
        env = os.environ.copy()
        env.pop("NODE_OPTIONS", None)
        env.pop("PARTIAL_CRL_DIRECTORY", None)
        for binary in (reference, node):
            args = [binary, str(fixture), *(["--stock"] if binary == reference else [])]
            result = subprocess.run(args, capture_output=True, text=True,
                                    env=env, check=True, timeout=120)
            self.assertEqual(result.stdout, "partial direct CRLs passed\n")

    def test_directory_crl_checks_direct_leaf_in_both_roles(self):
        node = os.environ.get("NODE_BUILD_TEST_BINARY")
        reference = os.environ.get("NODE_REFERENCE")
        if not node or not reference:
            self.skipTest("native Node and pinned stock reference are required")
        fixture = ROOT / "tests/fixtures/tls/partial-direct-crl.cjs"
        crls = ROOT / "tests/fixtures/tls/crl"
        scratch = ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as tmp:
            directory = Path(tmp)
            (directory / "6b8544ea.r0").write_bytes((crls / "revoked-crl.pem").read_bytes())
            for name in ("good", "revoked"):
                env = {**os.environ, "SSL_CERT_DIR": str(directory),
                       "SSL_CERT_FILE": str(crls / f"{name}.pem"), "PARTIAL_CRL_DIRECTORY": name}
                env.pop("NODE_OPTIONS", None)
                for binary in (reference, node):
                    result = subprocess.run([binary, "--use-openssl-ca", str(fixture)],
                                            capture_output=True, text=True, env=env, check=True, timeout=120)
                    self.assertEqual(result.stdout, "partial direct CRLs passed\n")
