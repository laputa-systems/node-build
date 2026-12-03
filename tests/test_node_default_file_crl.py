import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests/fixtures/tls/crl"
SCRIPT = FIXTURES.parent / "node-crl-reference.js"


class DefaultFileCrlTest(unittest.TestCase):
    def test_default_file_crls_are_enabled_by_explicit_crls(self):
        binary = Path(os.environ.get("NODE_BUILD_TEST_BINARY", ROOT / "build/src/node-v26.14.0/out/Release/node"))
        if not binary.is_file():
            self.skipTest("native Node artifact not built")
        scratch = ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            bundle = Path(directory) / "bundle.pem"
            replacement = Path(directory) / "replacement.pem"
            replacement.write_bytes((FIXTURES / "ca.pem").read_bytes() + (FIXTURES / "clean-later.pem").read_bytes())
            for mode in ("server-default-ca", "client-default-ca"):
                for name, explicit_crl, rotate_file, expected in (
                    ("revoked", None, False, "ok"),
                    ("revoked", "earlier.pem", False, "CERT_REVOKED"),
                    ("revoked", "revoked-crl.pem", False, "CERT_REVOKED"),
                    ("good", "earlier.pem", False, "ok"),
                    ("revoked", "earlier.pem", True, "CERT_REVOKED"),
                ):
                    with self.subTest(mode=mode, name=name, crl=explicit_crl, rotate=rotate_file):
                        bundle.write_bytes((FIXTURES / "ca.pem").read_bytes() +
                                           (FIXTURES / "revoked-crl.pem").read_bytes())
                        env = {**os.environ, "SSL_CERT_FILE": str(bundle), "SSL_CERT_DIR": ""}
                        env.pop("NODE_OPTIONS", None)
                        env.pop("NODE_CRL_SNAPSHOT_REPLACEMENT", None)
                        if rotate_file:
                            env["NODE_CRL_SNAPSHOT_REPLACEMENT"] = str(replacement)
                        args = [str(binary), "--use-openssl-ca", str(SCRIPT), str(FIXTURES), mode, name]
                        if explicit_crl:
                            args.append(str(FIXTURES / explicit_crl))
                        result = subprocess.run(args, env=env, check=True, capture_output=True, text=True, timeout=15)
                        self.assertEqual(result.stdout.strip(), expected)


if __name__ == "__main__":
    unittest.main()
