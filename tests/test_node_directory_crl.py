import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from tests.test_node_default_file_crl import FIXTURES, ROOT


class DirectoryCrlTest(unittest.TestCase):
    def test_directory_crls_follow_store_lifetime_in_both_roles(self):
        binary = Path(os.environ.get("NODE_BUILD_TEST_BINARY", ROOT / "build/src/node-v26.14.0/out/Release/node"))
        if not binary.is_file():
            self.skipTest("native Node artifact not built")
        scratch = ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        for role in ("client", "server"):
            with self.subTest(role=role), tempfile.TemporaryDirectory(dir=scratch) as directory:
                env = {**os.environ, "SSL_CERT_FILE": str(FIXTURES / "ca.pem"), "SSL_CERT_DIR": directory}
                env.pop("NODE_OPTIONS", None)
                result = subprocess.run(
                    [binary, "--use-openssl-ca", FIXTURES.parent / "node-crl-directory-cache.js", FIXTURES, directory, role],
                    env=env, check=True, timeout=20, capture_output=True, text=True,
                )
                self.assertEqual(result.stdout.splitlines(), ["ok", "ok", "ok", "CERT_REVOKED"])
