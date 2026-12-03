import os
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class CertificateCompressionTest(unittest.TestCase):
    def test_certificate_size_boundary(self):
        binary = Path(os.environ.get("NODE_BUILD_TEST_BINARY", ROOT / "build/src/node-v26.14.0/out/Release/node"))
        reference = os.environ.get("NODE_REFERENCE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        fixture = ROOT / "tests/fixtures/tls/node-cert-compression-boundary.cjs"
        for server in (reference, str(binary)):
            with self.subTest(server=server):
                subprocess.run([server, str(fixture), str(ROOT / "tests/fixtures"), reference, str(binary)],
                               check=True, timeout=90)

    def test_wire_interoperability(self):
        binary = Path(os.environ.get("NODE_BUILD_TEST_BINARY", ROOT / "build/src/node-v26.14.0/out/Release/node"))
        reference = os.environ.get("NODE_REFERENCE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        fixture = ROOT / "tests/fixtures/tls/node-cert-compression.cjs"
        for server in (reference, str(binary)):
            with self.subTest(server=server):
                subprocess.run([server, str(fixture), str(ROOT / "tests/fixtures"), reference, str(binary)],
                               check=True, timeout=90)
