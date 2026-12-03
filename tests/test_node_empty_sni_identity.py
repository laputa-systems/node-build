import os
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class EmptySniIdentityTest(unittest.TestCase):
    def test_upstream_empty_sni_and_tls_identity_controls(self):
        node = Path(os.environ.get("NODE_BUILD_TEST_BINARY", ROOT / "build/src/node-v26.14.0/out/Release/node"))
        reference = os.environ.get("NODE_REFERENCE")
        source = Path(os.environ.get("NODE_SOURCE", ROOT / "build/src/node-v26.14.0"))
        upstream = source / "test/parallel/test-tls-empty-sni-context.js"
        if not node.is_file() or not reference or not upstream.is_file():
            self.skipTest("native Node, stock reference and pinned Node source are required")
        env = os.environ.copy()
        env.pop("NODE_OPTIONS", None)
        controls = ROOT / "tests/fixtures/tls/empty-sni-identity.cjs"
        for binary, mode in ((reference, "stock"), (str(node), "product")):
            with self.subTest(binary=binary):
                subprocess.run([binary, str(upstream)], env=env, check=True, timeout=30)
                result = subprocess.run([binary, str(controls), mode], env=env, check=True,
                                        capture_output=True, text=True, timeout=30)
                self.assertEqual(result.stdout, "empty SNI identity controls passed\n")
