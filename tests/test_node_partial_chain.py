import os
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class PartialChainTest(unittest.TestCase):
    def test_context_trust_in_both_tls_roles(self):
        node = os.environ.get("NODE_BUILD_TEST_BINARY")
        reference = os.environ.get("NODE_REFERENCE")
        fixtures = os.environ.get("NODE_TLS_KEY_FIXTURES")
        if not node or not reference or not fixtures:
            self.skipTest("native Node, reference and upstream fixture directory are required")
        fixture = ROOT / "tests/fixtures/tls/partial-chain-roles.cjs"
        env = os.environ.copy()
        env.pop("NODE_OPTIONS", None)
        for binary in (reference, node):
            result = subprocess.run([binary, str(fixture)], capture_output=True, text=True,
                                    env=env, check=True, timeout=90)
            self.assertEqual(result.stdout, "partial chain roles passed\n")
