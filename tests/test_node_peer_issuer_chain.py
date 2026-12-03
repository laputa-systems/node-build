import json
import os
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tests/fixtures/tls/node-peer-issuer-chain.js"
FIXTURES = ROOT / "tests/fixtures/tls/crl"


class PeerIssuerChainTest(unittest.TestCase):
    def test_peer_and_store_issuers_are_completed_for_both_roles(self):
        binary = Path(os.environ.get("NODE_BUILD_TEST_BINARY", ROOT / "build/src/node-v26.14.0/out/Release/node"))
        if not binary.is_file():
            self.skipTest("native Node artifact not built")
        expected_names = {
            "peer-and-root": ["localhost", "CRL Test Intermediate", "CRL Test CA", "self"],
            "strict": ["localhost", "CRL Test Intermediate", "CRL Test CA", "self"],
            "all-from-store": ["localhost", "CRL Test Intermediate", "CRL Test CA", "self"],
            "partial": ["localhost", "CRL Test Intermediate"],
            "wrong-key-id": ["localhost"],
            "wrong-key-usage": ["localhost", "CRL Test Intermediate", "CRL Test CA", "self"],
            "peer-wrong-usage": ["localhost"],
            "no-authority-key-id": ["localhost", "CRL Test Intermediate", "CRL Test CA", "self"],
            "matching-key-id": ["localhost", "CRL Test Intermediate", "CRL Test CA", "self"],
            "validity-valid": ["localhost", "CRL Test Intermediate", "Jan  1 00:00:00 2295 GMT", "CRL Test CA", "self"],
            "validity-expired": ["localhost", "CRL Test Intermediate", "Jan  1 00:00:00 2011 GMT", "CRL Test CA", "self"],
            "unknown": ["localhost"],
            "direct": ["localhost"],
            "self-signed": ["localhost", "self"],
            "sha3-self-signed": ["localhost", "self"],
            "unsupported-self-signed": ["localhost", "self"],
            "malformed-unrelated": ["localhost", "CRL Test Intermediate", "CRL Test CA", "self"],
            "malformed-authority": ["localhost"],
            "add-root-after-handshake": ["localhost", "CRL Test Intermediate", "CRL Test CA", "self"],
        }
        expected = [[name, role, False, chain] for role in ("server", "client")
                    for name, chain in expected_names.items()]
        runtimes = [binary]
        if reference := os.environ.get("NODE_REFERENCE"):
            runtimes.insert(0, Path(reference))
        for runtime in runtimes:
            with self.subTest(runtime=str(runtime)):
                result = subprocess.run([str(runtime), str(SCRIPT), str(FIXTURES)],
                                        check=True, capture_output=True, text=True, timeout=30)
                self.assertEqual([json.loads(line) for line in result.stdout.splitlines()], expected)


if __name__ == "__main__":
    unittest.main()
