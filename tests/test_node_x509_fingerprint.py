import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class X509FingerprintTest(unittest.TestCase):
    def test_owned_and_legacy_fingerprints_match_stock_der(self):
        binary = os.environ.get("NODE_BUILD_TEST_BINARY")
        reference = os.environ.get("NODE_REFERENCE")
        if not binary or not reference:
            self.skipTest("native Node and pinned reference are required")
        scratch = ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        env = os.environ.copy()
        env.pop("NODE_OPTIONS", None)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            marker = Path(directory) / "services"
            env["GRAVIOLA_SHIM_MARKER"] = str(marker)
            fixture = ROOT / "tests/fixtures/x509/fingerprints.cjs"
            actual = json.loads(subprocess.check_output([binary, str(fixture)], env=env, text=True, timeout=30))
            # Six standalone certificates each read three fields; at least one
            # legacy-object fallback must also use the raw-DER path.
            self.assertGreaterEqual(marker.read_text().splitlines().count("x509:fingerprint-raw"), 21)
            env.pop("GRAVIOLA_SHIM_MARKER")
            expected = json.loads(subprocess.check_output([reference, str(fixture)], env=env, text=True, timeout=30))
            self.assertEqual(actual, expected)
