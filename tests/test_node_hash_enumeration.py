import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class HashEnumerationTest(unittest.TestCase):
    def test_supported_aliases_and_workers(self):
        binary = Path(os.environ.get("NODE_BUILD_TEST_BINARY", ROOT / "build/src/node-v26.14.0/out/Release/node"))
        if not binary.is_file():
            self.skipTest("native Node artifact is required")
        fixture = ROOT / "tests/fixtures/crypto/owned-hash-enumeration.cjs"
        env = os.environ.copy()
        env.pop("NODE_OPTIONS", None)
        scratch = ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            marker = Path(directory) / "services"
            env["GRAVIOLA_SHIM_MARKER"] = str(marker)
            actual = json.loads(subprocess.check_output([str(binary), str(fixture)], env=env, text=True, timeout=30))
            services = set(marker.read_text().splitlines())
            self.assertTrue({"md5", "sha1", "sha256", "sha384", "sha512",
                             "sha3-256", "sha3-384", "sha3-512"} <= services)
            reference = os.environ.get("NODE_REFERENCE")
            if reference:
                env.pop("GRAVIOLA_SHIM_MARKER")
                expected = json.loads(subprocess.check_output([reference, str(fixture), "--reference"],
                                                              env=env, text=True, timeout=30))
                self.assertEqual(actual, expected)
