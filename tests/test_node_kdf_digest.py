import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class KdfDigestTest(unittest.TestCase):
    def test_aliases_workers_and_webcrypto(self):
        binary = Path(os.environ.get("NODE_BUILD_TEST_BINARY", ROOT / "build/src/node-v26.14.0/out/Release/node"))
        if not binary.is_file():
            self.skipTest("native Node artifact is required")
        fixture = ROOT / "tests/fixtures/crypto/owned-kdf-digest.cjs"
        env = os.environ.copy()
        env.pop("NODE_OPTIONS", None)
        scratch = ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            marker = Path(directory) / "services"
            env["GRAVIOLA_SHIM_MARKER"] = str(marker)
            actual = json.loads(subprocess.check_output([str(binary), str(fixture)], env=env, text=True, timeout=60))
            services = set(marker.read_text().splitlines())
            self.assertTrue({f"{kdf}-{digest}" for kdf in ("pbkdf2", "hkdf")
                             for digest in ("sha1", "sha256", "sha384", "sha512")} <= services)
            reference = os.environ.get("NODE_REFERENCE")
            if reference:
                env.pop("GRAVIOLA_SHIM_MARKER")
                expected = json.loads(subprocess.check_output([reference, str(fixture), "--reference"],
                                                              env=env, text=True, timeout=60))
                self.assertEqual(actual, expected)

    def test_dss1_does_not_change_generic_hash_or_hmac(self):
        binary = os.environ.get("NODE_BUILD_TEST_BINARY")
        baseline = os.environ.get("NODE_BUILD_BASELINE_BINARY")
        if not binary or not baseline:
            self.skipTest("candidate and baseline native Node binaries are required")
        fixture = ROOT / "tests/fixtures/crypto/kdf-dss1-generic.cjs"
        env = os.environ.copy()
        env.pop("NODE_OPTIONS", None)
        outputs = [subprocess.check_output([runtime, str(fixture)], text=True, timeout=15, env=env)
                   for runtime in (baseline, binary)]
        self.assertEqual(outputs[0], outputs[1])
