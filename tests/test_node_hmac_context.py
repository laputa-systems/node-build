import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class HmacContextTest(unittest.TestCase):
    def test_aliases_workers_and_webcrypto(self):
        binary = Path(os.environ.get("NODE_BUILD_TEST_BINARY", ROOT / "build/src/node-v26.14.0/out/Release/node"))
        if not binary.is_file():
            self.skipTest("native Node artifact is required")
        fixture = ROOT / "tests/fixtures/crypto/owned-hmac-context.cjs"
        env = os.environ.copy()
        env.pop("NODE_OPTIONS", None)
        scratch = ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            marker = Path(directory) / "services"
            env["GRAVIOLA_SHIM_MARKER"] = str(marker)
            actual = json.loads(subprocess.check_output([str(binary), str(fixture)], env=env, text=True, timeout=30))
            services = set(marker.read_text().splitlines())
            self.assertTrue({"hmac-md5", "hmac-sha1", "hmac-sha256", "hmac-sha384", "hmac-sha512"} <= services)
            reference = os.environ.get("NODE_REFERENCE")
            if reference:
                env.pop("GRAVIOLA_SHIM_MARKER")
                expected = json.loads(subprocess.check_output([reference, str(fixture), "--reference"],
                                                              env=env, text=True, timeout=30))
                self.assertEqual(actual, expected)

    def test_retired_and_invalid_errors_match_previous_product(self):
        binary = os.environ.get('NODE_BUILD_TEST_BINARY')
        previous = os.environ.get('NODE_FROZEN_REFERENCE')
        if not binary or not previous:
            self.skipTest('native candidate and previous product are required')
        fixture = ROOT / 'tests/fixtures/crypto/classic-hmac-boundary.cjs'
        env = os.environ.copy()
        env.pop('NODE_OPTIONS', None)
        results = [json.loads(subprocess.check_output([runtime, str(fixture)], text=True, timeout=30, env=env))
                   for runtime in (previous, binary)]
        self.assertEqual(results[0], results[1])

    def test_heap_snapshot_tracks_live_context(self):
        binary = os.environ.get("NODE_BUILD_TEST_BINARY")
        if not binary:
            self.skipTest("native candidate is required")
        fixture = ROOT / "tests/fixtures/crypto/hmac-memory.cjs"
        env = os.environ.copy()
        env.pop("NODE_OPTIONS", None)
        subprocess.run([binary, str(fixture)], env=env, check=True, timeout=30)
