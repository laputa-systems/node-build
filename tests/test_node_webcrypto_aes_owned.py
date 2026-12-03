import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class WebCryptoAesOwnedTest(unittest.TestCase):
    def test_webcrypto_aes_matches_stock_and_retired_baseline(self):
        binary = Path(os.environ.get("NODE_BUILD_TEST_BINARY", ROOT / "build/src/node-v26.14.0/out/Release/node"))
        reference = os.environ.get("NODE_REFERENCE")
        baseline = os.environ.get("NODE_CIPHER_BASELINE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and stock NODE_REFERENCE are required")
        fixture = ROOT / "tests/fixtures/crypto/webcrypto-aes-owned.cjs"
        env = os.environ.copy()
        env.pop("NODE_OPTIONS", None)
        def run(executable, mode):
            return json.loads(subprocess.check_output([str(executable), str(fixture), *mode],
                                                      env=env, text=True, timeout=30))
        scratch = ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            marker = Path(directory) / "services"
            env["GRAVIOLA_SHIM_MARKER"] = str(marker)
            actual = run(binary, [])
            services = set(marker.read_text().splitlines())
            self.assertTrue({"aes-128-cbc", "aes-192-cbc", "aes-256-cbc", "aes-128-gcm",
                             "aes-256-gcm"} <= services)
            env.pop("GRAVIOLA_SHIM_MARKER")
            self.assertEqual(actual, run(reference, []))
            actual_baseline = run(binary, ["--baseline"])
            self.assertEqual(actual_baseline["AES-GCM:192:12:128"][0], "OperationError")
            self.assertEqual(actual_baseline["AES-GCM:192:12:128"][2], "ERR_OSSL_EVP_UNSUPPORTED")
            if baseline:
                self.assertEqual(actual_baseline, run(baseline, ["--baseline"]))
        internal_fixture = ROOT / "tests/fixtures/crypto/webcrypto-aes-internal.cjs"
        actual = json.loads(subprocess.check_output([str(binary), "--expose-internals", "--no-warnings",
                                                     str(internal_fixture)], env=env, text=True, timeout=30))
        script = (
            'const c=require("internal/test/binding").internalBinding("crypto");'
            'console.log(JSON.stringify(Object.fromEntries(Object.entries(c).filter(([k])=>'
            'k.startsWith("kKeyVariantAES_")))));'
        )
        expected = json.loads(subprocess.check_output([reference, "--expose-internals", "--no-warnings",
                                                       "-e", script], env=env, text=True, timeout=30))
        self.assertEqual(actual, expected)
