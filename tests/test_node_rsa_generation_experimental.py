import os
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


class NodeRsaOwnedNativeTest(unittest.TestCase):
    def test_raw_rsa_width_and_errors_match_reference(self):
        binary = os.environ.get("NODE_BUILD_TEST_BINARY")
        reference = os.environ.get("NODE_REFERENCE")
        if not binary or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        fixture = REPO_ROOT / "tests/fixtures/crypto/rsa-raw-contract.cjs"
        for executable in (reference, binary):
            result = subprocess.run([executable, str(fixture)], capture_output=True,
                                    text=True, check=True, timeout=120)
            self.assertEqual(result.stdout, "raw RSA contract passed\n")

    def test_wide_raw_interoperability_with_reference(self):
        binary = os.environ.get("NODE_BUILD_TEST_BINARY")
        reference = os.environ.get("NODE_REFERENCE")
        if not binary or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        fixture = REPO_ROOT / "tests/fixtures/crypto/rsa-wide-raw-interop.cjs"
        results = [subprocess.run([executable, str(fixture)], capture_output=True, text=True,
                                  check=True, timeout=180).stdout for executable in (reference, binary)]
        self.assertEqual(results[0], results[1])

    def test_generated_pss_cross_provider_exchange(self):
        binary = Path(os.environ.get("NODE_BUILD_TEST_BINARY", REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"))
        reference = os.environ.get("NODE_REFERENCE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        fixture = REPO_ROOT / "tests/fixtures/crypto/rsa-generated-cross.js"
        for producer, consumer in ((reference, str(binary)), (str(binary), reference)):
            output = subprocess.run([producer, str(fixture), "produce"], capture_output=True, text=True, check=True, timeout=60)
            checked = subprocess.run([consumer, str(fixture), "verify"], input=output.stdout,
                                     capture_output=True, text=True, check=True, timeout=60)
            self.assertEqual(checked.stdout, "generated RSA-PSS exchange: ok\n")

    def test_sha3_pss_generation_preserves_restrictions(self):
        binary = Path(os.environ.get("NODE_BUILD_TEST_BINARY", REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"))
        reference = os.environ.get("NODE_REFERENCE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        fixture = REPO_ROOT / "tests/fixtures/crypto/rsa-pss-sha3-generation.js"
        for executable, mode in ((reference, "reference"), (str(binary), "owned")):
            result = subprocess.run([executable, str(fixture), mode], capture_output=True, text=True, check=True, timeout=60)
            self.assertEqual(result.stdout, f"sha3 pss {mode}: ok\n")

    def test_owned_generation_matches_reference(self):
        binary = Path(os.environ.get("NODE_BUILD_TEST_BINARY", REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"))
        reference = os.environ.get("NODE_REFERENCE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        scratch = REPO_ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        fixture = REPO_ROOT / "tests/fixtures/crypto/owned-rsa-generation.js"
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            env = os.environ.copy()
            env.pop("NODE_OPTIONS", None)
            env.pop("GRAVIOLA_SHIM_MARKER", None)
            expected = subprocess.run([reference, str(fixture)], env=env, capture_output=True, text=True, check=True, timeout=60)
            marker = Path(directory) / "services"
            env["GRAVIOLA_SHIM_MARKER"] = str(marker)
            actual = subprocess.run([binary, str(fixture)], env=env, capture_output=True, text=True, check=True, timeout=60)
            self.assertEqual(actual.stdout, expected.stdout)
            self.assertGreaterEqual(marker.read_text(encoding="utf-8").splitlines().count("rsa-keygen"), 4)
