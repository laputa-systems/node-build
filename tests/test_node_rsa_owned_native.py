import os
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


class NodeRsaOwnedNativeTest(unittest.TestCase):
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

    def test_generation_modulus_floor(self):
        binary = Path(os.environ.get("NODE_BUILD_TEST_BINARY", REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"))
        if not binary.is_file():
            self.skipTest("native Node artifact not built")
        subprocess.run([binary, REPO_ROOT / "tests/fixtures/crypto/rsa-generation-floor.cjs"], check=True, timeout=30)

    def test_import_export_signatures_and_oaep_match_reference(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY", str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node")
        ))
        reference = os.environ.get("NODE_REFERENCE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        version = subprocess.run(
            [reference, "-p", "process.versions.node + '/' + process.versions.openssl"],
            capture_output=True, text=True, check=True, timeout=30,
        )
        self.assertEqual(version.stdout, "26.14.0/3.5.9\n")
        scratch = REPO_ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        script = REPO_ROOT / "tests/fixtures/crypto/rsa-owned.js"
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            marker = Path(directory) / "services"
            env = os.environ.copy()
            env.pop("NODE_OPTIONS", None)
            env.pop("GRAVIOLA_SHIM_MARKER", None)
            expected = subprocess.run([reference, str(script)], capture_output=True, text=True,
                                      env=env, timeout=60, check=True)
            env["GRAVIOLA_SHIM_MARKER"] = str(marker)
            actual = subprocess.run([str(binary), str(script)], capture_output=True, text=True,
                                    env=env, timeout=60, check=True)
            self.assertEqual(actual.stdout, expected.stdout)
            exchange = REPO_ROOT / "tests/fixtures/crypto/rsa-interoperability.js"
            reference_data = subprocess.run([reference, str(exchange), "produce"], capture_output=True,
                                            text=True, env=env, timeout=60, check=True).stdout
            candidate_data = subprocess.run([str(binary), str(exchange), "produce"], capture_output=True,
                                            text=True, env=env, timeout=60, check=True).stdout
            for verifier, data in ((str(binary), reference_data), (reference, candidate_data)):
                result = subprocess.run([verifier, str(exchange), "verify"], input=data,
                                        capture_output=True, text=True, env=env, timeout=60, check=True)
                self.assertEqual(result.stdout, "cross-provider RSA passed\n")
            unsupported = REPO_ROOT / "tests/fixtures/crypto/rsa-unsupported-input.js"
            for kind in ("pbe", "trailing", "pss-trailing", "pss-sha1"):
                data = subprocess.run([reference, str(unsupported), f"produce-{kind}"],
                                      capture_output=True, text=True, env=env, timeout=60, check=True).stdout
                subprocess.run([str(binary), str(unsupported), f"reject-{kind}"], input=data,
                               capture_output=True, text=True, env=env, timeout=60, check=True)
            data = subprocess.run([reference, str(unsupported), "produce-pss-sha3"],
                                  capture_output=True, text=True, env=env, timeout=60, check=True).stdout
            subprocess.run([str(binary), str(unsupported), "accept-pss-sha3"], input=data,
                           capture_output=True, text=True, env=env, timeout=60, check=True)
            subprocess.run([str(binary), str(unsupported), "encrypted-envelope"],
                           capture_output=True, text=True, env=env, timeout=60, check=True)
            subprocess.run([str(binary), str(unsupported), "reject-inconsistent"],
                           capture_output=True, text=True, env=env, timeout=60, check=True)
            self.assertTrue({"rsa-key", "rsa-signature", "rsa-oaep"}.issubset(
                set(marker.read_text(encoding="utf-8").splitlines())
            ))

    def test_generated_key_oaep_matches_reference(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY", str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node")
        ))
        reference = os.environ.get("NODE_REFERENCE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        scratch = REPO_ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        fixture = REPO_ROOT / "tests/fixtures/crypto/rsa-generated-oaep.cjs"
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            env = os.environ.copy()
            env.pop("NODE_OPTIONS", None)
            env.pop("GRAVIOLA_SHIM_MARKER", None)
            subprocess.run([reference, str(fixture)], env=env, check=True, timeout=60)
            marker = Path(directory) / "services"
            env["GRAVIOLA_SHIM_MARKER"] = str(marker)
            subprocess.run([str(binary), str(fixture)], env=env, check=True, timeout=60)
            self.assertGreaterEqual(marker.read_text().splitlines().count("rsa-oaep"), 6)

    def test_pem_envelope_matches_reference(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY", str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node")
        ))
        reference = os.environ.get("NODE_REFERENCE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        env = os.environ.copy()
        env.pop("NODE_OPTIONS", None)
        env.pop("GRAVIOLA_SHIM_MARKER", None)
        fixture = REPO_ROOT / "tests/fixtures/crypto/pem-key-envelope.cjs"
        results = []
        for node in (reference, str(binary)):
            output = subprocess.run([node, str(fixture)], env=env, check=True,
                                    capture_output=True, text=True, timeout=60).stdout
            results.append(dict(line.split(":", 1) for line in output.splitlines()))
        stock, native = results
        self.assertEqual(stock.pop("invalidThenValid"), "second")
        self.assertEqual(stock.pop("malformedOther"), "first")
        self.assertEqual(native.pop("invalidThenValid"), "error")
        self.assertEqual(native.pop("malformedOther"), "error")
        self.assertEqual(native, stock)

    def test_pss_restrictions_and_stock_interoperability(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY", str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node")
        ))
        reference = os.environ.get("NODE_REFERENCE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        env = os.environ.copy()
        env.pop("NODE_OPTIONS", None)
        env.pop("GRAVIOLA_SHIM_MARKER", None)
        contract = REPO_ROOT / "tests/fixtures/crypto/rsa-pss-owned.js"
        exchange = REPO_ROOT / "tests/fixtures/crypto/rsa-pss-exchange.js"
        for node in (reference, str(binary)):
            result = subprocess.run([node, str(contract)], capture_output=True, text=True,
                                    env=env, timeout=60, check=True)
            self.assertEqual(result.stdout, "RSA-PSS restrictions passed\n")
        reference_data = subprocess.run([reference, str(exchange), "produce"], capture_output=True,
                                        text=True, env=env, timeout=60, check=True).stdout
        candidate_data = subprocess.run([str(binary), str(exchange), "produce"], capture_output=True,
                                        text=True, env=env, timeout=60, check=True).stdout
        for verifier, data in ((str(binary), reference_data), (reference, candidate_data)):
            result = subprocess.run([verifier, str(exchange), "verify"], input=data,
                                    capture_output=True, text=True, env=env, timeout=60, check=True)
            self.assertEqual(result.stdout, "PSS cross-provider signatures passed\n")
