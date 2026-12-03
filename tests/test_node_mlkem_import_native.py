import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from buildsys import ratchets

REPO_ROOT = Path(__file__).resolve().parents[1]


class NodeMlkemImportNativeTest(unittest.TestCase):
    def test_ncrypto_does_not_reconfigure_loaded_providers(self):
        source = Path(os.environ.get("NODE_SOURCE", REPO_ROOT / "build/src/node-v26.14.0"))
        obj = source / "out/Release/obj.target/ncrypto/deps/ncrypto/ncrypto.o"
        if not obj.is_file():
            self.skipTest("compiled ncrypto object is required")
        output = subprocess.check_output(["nm", "-g", str(obj)], text=True, timeout=30)
        names = ratchets.nm_symbols(output, undefined=True)
        self.assertTrue(names, "expected undefined references from ncrypto")
        self.assertFalse(names & {"OSSL_PROVIDER_do_all", "OSSL_PROVIDER_add_conf_parameter"})

    def test_import_and_encapsulation_match_reference(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY", str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node")
        ))
        reference = os.environ.get("NODE_REFERENCE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        version = subprocess.run([reference, "-p", "process.versions.node + '/' + process.versions.openssl"],
                                 capture_output=True, text=True, timeout=30, check=True)
        self.assertEqual(version.stdout, "26.14.0/3.5.9\n")
        script = REPO_ROOT / "tests/fixtures/crypto/mlkem-import.cjs"
        scratch = REPO_ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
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
            exchange = REPO_ROOT / "tests/fixtures/crypto/mlkem-exchange.cjs"
            for producer, consumer in ((reference, str(binary)), (str(binary), reference)):
                data = subprocess.run([producer, str(exchange), "produce"], capture_output=True,
                                      text=True, env=env, timeout=60, check=True).stdout
                result = subprocess.run([consumer, str(exchange), "verify"], input=data,
                                        capture_output=True, text=True, env=env, timeout=60, check=True)
                self.assertEqual(result.stdout, "cross-provider ML-KEM passed\n")
            self.assertTrue({"mlkem-import-private", "mlkem-import-public", "mlkem-encapsulate",
                             "mlkem-decapsulate"}.issubset(set(marker.read_text().splitlines())))

    def test_legacy_encrypted_seed_and_expanded_key_import(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY", str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node")
        ))
        reference = os.environ.get("NODE_REFERENCE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        fixture = REPO_ROOT / "tests/fixtures/crypto/mlkem-legacy-encrypted.cjs"
        scratch = REPO_ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            env = os.environ.copy()
            env.pop("NODE_OPTIONS", None)
            env.pop("GRAVIOLA_SHIM_MARKER", None)
            cases = subprocess.run([reference, str(fixture), "produce"], env=env,
                                   capture_output=True, text=True, check=True, timeout=60).stdout
            subprocess.run([reference, str(fixture), "consume"], input=cases, env=env,
                           capture_output=True, text=True, check=True, timeout=60)
            marker = Path(directory) / "services"
            env["GRAVIOLA_SHIM_MARKER"] = str(marker)
            result = subprocess.run([str(binary), str(fixture), "consume"], input=cases, env=env,
                                    capture_output=True, text=True, check=True, timeout=60)
            self.assertEqual(result.stdout, "legacy-encrypted ML-KEM import passed\n")
            diagnostics = []
            for node in (reference, str(binary)):
                result = subprocess.run([node, str(fixture), "diagnostics"], input=cases, env=env,
                                        capture_output=True, text=True, check=True, timeout=60)
                diagnostics.append(result.stdout)
            self.assertEqual(diagnostics[1], diagnostics[0])
            self.assertGreaterEqual(marker.read_text().splitlines().count("mlkem-import-private"), 4)
            retired = subprocess.run([reference, str(fixture), "produce-retired"], env=env,
                                     capture_output=True, text=True, check=True, timeout=60).stdout
            result = subprocess.run([str(binary), str(fixture), "reject-retired"], input=retired, env=env,
                                    capture_output=True, text=True, check=True, timeout=60)
            self.assertEqual(result.stdout, "other legacy-encrypted keys rejected\n")

    def test_generation_formats_and_cross_provider_exchange(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY", str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node")
        ))
        reference = os.environ.get("NODE_REFERENCE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        fixture = REPO_ROOT / "tests/fixtures/crypto/mlkem-generation.cjs"
        scratch = REPO_ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            env = os.environ.copy()
            env.pop("NODE_OPTIONS", None)
            env.pop("GRAVIOLA_SHIM_MARKER", None)
            for node in (reference, str(binary)):
                result = subprocess.run([node, str(fixture), "contract"], env=env,
                                        capture_output=True, text=True, check=True, timeout=60)
                self.assertEqual(result.stdout, "generated ML-KEM contract passed\n")
            result = subprocess.run([str(binary), str(fixture), "retired"], env=env,
                                    capture_output=True, text=True, check=True, timeout=60)
            self.assertEqual(result.stdout, "retired PQC generators rejected\n")
            marker = Path(directory) / "services"
            env["GRAVIOLA_SHIM_MARKER"] = str(marker)
            subprocess.run([str(binary), str(fixture), "generate-only"], env=env,
                           capture_output=True, text=True, check=True, timeout=60)
            self.assertEqual(marker.read_text().splitlines().count("mlkem-import-private"), 3)
            for producer, verifier in ((reference, str(binary)), (str(binary), reference)):
                data = subprocess.run([producer, str(fixture), "produce"], env=env,
                                      capture_output=True, text=True, check=True, timeout=60).stdout
                result = subprocess.run([verifier, str(fixture), "verify"], input=data, env=env,
                                        capture_output=True, text=True, check=True, timeout=60)
                self.assertEqual(result.stdout, "generated ML-KEM exchange passed\n")

    @unittest.skipUnless(sys.platform == "darwin", "requires macOS entropy interposition")
    def test_generation_surfaces_entropy_failure(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY", str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node")
        ))
        if not binary.is_file():
            self.skipTest("native Node artifact not built")
        scratch = REPO_ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            library = Path(directory) / "deny-entropy.dylib"
            source = REPO_ROOT / "tests/fixtures/crypto/deny-mlkem-entropy.c"
            subprocess.run(["cc", "-dynamiclib", str(source), "-o", str(library)], check=True, timeout=30)
            env = {**os.environ, "DYLD_INSERT_LIBRARIES": str(library)}
            env.pop("NODE_TEST_DENY_MLKEM_ENTROPY", None)
            fixture = REPO_ROOT / "tests/fixtures/crypto/mlkem-generation.cjs"
            result = subprocess.run([str(binary), str(fixture), "deny-entropy"], env=env,
                                    capture_output=True, text=True, check=True, timeout=60)
            self.assertEqual(result.stdout, "ML-KEM entropy failures surfaced\n")
