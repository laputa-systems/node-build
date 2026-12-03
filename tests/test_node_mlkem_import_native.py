import os
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


class NodeMlkemImportNativeTest(unittest.TestCase):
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
