import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class NodeOwnedEcTest(unittest.TestCase):
    def test_owned_generation_and_consumers_match_stock(self):
        binary = Path(os.environ.get("NODE_BUILD_TEST_BINARY", ROOT / "build/src/node-v26.14.0/out/Release/node"))
        reference = os.environ.get("NODE_REFERENCE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and stock NODE_REFERENCE are required")
        scratch = ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        env = os.environ.copy()
        env.pop("NODE_OPTIONS", None)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            marker = Path(directory) / "services"
            for name in ("ec-owned.cjs", "ec-owned-webcrypto.cjs", "ec-owned-errors.cjs"):
                fixture = ROOT / "tests/fixtures/crypto" / name
                stock = subprocess.run([reference, str(fixture)], cwd=ROOT, env=env,
                                       capture_output=True, text=True, timeout=30, check=True)
                native = subprocess.run([str(binary), str(fixture)], cwd=ROOT,
                                        env={**env, "GRAVIOLA_SHIM_MARKER": str(marker)},
                                        capture_output=True, text=True, timeout=30, check=False)
                self.assertEqual(native.returncode, 0, f"{name}: {native.stderr}")
                self.assertEqual(native.stdout, stock.stdout, name)
            if shutil.which("openssl"):
                subprocess.run([str(binary), str(ROOT / "tests/fixtures/crypto/ec-owned-tls.cjs")],
                               cwd=ROOT, env={**env, "GRAVIOLA_SHIM_MARKER": str(marker)},
                               check=True, timeout=30)
            services = marker.read_text(encoding="utf-8").splitlines()
            for service in ("ec-generate", "ec-derive", "ec-sign-digest", "ec-verify-digest",
                            "ec-kem-encapsulate", "ec-kem-decapsulate"):
                self.assertIn(service, services)

    def test_owned_encrypted_ec_key_exports_match_stock(self):
        binary = Path(os.environ.get("NODE_BUILD_TEST_BINARY", ROOT / "build/src/node-v26.14.0/out/Release/node"))
        reference = os.environ.get("NODE_REFERENCE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and stock NODE_REFERENCE are required")
        scratch = ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        env = os.environ.copy()
        env.pop("NODE_OPTIONS", None)
        fixture = ROOT / "tests/fixtures/crypto/ec-owned-encrypted.cjs"
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            marker = Path(directory) / "services"
            result = subprocess.run([str(binary), str(fixture)], cwd=ROOT,
                                    env={**env, "GRAVIOLA_SHIM_MARKER": str(marker)},
                                    capture_output=True, text=True, timeout=60, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, "ok\n")
            services = marker.read_text(encoding="utf-8").splitlines()
            self.assertIn("pbe-encrypt-pkcs8", services)
            self.assertIn("pbe-encrypt-traditional", services)
