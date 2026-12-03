import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


class NodeRandomNativeTest(unittest.TestCase):
    def test_x25519_generation_encoding_and_agreement(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY",
            str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"),
        ))
        if not binary.is_file():
            self.skipTest("native Node artifact not built")
        scratch = REPO_ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            marker = Path(directory) / "services"
            subprocess.run(
                [str(binary), str(REPO_ROOT / "tests/fixtures/crypto/x25519-owned.cjs")],
                env={**os.environ, "GRAVIOLA_SHIM_MARKER": str(marker)},
                check=True, timeout=30,
            )
            services = marker.read_text(encoding="utf-8").splitlines()
            self.assertIn("x25519-generate", services)
            self.assertIn("x25519-agree", services)
            self.assertIn("x25519-encapsulate", services)
            self.assertIn("x25519-decapsulate", services)

    @unittest.skipUnless(sys.platform == "darwin", "requires macOS entropy interposition")
    def test_startup_rejects_unavailable_entropy(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY",
            str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"),
        ))
        if not binary.is_file():
            self.skipTest("native Node artifact not built")
        scratch = REPO_ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            library = Path(directory) / "deny-entropy.dylib"
            source = REPO_ROOT / "tests/fixtures/crypto/deny-one-byte-entropy.c"
            subprocess.run(["cc", "-dynamiclib", str(source), "-o", str(library)], check=True, timeout=30)
            result = subprocess.run(
                [str(binary), "-e", "process.stdout.write('started')"],
                env={**os.environ, "DYLD_INSERT_LIBRARIES": str(library)},
                capture_output=True, text=True, timeout=30, check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn("started", result.stdout)
            self.assertIn("CSPRNG(&entropy_probe", result.stderr)
