import os
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests/fixtures/crypto/dh-key-type-mismatch.cjs"


class DiffieHellmanKeyTypeTest(unittest.TestCase):
    def test_mismatched_key_types_are_incompatible_for_every_encoding(self):
        binary = Path(os.environ.get("NODE_BUILD_TEST_BINARY", ROOT / "build/src/node-v26.14.0/out/Release/node"))
        reference = os.environ.get("NODE_REFERENCE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and stock NODE_REFERENCE are required")
        env = os.environ.copy()
        env.pop("NODE_OPTIONS", None)
        for node, encodings in ((reference, "key-objects"), (str(binary), "all")):
            with self.subTest(node=node, encodings=encodings):
                result = subprocess.run([node, str(FIXTURE), encodings], env=env, capture_output=True,
                                        text=True, timeout=30, check=False)
                self.assertEqual((result.returncode, result.stdout, result.stderr), (0, "ok\n", ""))


if __name__ == "__main__":
    unittest.main()
