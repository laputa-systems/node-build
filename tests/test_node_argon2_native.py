import os
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


class NodeArgon2NativeTest(unittest.TestCase):
    def test_owned_job_errors_match_stock_node(self: NodeArgon2NativeTest) -> None:
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY",
            str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"),
        ))
        reference = os.environ.get("NODE_REFERENCE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        fixture = REPO_ROOT / "tests/fixtures/crypto/argon2-job-errors.js"
        env = os.environ.copy()
        env.pop("NODE_OPTIONS", None)
        outputs = []
        for node in (reference, str(binary)):
            result = subprocess.run(
                [node, "--expose-internals", str(fixture)],
                capture_output=True, text=True, env=env, timeout=60, check=True,
            )
            outputs.append(result.stdout)
        self.assertEqual(outputs[0], outputs[1])
