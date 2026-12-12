import os
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class FipsRetirementTest(unittest.TestCase):
    def test_internal_activation_and_indicator_are_unavailable(self):
        binary = Path(os.environ.get("NODE_BUILD_TEST_BINARY", ROOT / "build/src/node-v26.14.0/out/Release/node"))
        if not binary.is_file():
            self.skipTest("native Node artifact is required")
        env = os.environ.copy()
        env.pop("NODE_OPTIONS", None)
        fixture = ROOT / "tests/fixtures/crypto/retired-fips-internals.cjs"
        subprocess.run([str(binary), "--expose-internals", str(fixture)], env=env, check=True, timeout=30)
        cache_fixture = ROOT / "tests/fixtures/crypto/retired-fips-cache.cjs"
        subprocess.run([str(binary), str(cache_fixture)], env=env, check=True, timeout=30)
        for flag in ("--enable-fips", "--force-fips"):
            result = subprocess.run([str(binary), flag, "-e", "0"], check=False, env=env,
                                    capture_output=True, text=True, timeout=30)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("not supported", result.stderr)

    def test_fips_mode_reports_off_like_stock_and_cannot_be_enabled(self):
        binary = Path(os.environ.get("NODE_BUILD_TEST_BINARY", ROOT / "build/src/node-v26.14.0/out/Release/node"))
        reference = os.environ.get("NODE_REFERENCE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and stock NODE_REFERENCE are required")
        env = os.environ.copy()
        env.pop("NODE_OPTIONS", None)
        fixture = ROOT / "tests/fixtures/crypto/fips-mode-off.cjs"
        for node, mode in ((reference, "stock"), (str(binary), "product")):
            with self.subTest(node=node, mode=mode):
                result = subprocess.run([node, str(fixture), mode], env=env, capture_output=True, text=True,
                                        timeout=30, check=False)
                self.assertEqual((result.returncode, result.stdout, result.stderr), (0, "ok\n", ""))

    def test_fips_indicator_events_option_is_accepted_and_publishes_nothing_like_stock(self):
        binary = Path(os.environ.get("NODE_BUILD_TEST_BINARY", ROOT / "build/src/node-v26.14.0/out/Release/node"))
        reference = os.environ.get("NODE_REFERENCE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and stock NODE_REFERENCE are required")
        fixture = ROOT / "tests/fixtures/crypto/fips-indicator-events-off.cjs"
        flag = "--enable-fips-indicator-events"
        for node in (reference, str(binary)):
            for args, options in (([flag], ""), ([], flag), (["--no-enable-fips-indicator-events"], "")):
                with self.subTest(node=node, args=args, options=options):
                    env = os.environ.copy()
                    env["NODE_OPTIONS"] = options
                    result = subprocess.run([node, *args, str(fixture)], env=env, capture_output=True, text=True,
                                            timeout=30, check=False)
                    self.assertEqual((result.returncode, result.stdout, result.stderr), (0, "ok\n", ""))
