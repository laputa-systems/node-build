import signal
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from buildsys import ratchets


class RatchetTest(unittest.TestCase):
    def test_runner_stops_descendants_on_timeout_and_interruption(self):
        worker = """import os, signal, subprocess, sys
child = subprocess.Popen([sys.executable, '-c', 'import signal; print("ready", flush=True); signal.pause()'], stdout=subprocess.PIPE, text=True)
child.stdout.readline()
if sys.argv[1] != 'timeout':
    os.kill(os.getppid(), getattr(signal, sys.argv[1]))
signal.pause()
"""
        driver = """import subprocess, sys
from pathlib import Path
from buildsys.ratchets import _run_suite_command
try:
    _run_suite_command([sys.executable, '-c', sys.argv[1], sys.argv[2]], Path.cwd(), 1)
except (KeyboardInterrupt, subprocess.TimeoutExpired):
    print('cleaned')
"""
        root = Path(__file__).resolve().parents[1]
        for mode in ("timeout", "SIGINT", "SIGTERM"):
            with self.subTest(mode=mode):
                result = subprocess.run([sys.executable, "-c", driver, worker, mode], cwd=root,
                                        capture_output=True, text=True, timeout=6, check=False)
                if mode != "timeout":
                    self.assertEqual(result.returncode, -getattr(signal, mode), result.stderr)
                    self.assertIn("interrupted", result.stderr)
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout.strip(), "cleaned")

    def test_nm_counts_only_requested_global_symbol_kind(self):
        output = "                 U _EVP_EncryptInit\n00000000 T _EVP_DigestInit\n00000000 t _private\n"
        prefix = "_" if ratchets.sys.platform != "darwin" else ""
        self.assertEqual(ratchets.nm_symbols(output, undefined=True), {prefix + "EVP_EncryptInit"})
        self.assertEqual(ratchets.nm_symbols(output, undefined=False), {prefix + "EVP_DigestInit"})

    def test_census_counts_openssl_references_from_the_linked_engine_archive(self):
        scratch = Path(__file__).resolve().parents[1] / ".work" / "tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as temp:
            root = Path(temp)
            release = root / "out" / "Release"
            engine = release / "obj.target" / "ncrypto_engine" / "engine.o"
            engine.parent.mkdir(parents=True)
            for target, code in (
                (release / "openssl.o", "int ENGINE_init(void) { return 1; }"),
                (engine, "extern int ENGINE_init(void); int init(void) { return ENGINE_init(); }"),
            ):
                subprocess.run(["cc", "-x", "c", "-c", "-", "-o", str(target)],
                               input=code, text=True, check=True)
            subprocess.run(["ar", "rcs", release / "libopenssl.a", release / "openssl.o"], check=True)
            self.assertEqual(ratchets.census(root), {"ENGINE_init"})
            linux_archive = release / "obj.target" / "deps" / "openssl" / "libopenssl.a"
            linux_archive.parent.mkdir(parents=True)
            (release / "libopenssl.a").rename(linux_archive)
            self.assertEqual(ratchets.census(root), {"ENGINE_init"})
            (release / "libopenssl.a").touch()
            with self.assertRaisesRegex(ratchets.RatchetError, "multiple OpenSSL archives"):
                ratchets.census(root)

    def test_census_rejects_new_symbols_and_permits_retirement(self):
        self.assertEqual(ratchets.compare_census({"a", "c"}, ["a", "b"]), {"c"})
        with self.assertRaises(ratchets.RatchetError):
            ratchets.compare_census({"a"}, {"a": 1})

    def test_suite_refuses_a_missing_crypto_skip_but_accepts_platform_skips(self):
        report = "1..1\nok 1 parallel/test-crypto-hash # skip missing crypto\n"
        with self.assertRaisesRegex(ratchets.RatchetError, "test-crypto-hash"):
            ratchets.parse_tap(report)
        self.assertEqual(ratchets.parse_tap(report.replace("missing crypto", "platform-specific test.")), set())

    def test_suite_requires_complete_tap_and_tagged_baseline(self):
        report = "TAP version 13\n1..2\nok 1 parallel/test-crypto-a\nnot ok 2 parallel/test-tls-b\n"
        observed = ratchets.parse_tap(report)
        self.assertEqual(observed, {"parallel/test-tls-b"})
        self.assertEqual(ratchets.compare_suite(observed, {"parallel/test-tls-b": "T2b"}), set())
        self.assertEqual(ratchets.compare_suite(observed, {"other": "retire"}), observed)
        for invalid in (report.replace("1..2", "1..3"), report.replace("not ok 2", "not ok 1")):
            with self.subTest(invalid=invalid), self.assertRaises(ratchets.RatchetError):
                ratchets.parse_tap(invalid)
        with self.assertRaises(ratchets.RatchetError):
            ratchets.compare_suite(observed, {"parallel/test-tls-b": "unassigned"})
