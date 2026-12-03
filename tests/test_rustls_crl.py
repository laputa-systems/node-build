import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from buildsys import rustls_adapter


class CrlVerifierTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        reason = rustls_adapter.unavailable_reason(REPO_ROOT)
        if reason is not None:
            raise unittest.SkipTest(reason)
        reference = os.environ.get("NODE_REFERENCE")
        if not reference:
            raise unittest.SkipTest("NODE_REFERENCE is required")
        cls.reference = reference
        cls.fixtures = REPO_ROOT / "tests/fixtures/tls/crl"
        cls.script = REPO_ROOT / "tests/fixtures/tls/node-crl-reference.js"
        cls.binary = REPO_ROOT / "build/rustls-adapter/crl-loopback"
        cls.binary.parent.mkdir(parents=True, exist_ok=True)
        headers = rustls_adapter.header_dir(REPO_ROOT)
        libraries = rustls_adapter.host_libraries()
        assert headers is not None and libraries is not None
        subprocess.run([
            "clang++", "-std=c++20", "-O1", "-Wall", "-Wextra", "-Werror",
            "-fno-exceptions", "-fno-rtti", "-pthread", "-I", str(REPO_ROOT / "tls"),
            "-I", str(headers), *(str(REPO_ROOT / f"tls/{unit}.cc") for unit in
                                 ("rustls_client", "rustls_identity", "rustls_server", "trust_store")),
            str(REPO_ROOT / "tests/tls/crl_loopback.cc"),
            str(rustls_adapter.archive_path(REPO_ROOT)), *libraries, "-o", str(cls.binary),
        ], check=True, timeout=300)

    def run_case(self, mode, name, crls, version="TLSv1.3"):
        paths = [str(self.fixtures / crl) for crl in crls]
        reference_env = {**os.environ, "NODE_CRL_TLS_VERSION": version}
        oracle = subprocess.run([self.reference, str(self.script), str(self.fixtures), mode, name, *paths],
                                capture_output=True, text=True, check=True, timeout=15, env=reference_env).stdout.strip()
        scratch_root = REPO_ROOT / ".work/tmp"
        scratch_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch_root) as scratch:
            marker = Path(scratch) / "marker"
            env = {**reference_env, "GRAVIOLA_SHIM_MARKER": str(marker)}
            result = subprocess.run([str(self.binary), str(self.fixtures), mode, name, *paths],
                                    capture_output=True, text=True, check=True, timeout=15, env=env).stdout.strip()
            if result == "ok" or result.startswith("record "):
                marks = marker.read_text().splitlines()
                self.assertIn("rustls-client-handshake", marks)
                self.assertIn("rustls-server-handshake", marks)
        return oracle, result

    def test_reference_peer_verification_and_crl_selection(self):
        cases = (
            ("good", ["revoked-crl.pem"], "ok", "ok"),
            ("revoked", ["earlier.pem"], "ok", "ok"),
            ("revoked", ["revoked-crl.pem"], "CERT_REVOKED", "error 7124"),
            ("revoked", ["future.pem"], "CRL_NOT_YET_VALID", "error 7158"),
            ("revoked", ["expired.pem"], "CRL_HAS_EXPIRED", "error 7156"),
            ("revoked", ["bad-signature.pem"], "CRL_SIGNATURE_FAILURE", "error 7400"),
            ("revoked", ["earlier.pem", "revoked-crl.pem"], "CERT_REVOKED", "error 7124"),
            ("revoked", ["revoked-crl.pem", "earlier.pem"], "CERT_REVOKED", "error 7124"),
            ("revoked", ["revoked-crl.pem", "future.pem"], "CERT_REVOKED", "error 7124"),
            ("revoked", ["expired.pem", "earlier.pem"], "ok", "ok"),
            ("revoked", ["revoked-crl.pem", "clean-later.pem"], "ok", "ok"),
            ("revoked", ["clean-later.pem", "revoked-crl.pem"], "ok", "ok"),
            ("chain", ["intermediate-crl.pem"], "UNABLE_TO_GET_CRL", "error 7154"),
            ("chain", ["intermediate-crl.pem", "earlier.pem"], "ok", "ok"),
            ("chain", ["intermediate-crl.pem", "root-revoked-intermediate.pem"], "CERT_REVOKED", "error 7124"),
            ("revoked", ["bad-signature.pem", "clean-later.pem"], "ok", "error 7400"),
            ("revoked", ["revoked-crl.pem", "same-time.pem"], "CERT_REVOKED", "error 7154"),
        )
        for version in ("TLSv1.2", "TLSv1.3"):
            for mode in ("server", "client", "server-record", "client-record"):
                for name, crls, oracle_expected, adapter_expected in cases:
                    if mode.endswith("-record") and adapter_expected.startswith("error "):
                        adapter_expected = adapter_expected.replace("error ", "record ", 1)
                    with self.subTest(version=version, mode=mode, name=name, crls=crls):
                        oracle, adapter = self.run_case(mode, name, crls, version)
                        self.assertEqual(oracle, oracle_expected)
                        self.assertEqual(adapter, adapter_expected)

    def test_malformed_crl_is_rejected(self):
        script = ("const fs=require('fs'),tls=require('tls');"
                  "try{tls.createSecureContext({ca:fs.readFileSync(process.argv[1]),"
                  "crl:fs.readFileSync(process.argv[2])});console.log('ok')}"
                  "catch(error){console.log(error.code)}")
        malformed = self.fixtures / "malformed.pem"
        oracle = subprocess.run([self.reference, "-e", script, str(self.fixtures / "ca.pem"), str(malformed)],
                                capture_output=True, text=True, check=True, timeout=15).stdout.strip()
        self.assertEqual(oracle, "ERR_CRYPTO_OPERATION_FAILED")
        for mode in ("server", "client"):
            result = subprocess.run([str(self.binary), str(self.fixtures), mode, "good", str(malformed)],
                                    capture_output=True, text=True, check=True, timeout=15).stdout.strip()
            self.assertEqual(result, "config 7014")
        mixed_script = ("const fs=require('fs'),tls=require('tls');"
                        "try{tls.createSecureContext({ca:fs.readFileSync(process.argv[1]),"
                        "crl:fs.readFileSync(process.argv[2],'utf8')+fs.readFileSync(process.argv[3],'utf8')});"
                        "console.log('ok')}catch(error){console.log(error.code)}")
        valid = self.fixtures / "earlier.pem"
        bad_block = self.fixtures / "malformed-block.pem"
        oracle = subprocess.run([self.reference, "-e", mixed_script, str(self.fixtures / "ca.pem"),
                                 str(valid), str(bad_block)], capture_output=True, text=True,
                                check=True, timeout=15).stdout.strip()
        self.assertEqual(oracle, "ERR_CRYPTO_OPERATION_FAILED")
        for mode in ("server", "client"):
            result = subprocess.run([str(self.binary), str(self.fixtures), mode, "good",
                                     str(valid), str(bad_block)], capture_output=True, text=True,
                                    check=True, timeout=15).stdout.strip()
            self.assertEqual(result, "config 7014")

    def test_direct_trust_does_not_bypass_crl_check(self):
        args = [str(self.binary), str(self.fixtures), "server", "direct"]
        without_crl = subprocess.run(args, capture_output=True, text=True, check=True, timeout=15).stdout.strip()
        with_crl = subprocess.run([*args, str(self.fixtures / "earlier.pem")],
                                  capture_output=True, text=True, check=True, timeout=15).stdout.strip()
        self.assertEqual(without_crl, "ok")
        self.assertTrue(with_crl.startswith("error "), with_crl)
        record_args = [str(self.binary), str(self.fixtures), "server-record", "direct"]
        recorded = subprocess.run([*record_args, str(self.fixtures / "earlier.pem")],
                                  capture_output=True, text=True, check=True, timeout=15).stdout.strip()
        self.assertTrue(recorded.startswith("record "), recorded)

    def test_direct_trust_crls_for_both_peer_roles(self):
        cases = (([], "ok", "ok"),
                 (["direct-clean-crl.pem"], "ok", "ok"),
                 (["direct-revoked-crl.pem"], "CERT_REVOKED", "error 7124"),
                 (["direct-future-crl.pem"], "CRL_NOT_YET_VALID", "error 7158"),
                 (["direct-expired-crl.pem"], "CRL_HAS_EXPIRED", "error 7156"),
                 (["direct-bad-signature.pem"], "CRL_SIGNATURE_FAILURE", "error 7400"),
                 (["earlier.pem"], "UNABLE_TO_GET_CRL", "error 7154"))
        for version in ("TLSv1.2", "TLSv1.3"):
            for mode in ("server", "client", "server-record", "client-record"):
                name = "direct" if mode.startswith("server") else "direct-client"
                for crls, oracle_expected, adapter_expected in cases:
                    if mode.endswith("-record") and adapter_expected.startswith("error "):
                        adapter_expected = adapter_expected.replace("error ", "record ", 1)
                    with self.subTest(version=version, mode=mode, crls=crls):
                        oracle, adapter = self.run_case(mode, name, crls, version)
                        self.assertEqual(oracle, oracle_expected)
                        self.assertEqual(adapter, adapter_expected)

    def test_direct_trust_still_requires_peer_purpose(self):
        for mode, name in (("server", "direct-client"), ("client", "direct")):
            with self.subTest(mode=mode):
                oracle, adapter = self.run_case(mode, name, ["direct-clean-crl.pem"])
                self.assertEqual(oracle, "INVALID_PURPOSE")
                self.assertEqual(adapter, "error 7129")

    def test_unsupported_scoped_crl_fails_closed(self):
        for mode in ("server", "client"):
            oracle, adapter = self.run_case(mode, "revoked", ["revoked-crl.pem", "scoped.pem"])
            self.assertEqual(oracle, "ok")
            self.assertEqual(adapter, "config 7404")

    def test_crl_with_empty_roots_fails_closed(self):
        for mode in ("server-empty-roots", "client-empty-roots"):
            result = subprocess.run([str(self.binary), str(self.fixtures), mode, "good",
                                     str(self.fixtures / "revoked-crl.pem")],
                                    capture_output=True, text=True, check=True, timeout=15).stdout.strip()
            self.assertEqual(result, "config 7126")

    def test_default_directory_matches_stock_for_both_roles(self):
        scratch = REPO_ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as temp:
            root = Path(temp)
            first, second = root / "first", root / "second"
            first.mkdir()
            second.mkdir()
            env = {**os.environ, "SSL_CERT_FILE": str(self.fixtures / "ca.pem"),
                   "SSL_CERT_DIR": os.pathsep.join((str(first), str(second)))}
            env.pop("NODE_OPTIONS", None)
            for mode in ("server", "client"):
                for scenario, first_files, second_files, explicit, expected in (
                    ("inactive", {0: "revoked-crl.pem"}, {}, [], "ok"),
                    ("second directory", {}, {0: "revoked-crl.pem"}, ["earlier.pem"], "CERT_REVOKED"),
                    ("symlink", {0: "revoked-crl.pem"}, {}, ["earlier.pem"], "CERT_REVOKED"),
                    ("first directory", {0: "clean-later.pem"}, {0: "revoked-crl.pem"}, ["earlier.pem"], "ok"),
                    ("gap", {1: "clean-later.pem"}, {0: "revoked-crl.pem"}, ["earlier.pem"], "CERT_REVOKED"),
                    ("issuer mismatch", {0: "direct-clean-crl.pem"}, {0: "revoked-crl.pem"}, ["earlier.pem"], "ok"),
                    ("duplicate", {0: "earlier.pem", 1: "earlier.pem"}, {}, ["earlier.pem"], "ok"),
                ):
                    with self.subTest(mode=mode, scenario=scenario):
                        for directory in (first, second):
                            for entry in directory.iterdir():
                                entry.unlink()
                        for directory, files in ((first, first_files), (second, second_files)):
                            for suffix, name in files.items():
                                target = directory / f"6b8544ea.r{suffix}"
                                if scenario == "symlink":
                                    target.symlink_to(self.fixtures / name)
                                else:
                                    shutil.copyfile(self.fixtures / name, target)
                        paths = [str(self.fixtures / name) for name in explicit]
                        oracle = subprocess.run([self.reference, "--use-openssl-ca", str(self.script),
                                                 str(self.fixtures), f"{mode}-default-ca", "revoked", *paths],
                                                env=env, capture_output=True, text=True, check=True, timeout=15).stdout.strip()
                        adapter = subprocess.run([str(self.binary), str(self.fixtures), mode, "revoked", *paths],
                                                 env={**env, "NODE_CRL_TEST_DIRECTORY": env["SSL_CERT_DIR"]},
                                                 capture_output=True, text=True, check=True, timeout=15).stdout.strip()
                        self.assertEqual(oracle, expected)
                        self.assertEqual(adapter, "error 7124" if expected == "CERT_REVOKED" else expected)

    def test_directory_store_cache_survives_new_verifier_builders(self):
        scratch = REPO_ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        script = REPO_ROOT / "tests/fixtures/tls/node-crl-directory-cache.js"
        with tempfile.TemporaryDirectory(dir=scratch) as temp:
            root = Path(temp)
            for mode in ("server", "client"):
                reference_dir, adapter_dir = root / f"{mode}-reference", root / f"{mode}-adapter"
                reference_dir.mkdir()
                adapter_dir.mkdir()
                env = {**os.environ, "SSL_CERT_FILE": str(self.fixtures / "ca.pem"),
                       "SSL_CERT_DIR": str(reference_dir)}
                env.pop("NODE_OPTIONS", None)
                oracle = subprocess.run([self.reference, "--use-openssl-ca", str(script),
                                         str(self.fixtures), str(reference_dir), mode], env=env,
                                        capture_output=True, text=True, check=True, timeout=15).stdout.splitlines()
                adapter = subprocess.run([str(self.binary), str(self.fixtures), mode, "revoked",
                                          str(self.fixtures / "earlier.pem")],
                                         env={**env, "NODE_CRL_TEST_DIRECTORY": str(adapter_dir),
                                              "NODE_CRL_TEST_CACHE": "1"},
                                         capture_output=True, text=True, check=True, timeout=15).stdout.splitlines()
                self.assertEqual(oracle, ["ok", "ok", "ok", "CERT_REVOKED"])
                self.assertEqual(adapter, ["ok", "ok", "ok", "error 7124"])

    def test_default_directory_checks_direct_trust_for_both_roles(self):
        scratch = REPO_ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as temp:
            directory = Path(temp)
            shutil.copyfile(self.fixtures / "direct-revoked-crl.pem", directory / "ce275665.r0")
            for mode, name in (("server", "direct"), ("client", "direct-client")):
                env = {**os.environ, "SSL_CERT_FILE": str(self.fixtures / f"{name}.pem"),
                       "SSL_CERT_DIR": str(directory), "NODE_CRL_TEST_DIRECTORY": str(directory)}
                env.pop("NODE_OPTIONS", None)
                crl = str(self.fixtures / "direct-clean-crl.pem")
                with self.subTest(mode=mode):
                    oracle = subprocess.run([self.reference, "--use-openssl-ca", str(self.script),
                                             str(self.fixtures), f"{mode}-default-ca", name, crl], env=env,
                                            capture_output=True, text=True, check=True, timeout=15).stdout.strip()
                    adapter = subprocess.run([str(self.binary), str(self.fixtures), mode, name, crl], env=env,
                                             capture_output=True, text=True, check=True, timeout=15).stdout.strip()
                    self.assertEqual(oracle, "CERT_REVOKED")
                    self.assertEqual(adapter, "error 7124")

    def test_directory_accepts_canonically_equal_issuer_names(self):
        scratch = REPO_ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        fixtures = REPO_ROOT / "tests/fixtures/tls/crl-canonical"
        with tempfile.TemporaryDirectory(dir=scratch) as temp:
            directory = Path(temp)
            shutil.copyfile(fixtures / "revoked-crl.pem", directory / "b7a86ec3.r0")
            env = {**os.environ, "SSL_CERT_FILE": str(fixtures / "ca.pem"),
                   "SSL_CERT_DIR": str(directory), "NODE_CRL_TEST_DIRECTORY": str(directory)}
            env.pop("NODE_OPTIONS", None)
            crl = str(self.fixtures / "earlier.pem")
            for mode in ("server", "client"):
                with self.subTest(mode=mode):
                    oracle = subprocess.run([self.reference, "--use-openssl-ca", str(self.script),
                                             str(fixtures), f"{mode}-default-ca", "revoked", crl], env=env,
                                            capture_output=True, text=True, check=True, timeout=15).stdout.strip()
                    adapter = subprocess.run([str(self.binary), str(fixtures), mode, "revoked", crl], env=env,
                                             capture_output=True, text=True, check=True, timeout=15).stdout.strip()
                    self.assertEqual(oracle, "CERT_REVOKED")
                    self.assertEqual(adapter, "error 7124")
