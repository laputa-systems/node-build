import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


class NodeTlsNativeTest(unittest.TestCase):
    def test_direct_trust_verifies_server_identity_and_purpose(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY",
            str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"),
        ))
        if not binary.is_file():
            self.skipTest("native Node artifact not built")
        scratch_root = REPO_ROOT / ".work" / "tmp"
        scratch_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch_root) as scratch:
            marker = Path(scratch) / "marker"
            fixture_dir = REPO_ROOT / "tests/fixtures/tls"
            env = {**os.environ, "GRAVIOLA_SHIM_MARKER": str(marker),
                   "NODE_RUSTLS_CONTRACT": "1"}
            env.pop("NODE_OPTIONS", None)
            subprocess.run([str(binary), str(fixture_dir / "node-direct-trust.js"),
                            str(fixture_dir), str(marker)], check=True, timeout=30, env=env)

    def test_relaxed_mutual_tls_records_client_authorization(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY",
            str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"),
        ))
        if not binary.is_file():
            self.skipTest("native Node artifact not built")
        scratch_root = REPO_ROOT / ".work/tmp"
        scratch_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch_root) as scratch:
            marker = Path(scratch) / "marker"
            fixtures = REPO_ROOT / "tests/fixtures/tls"
            env = {**os.environ, "GRAVIOLA_SHIM_MARKER": str(marker), "NODE_RUSTLS_CONTRACT": "1"}
            env.pop("NODE_OPTIONS", None)
            subprocess.run([str(binary), str(fixtures / "node-relaxed-mtls.js"),
                            str(fixtures), str(marker)], check=True, timeout=30, env=env)

    def test_ca_context_snapshots_and_additions(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY",
            str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"),
        ))
        if not binary.is_file():
            self.skipTest("native Node artifact not built")
        env = {**os.environ, "NODE_RUSTLS_TRUST_STATE": "1"}
        for name in ("NODE_OPTIONS", "NODE_EXTRA_CA_CERTS", "NODE_USE_SYSTEM_CA"):
            env.pop(name, None)
        fixtures = REPO_ROOT / "tests/fixtures/tls"
        subprocess.run([str(binary), str(fixtures / "node-ca-state.js"), str(fixtures)],
                       check=True, timeout=30, env=env)

    def test_https_client_contract(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY",
            str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"),
        ))
        if not binary.is_file():
            self.skipTest("native Node artifact not built")
        scratch_root = REPO_ROOT / ".work" / "tmp"
        scratch_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch_root) as scratch:
            marker = Path(scratch) / "marker"
            fixture_dir = REPO_ROOT / "tests/fixtures/tls"
            base_env = {**os.environ, "GRAVIOLA_SHIM_MARKER": str(marker),
                        "NODE_RUSTLS_CONTRACT": "1", "NODE_RUSTLS_SERVER_CONTRACT": "1"}
            base_env.pop("NODE_OPTIONS", None)
            base_env.pop("NODE_USE_SYSTEM_CA", None)
            wrong_dir = Path(scratch) / "unhashed"
            wrong_dir.mkdir()
            shutil.copyfile(fixture_dir / "ca.pem", wrong_dir / "unhashed.pem")
            wrong_hash_dir = Path(scratch) / "wrong-hash"
            wrong_hash_dir.mkdir()
            shutil.copyfile(fixture_dir / "ca.pem", wrong_hash_dir / "00000000.0")
            gap_dir = Path(scratch) / "gap"
            gap_dir.mkdir()
            shutil.copyfile(fixture_dir / "ca.pem", gap_dir / "528011b8.1")
            cert_dir = Path(scratch) / "certs"
            cert_dir.mkdir()
            shutil.copyfile(fixture_dir / "ca.pem", cert_dir / "528011b8.0")
            restricted_dir = Path(scratch) / "restricted"
            restricted_dir.mkdir()
            shutil.copyfile(fixture_dir / "restricted-ca.pem", restricted_dir / "528011b8.0")
            for mode in ("extra", "openssl-file", "openssl-dir", "openssl-dirs", "openssl-unhashed", "openssl-wrong-hash", "openssl-gap",
                         "openssl-restricted", "openssl-restricted-dir"):
                with self.subTest(mode=mode):
                    env = base_env.copy()
                    options = []
                    if mode == "extra":
                        env["NODE_EXTRA_CA_CERTS"] = str(fixture_dir / "ca.pem")
                    else:
                        env.pop("NODE_EXTRA_CA_CERTS", None)
                        env["SSL_CERT_FILE"] = (
                            str(fixture_dir / "ca.pem") if mode == "openssl-file"
                            else str(fixture_dir / "restricted-ca.pem") if mode == "openssl-restricted"
                            else ""
                        )
                        env["SSL_CERT_DIR"] = (
                            f"{cert_dir / 'missing'}:{cert_dir}" if mode == "openssl-dirs"
                            else str(cert_dir) if mode == "openssl-dir"
                            else str(wrong_dir) if mode == "openssl-unhashed"
                            else str(wrong_hash_dir) if mode == "openssl-wrong-hash"
                            else str(gap_dir) if mode == "openssl-gap"
                            else str(restricted_dir) if mode == "openssl-restricted-dir" else ""
                        )
                        if mode in ("openssl-unhashed", "openssl-wrong-hash", "openssl-gap"):
                            env["NODE_RUSTLS_CA_EXPECT_MISSING"] = "1"
                        if mode in ("openssl-restricted", "openssl-restricted-dir"):
                            env["NODE_RUSTLS_AUX_EXPECT_ERROR"] = "1"
                        options.append("--use-openssl-ca")
                    marker.unlink(missing_ok=True)
                    subprocess.run([
                        str(binary), *options, str(fixture_dir / "node-client-contract.js"),
                        str(fixture_dir), str(marker),
                    ], check=True, timeout=60, env=env)

    def test_mutual_tls_authenticates_client_certificate(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY",
            str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"),
        ))
        if not binary.is_file():
            self.skipTest("native Node artifact not built")
        scratch_root = REPO_ROOT / ".work" / "tmp"
        scratch_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch_root) as scratch:
            marker = Path(scratch) / "marker"
            env = {**os.environ, "GRAVIOLA_SHIM_MARKER": str(marker)}
            env.pop("NODE_OPTIONS", None)
            fixture_dir = REPO_ROOT / "tests/fixtures/tls"
            subprocess.run([
                str(binary), str(fixture_dir / "node-mtls-contract.js"),
                str(fixture_dir), str(marker),
            ], check=True, timeout=60, env=env)


if __name__ == "__main__":
    unittest.main()
