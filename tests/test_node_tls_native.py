import json
import os
import select
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


class NodeTlsNativeTest(unittest.TestCase):
    def test_cipher_order_versions_and_selected_sni_context(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY",
            str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"),
        ))
        reference = os.environ.get("NODE_REFERENCE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        fixtures = REPO_ROOT / "tests/fixtures/tls"
        script = fixtures / "node-cipher-restrictions.js"
        env = {**os.environ, "NODE_RUSTLS_OWNED_CIPHERS": "1"}
        env.pop("NODE_OPTIONS", None)
        actual = json.loads(subprocess.check_output(
            [str(binary), str(script), str(fixtures)], env=env, text=True, timeout=30))
        env.pop("NODE_RUSTLS_OWNED_CIPHERS")
        expected = json.loads(subprocess.check_output(
            [reference, str(script), str(fixtures)], env=env, text=True, timeout=30))
        self.assertEqual(actual[:-1], expected[:-1])
        self.assertEqual(actual[-1], "rejected")
        self.assertEqual(expected[-1], "TLSv1.2:TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384")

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

    def test_keying_material_matches_on_client_and_server(self):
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
            subprocess.run([str(binary), str(fixtures / "node-export-keying.js"),
                            str(fixtures), str(marker)], check=True, timeout=30, env=env)

    def test_keying_material_interoperates_with_reference(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY",
            str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"),
        ))
        reference = os.environ.get("NODE_REFERENCE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        scratch_root = REPO_ROOT / ".work/tmp"
        scratch_root.mkdir(parents=True, exist_ok=True)
        fixtures = REPO_ROOT / "tests/fixtures/tls"
        script = fixtures / "node-export-peer.js"
        with tempfile.TemporaryDirectory(dir=scratch_root) as scratch:
            for version in ("TLSv1.2", "TLSv1.3"):
                for server_binary, client_binary, marker_tag in (
                    (binary, reference, "rustls-server-handshake"),
                    (reference, binary, "rustls-client-handshake"),
                ):
                    with self.subTest(version=version, marker=marker_tag):
                        marker = Path(scratch) / "marker"
                        marker.unlink(missing_ok=True)
                        env = {**os.environ, "GRAVIOLA_SHIM_MARKER": str(marker)}
                        env.pop("NODE_OPTIONS", None)
                        with subprocess.Popen([str(server_binary), str(script), "server",
                                               str(fixtures), version], stdout=subprocess.PIPE,
                                              stderr=subprocess.PIPE, text=True, env=env) as server:
                            try:
                                assert server.stdout is not None
                                ready, _, _ = select.select([server.stdout], [], [], 10)
                                self.assertTrue(ready, "server did not report its port")
                                port = server.stdout.readline().strip()
                                self.assertTrue(port.isdecimal(), port)
                                subprocess.run([str(client_binary), str(script), "client",
                                                str(fixtures), version, port], check=True,
                                               timeout=15, env=env)
                            finally:
                                if server.poll() is None:
                                    server.terminate()
                                server.wait(timeout=10)
                        self.assertIn(marker_tag, marker.read_text().splitlines())

    def test_alpn_callback_handles_fragmentation_and_rejection(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY",
            str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"),
        ))
        if not binary.is_file():
            self.skipTest("native Node artifact not built")
        scratch_root = REPO_ROOT / ".work/tmp"
        scratch_root.mkdir(parents=True, exist_ok=True)
        fixtures = REPO_ROOT / "tests/fixtures/tls"
        with tempfile.TemporaryDirectory(dir=scratch_root) as scratch:
            marker = Path(scratch) / "marker"
            env = {**os.environ, "GRAVIOLA_SHIM_MARKER": str(marker), "NODE_RUSTLS_CONTRACT": "1"}
            env.pop("NODE_OPTIONS", None)
            env.pop("NODE_TEST_MODE", None)
            for name in ("node-alpn-callback.js", "node-alpn-fragments.js"):
                with self.subTest(fixture=name):
                    subprocess.run([str(binary), str(fixtures / name), str(fixtures), str(marker)],
                                   check=True, timeout=30, env=env)

    def test_alpn_callback_interoperates_with_reference(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY",
            str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"),
        ))
        reference = os.environ.get("NODE_REFERENCE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        scratch_root = REPO_ROOT / ".work/tmp"
        scratch_root.mkdir(parents=True, exist_ok=True)
        fixtures = REPO_ROOT / "tests/fixtures/tls"
        script = fixtures / "node-alpn-peer.js"
        with tempfile.TemporaryDirectory(dir=scratch_root) as scratch:
            for version in ("TLSv1.2", "TLSv1.3"):
                for mode in ("select", "reject"):
                    for server_binary, client_binary in ((binary, reference), (reference, binary)):
                        with self.subTest(version=version, mode=mode, server=str(server_binary)):
                            marker = Path(scratch) / "marker"
                            marker.unlink(missing_ok=True)
                            env = {**os.environ, "GRAVIOLA_SHIM_MARKER": str(marker)}
                            env.pop("NODE_OPTIONS", None)
                            with subprocess.Popen([str(server_binary), str(script), "server",
                                                   str(fixtures), version, mode], stdout=subprocess.PIPE,
                                                  stderr=subprocess.PIPE, text=True, env=env) as server:
                                try:
                                    assert server.stdout is not None
                                    ready, _, _ = select.select([server.stdout], [], [], 10)
                                    self.assertTrue(ready, "server did not report its port")
                                    port = server.stdout.readline().strip()
                                    self.assertTrue(port.isdecimal(), port)
                                    subprocess.run([str(client_binary), str(script), "client",
                                                    str(fixtures), version, mode, port],
                                                   check=True, timeout=15, env=env)
                                finally:
                                    if server.poll() is None:
                                        server.terminate()
                                    server.wait(timeout=10)
                            if mode == "select":
                                tag = "rustls-server-handshake" if server_binary == binary else "rustls-client-handshake"
                                self.assertIn(tag, marker.read_text().splitlines())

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

    def test_upstream_callback_reentrancy_and_servername(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY",
            str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"),
        ))
        source = REPO_ROOT / "build/src/node-v26.14.0/test/parallel"
        if not binary.is_file() or not source.is_dir():
            self.skipTest("native Node and pinned source tests are required")
        for name in ("test-tls-alpn-callback-sync-write.js",
                     "test-tls-alpn-callback-sync-end.js",
                     "test-tls-sni-servername.js"):
            with self.subTest(test=name):
                subprocess.run([str(binary), str(source / name)], check=True, timeout=20)

    def test_client_does_not_request_ocsp_by_default(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY",
            str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"),
        ))
        reference = os.environ.get("NODE_REFERENCE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        scratch_root = REPO_ROOT / ".work/tmp"
        scratch_root.mkdir(parents=True, exist_ok=True)
        fixtures = REPO_ROOT / "tests/fixtures/tls"
        script = fixtures / "node-ocsp-peer.js"
        with tempfile.TemporaryDirectory(dir=scratch_root) as scratch:
            marker = Path(scratch) / "marker"
            env = {**os.environ, "GRAVIOLA_SHIM_MARKER": str(marker)}
            env.pop("NODE_OPTIONS", None)
            with subprocess.Popen([reference, str(script), "server", str(fixtures)],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  text=True, env=env) as server:
                try:
                    assert server.stdout is not None
                    ready, _, _ = select.select([server.stdout], [], [], 10)
                    self.assertTrue(ready, "reference server did not report its port")
                    port = server.stdout.readline().strip()
                    self.assertTrue(port.isdecimal(), port)
                    subprocess.run([str(binary), str(script), "client", str(fixtures), port],
                                   check=True, timeout=15, env=env)
                    assert server.stderr is not None
                    self.assertEqual(server.wait(timeout=10), 0, server.stderr.read())
                finally:
                    if server.poll() is None:
                        server.terminate()
                        server.wait(timeout=10)
            self.assertIn("rustls-client-handshake", marker.read_text().splitlines())

    def test_client_ocsp_response_with_reference_server(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY",
            str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"),
        ))
        reference = os.environ.get("NODE_REFERENCE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        scratch_root = REPO_ROOT / ".work/tmp"
        scratch_root.mkdir(parents=True, exist_ok=True)
        fixtures = REPO_ROOT / "tests/fixtures/tls"
        with tempfile.TemporaryDirectory(dir=scratch_root) as scratch:
            marker = Path(scratch) / "marker"
            env = {**os.environ, "GRAVIOLA_SHIM_MARKER": str(marker)}
            env.pop("NODE_OPTIONS", None)
            subprocess.run([reference, str(fixtures / "node-ocsp-server.js"),
                            str(fixtures), str(binary)], check=True, timeout=30, env=env)
            self.assertIn("rustls-client-handshake", marker.read_text().splitlines())
            for runtime in (reference, str(binary)):
                subprocess.run([runtime, str(fixtures / "node-ocsp-destroy.js"),
                                str(fixtures)], check=True, timeout=15, env=env)

    def test_server_ocsp_stapling_with_reference_client(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY",
            str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"),
        ))
        reference = os.environ.get("NODE_REFERENCE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        scratch_root = REPO_ROOT / ".work/tmp"
        scratch_root.mkdir(parents=True, exist_ok=True)
        fixtures = REPO_ROOT / "tests/fixtures/tls"
        with tempfile.TemporaryDirectory(dir=scratch_root) as scratch:
            marker = Path(scratch) / "marker"
            env = {**os.environ, "GRAVIOLA_SHIM_MARKER": str(marker)}
            env.pop("NODE_OPTIONS", None)
            subprocess.run([str(binary), str(fixtures / "node-ocsp-server.js"),
                            str(fixtures), reference], check=True, timeout=30, env=env)
            self.assertIn("rustls-server-handshake", marker.read_text().splitlines())

    def test_sni_callback_selects_certificate_and_client_trust(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY",
            str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"),
        ))
        if not binary.is_file():
            self.skipTest("native Node artifact not built")
        scratch_root = REPO_ROOT / ".work/tmp"
        scratch_root.mkdir(parents=True, exist_ok=True)
        fixtures = REPO_ROOT / "tests/fixtures/tls"
        with tempfile.TemporaryDirectory(dir=scratch_root) as scratch:
            marker = Path(scratch) / "marker"
            env = {**os.environ, "GRAVIOLA_SHIM_MARKER": str(marker), "NODE_RUSTLS_CONTRACT": "1"}
            env.pop("NODE_OPTIONS", None)
            subprocess.run([str(binary), str(fixtures / "node-sni-callback.js"),
                            str(fixtures), str(marker)], check=True, timeout=30, env=env)

    def test_sni_sessions_are_isolated_by_server_name(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY",
            str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"),
        ))
        reference = os.environ.get("NODE_REFERENCE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        openssl = binary.parent / "openssl-cli"
        if not openssl.is_file():
            self.skipTest("matching OpenSSL CLI is required")
        scratch_root = REPO_ROOT / ".work/tmp"
        scratch_root.mkdir(parents=True, exist_ok=True)
        fixtures = REPO_ROOT / "tests/fixtures/tls"
        script = fixtures / "node-sni-ticket-server.js"
        with tempfile.TemporaryDirectory(dir=scratch_root) as scratch:
            for server_binary in (reference, binary):
                with self.subTest(server=str(server_binary)):
                    session = Path(scratch) / "session.pem"
                    marker = Path(scratch) / "marker"
                    marker.unlink(missing_ok=True)
                    env = {**os.environ, "GRAVIOLA_SHIM_MARKER": str(marker)}
                    env.pop("NODE_OPTIONS", None)
                    with subprocess.Popen([str(server_binary), str(script), str(fixtures)],
                                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                          text=True, env=env) as server:
                        try:
                            assert server.stdout is not None
                            ready, _, _ = select.select([server.stdout], [], [], 10)
                            self.assertTrue(ready, "server did not report its port")
                            port = server.stdout.readline().strip()
                            self.assertTrue(port.isdecimal(), port)
                            for name, expected, session_option in (
                                ("localhost", "New", "-sess_out"),
                                ("localhost", "Reused", "-sess_in"),
                                ("other.test", "New", "-sess_in"),
                            ):
                                result = subprocess.run([
                                    str(openssl), "s_client", "-connect", f"127.0.0.1:{port}",
                                    "-tls1_2", "-servername", name, "-CAfile", str(fixtures / "rogue-ca.pem"),
                                    "-verify_hostname", "localhost", session_option, str(session),
                                ], input="", capture_output=True, text=True, timeout=15, check=True)
                                self.assertRegex(result.stdout, rf"\b{expected},")
                        finally:
                            if server.poll() is None:
                                server.terminate()
                            server.wait(timeout=10)
                    if server_binary == binary:
                        self.assertGreaterEqual(marker.read_text().splitlines().count("rustls-server-handshake"), 3)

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


class NodeCrlInteropTest(unittest.TestCase):
    def setUp(self):
        self.binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY",
            str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"),
        ))
        self.reference = os.environ.get("NODE_REFERENCE")
        if not self.binary.is_file() or not self.reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        self.fixtures = REPO_ROOT / "tests/fixtures/tls/crl"
        self.script = REPO_ROOT / "tests/fixtures/tls/node-crl-interop.js"
        self.scratch_root = REPO_ROOT / ".work/tmp"
        self.scratch_root.mkdir(parents=True, exist_ok=True)

    def run_peer(self, server_binary, client_binary, mode, version, verdict, cert, crls, extra_env=None):
        with tempfile.TemporaryDirectory(dir=self.scratch_root) as scratch:
            marker = Path(scratch) / "marker"
            env = {**os.environ, **(extra_env or {}), "GRAVIOLA_SHIM_MARKER": str(marker)}
            env.pop("NODE_OPTIONS", None)
            args = [str(self.script), str(self.fixtures), mode, version, verdict, cert, crls]
            with subprocess.Popen([server_binary, args[0], "server", *args[1:]],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env) as server:
                try:
                    assert server.stdout is not None and server.stderr is not None
                    ready, _, _ = select.select([server.stdout], [], [], 10)
                    self.assertTrue(ready, "server did not report a port")
                    line = server.stdout.readline().strip()
                    self.assertTrue(line.startswith("PORT "), line)
                    client = subprocess.run([client_binary, args[0], "client", *args[1:], line.removeprefix("PORT ")],
                                            capture_output=True, text=True, check=True, timeout=15, env=env)
                    remaining, errors = server.communicate(timeout=15)
                    self.assertEqual(server.returncode, 0, errors)
                finally:
                    if server.poll() is None:
                        server.terminate()
                        server.wait(timeout=10)
            output = client.stdout if mode == "client-verifies" else remaining
            records = [line for line in output.splitlines() if line.startswith("RESULT ")]
            self.assertEqual(len(records), 1, (output, client.stderr, errors))
            marks = marker.read_text().splitlines() if marker.exists() else []
            return json.loads(records[0].removeprefix("RESULT ")), marks

    def assert_verdict(self, result, mode, verdict, expected):
        if expected and verdict == "strict":
            self.assertTrue(result.get("rejected"), result)
            if mode == "client-verifies":
                self.assertEqual(result.get("error"), expected, result)
        else:
            self.assertEqual(result.get("authorized"), expected is None, result)
            self.assertEqual(result.get("error"), expected, result)

    def test_crls_match_reference_for_both_peers(self):
        cases = (("good", "revoked-crl.pem", None),
                 ("revoked", "revoked-crl.pem", "CERT_REVOKED"),
                 ("revoked", "future.pem", "CRL_NOT_YET_VALID"),
                 ("revoked", "expired.pem", "CRL_HAS_EXPIRED"),
                 ("revoked", "bad-signature.pem", "CRL_SIGNATURE_FAILURE"),
                 ("revoked", "earlier.pem,revoked-crl.pem", "CERT_REVOKED"),
                 ("chain", "intermediate-crl.pem", "UNABLE_TO_GET_CRL"),
                 ("chain", "intermediate-crl.pem,earlier.pem", None),
                 ("chain", "intermediate-crl.pem,root-revoked-intermediate.pem", "CERT_REVOKED"))
        for version in ("TLSv1.2", "TLSv1.3"):
            for mode in ("client-verifies", "server-verifies"):
                pairs = ((self.reference, str(self.binary)), (str(self.binary), str(self.binary))) if mode == "client-verifies" else (
                    (str(self.binary), self.reference), (str(self.binary), str(self.binary)))
                for verdict in ("strict", "relaxed"):
                    for cert, crls, expected in cases:
                        for server, client in pairs:
                            with self.subTest(version=version, mode=mode, verdict=verdict, cert=cert, crls=crls, server=server):
                                result, marks = self.run_peer(server, client, mode, version, verdict, cert, crls)
                                self.assert_verdict(result, mode, verdict, expected)
                                if expected is None:
                                    if server == str(self.binary):
                                        self.assertIn("rustls-server-handshake", marks)
                                    if client == str(self.binary):
                                        self.assertIn("rustls-client-handshake", marks)

    def test_ca_only_sni_contexts_keep_distinct_crls(self):
        script = REPO_ROOT / "tests/fixtures/tls/node-crl-sni.js"
        for version in ("TLSv1.2", "TLSv1.3"):
            for server, client in ((self.reference, str(self.binary)), (str(self.binary), self.reference),
                                   (str(self.binary), str(self.binary))):
                with self.subTest(version=version, server=server, client=client):
                    with tempfile.TemporaryDirectory(dir=self.scratch_root) as scratch:
                        marker = Path(scratch) / "marker"
                        env = {**os.environ, "GRAVIOLA_SHIM_MARKER": str(marker)}
                        env.pop("NODE_OPTIONS", None)
                        subprocess.run([server, str(script), str(self.fixtures), client, version],
                                       check=True, timeout=30, env=env)
                        marks = marker.read_text().splitlines()
                        if server == str(self.binary):
                            self.assertIn("rustls-server-handshake", marks)
                        if client == str(self.binary):
                            self.assertIn("rustls-client-handshake", marks)

    def test_ca_true_exact_anchors_verify_crls(self):
        cases = (("direct-clean-crl.pem", None), ("direct-revoked-crl.pem", "CERT_REVOKED"),
                 ("direct-future-crl.pem", "CRL_NOT_YET_VALID"), ("direct-expired-crl.pem", "CRL_HAS_EXPIRED"),
                 ("direct-bad-signature.pem", "CRL_SIGNATURE_FAILURE"), ("earlier.pem", "UNABLE_TO_GET_CRL"))
        for version in ("TLSv1.2", "TLSv1.3"):
            for mode in ("client-verifies", "server-verifies"):
                candidate = (self.reference, str(self.binary)) if mode == "client-verifies" else (str(self.binary), self.reference)
                cert = "direct" if mode == "client-verifies" else "direct-client"
                for verdict in ("strict", "relaxed"):
                    for crl, expected in cases:
                        for server, client in ((self.reference, self.reference), candidate):
                            with self.subTest(version=version, mode=mode, verdict=verdict, crl=crl, server=server):
                                result, marks = self.run_peer(server, client, mode, version, verdict, cert, crl)
                                self.assert_verdict(result, mode, verdict, expected)
                                if (server, client) == candidate and (verdict == "relaxed" or expected is None):
                                    tag = "rustls-client-handshake" if mode == "client-verifies" else "rustls-server-handshake"
                                    self.assertIn(tag, marks)

    def test_exact_anchor_constraints_remain_enforced(self):
        for version in ("TLSv1.2", "TLSv1.3"):
            for mode in ("client-verifies", "server-verifies"):
                wrong_purpose = "direct-client" if mode == "client-verifies" else "direct"
                cases = (("direct-expired", "direct-clean-crl.pem", "CERT_HAS_EXPIRED", "CERT_HAS_EXPIRED"),
                         ("direct-nonself", "direct-clean-crl.pem", "UNABLE_TO_VERIFY_LEAF_SIGNATURE", "UNABLE_TO_VERIFY_LEAF_SIGNATURE"),
                         (wrong_purpose, "direct-clean-crl.pem", "INVALID_PURPOSE", "INVALID_PURPOSE"),
                         ("direct-keyCertSign", "direct-clean-crl.pem", "UNSPECIFIED", "INVALID_PURPOSE"),
                         ("direct-constraint", "direct-constraint-crl.pem", None, "UNSPECIFIED"),
                         ("direct-badsig", "direct-clean-crl.pem", None if mode == "client-verifies" else "INVALID_PURPOSE", "CERT_SIGNATURE_FAILURE"))
                candidate = (self.reference, str(self.binary)) if mode == "client-verifies" else (str(self.binary), self.reference)
                for verdict in ("strict", "relaxed"):
                    for cert, crl, reference_error, candidate_error in cases:
                        for pair, expected in (((self.reference, self.reference), reference_error), (candidate, candidate_error)):
                            with self.subTest(version=version, mode=mode, verdict=verdict, cert=cert, candidate=pair == candidate):
                                result, _ = self.run_peer(*pair, mode, version, verdict, cert, crl)
                                self.assert_verdict(result, mode, verdict, expected)

    def test_exact_anchor_still_checks_hostname(self):
        for version in ("TLSv1.2", "TLSv1.3"):
            for verdict in ("strict", "relaxed"):
                for client in (self.reference, str(self.binary)):
                    with self.subTest(version=version, verdict=verdict, client=client):
                        result, _ = self.run_peer(self.reference, client, "client-verifies", version, verdict,
                                                  "direct", "direct-clean-crl.pem", {"NODE_CRL_HOST": "wrong.test"})
                        self.assert_verdict(result, "client-verifies", verdict, "ERR_TLS_CERT_ALTNAME_INVALID")

    def test_malformed_crl_bundle_is_rejected(self):
        script = ("const fs=require('fs'),tls=require('tls');"
                  "try{tls.createSecureContext({ca:fs.readFileSync(process.argv[1]),"
                  "crl:fs.readFileSync(process.argv[2],'utf8')+fs.readFileSync(process.argv[3],'utf8')});"
                  "console.log('ok')}catch(error){console.log(error.code)}")
        for binary in (self.reference, str(self.binary)):
            with self.subTest(binary=binary):
                result = subprocess.run([binary, "-e", script, str(self.fixtures / "ca.pem"),
                                         str(self.fixtures / "earlier.pem"),
                                         str(self.fixtures / "malformed-block.pem")],
                                        capture_output=True, text=True, check=True, timeout=15)
                self.assertEqual(result.stdout.strip(), "ERR_CRYPTO_OPERATION_FAILED")

    def test_default_ca_file_crl_sentinel_is_rejected(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY",
            str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"),
        ))
        reference = os.environ.get("NODE_REFERENCE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        fixtures = REPO_ROOT / "tests/fixtures/tls/crl"
        server_script = REPO_ROOT / "tests/fixtures/tls/node-crl-interop.js"
        client_script = REPO_ROOT / "tests/fixtures/tls/node-crl-default-client.js"
        scratch_root = REPO_ROOT / ".work/tmp"
        scratch_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch_root) as scratch:
            temp = Path(scratch)
            ca_only = temp / "ca.pem"
            ca_and_crl = temp / "ca-crl.pem"
            ca_only.write_bytes((fixtures / "ca.pem").read_bytes())
            ca_and_crl.write_bytes(ca_only.read_bytes() + (fixtures / "revoked-crl.pem").read_bytes())
            for trust_file in (ca_only, ca_and_crl):
                for client_binary in (reference, str(binary)):
                    with self.subTest(file=trust_file.name, client=client_binary):
                        marker = temp / "marker"
                        marker.unlink(missing_ok=True)
                        env = {**os.environ, "SSL_CERT_FILE": str(trust_file), "SSL_CERT_DIR": str(temp),
                               "GRAVIOLA_SHIM_MARKER": str(marker)}
                        env.pop("NODE_OPTIONS", None)
                        env.pop("NODE_EXTRA_CA_CERTS", None)
                        args = [str(server_script), "server", str(fixtures), "client-verifies",
                                "TLSv1.3", "strict", "good", ""]
                        with subprocess.Popen([reference, *args], stdout=subprocess.PIPE,
                                              stderr=subprocess.PIPE, text=True, env=env) as server:
                            try:
                                assert server.stdout is not None
                                ready, _, _ = select.select([server.stdout], [], [], 10)
                                self.assertTrue(ready, "server did not report a port")
                                line = server.stdout.readline().strip()
                                self.assertTrue(line.startswith("PORT "), line)
                                client = subprocess.run([client_binary, "--use-openssl-ca", str(client_script),
                                                         line.removeprefix("PORT ")], capture_output=True,
                                                        text=True, check=True, timeout=15, env=env)
                                server.communicate(timeout=15)
                            finally:
                                if server.poll() is None:
                                    server.terminate()
                                    server.wait(timeout=10)
                        if client_binary == str(binary) and trust_file == ca_and_crl:
                            self.assertIn("Cannot read CRLs from the OpenSSL default CA file", client.stdout)
                        else:
                            self.assertIn("RESULT ok", client.stdout)
                        if client_binary == str(binary) and trust_file == ca_only:
                            self.assertIn("rustls-client-handshake", marker.read_text().splitlines())


if __name__ == "__main__":
    unittest.main()
