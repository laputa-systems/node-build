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
    def test_sni_and_alpn_certificate_getters_match_stock(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY",
            str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"),
        ))
        reference = os.environ.get("NODE_REFERENCE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        fixtures = REPO_ROOT / "tests/fixtures/tls"
        script = fixtures / "node-sni-certificate-observation.cjs"
        stock = json.loads(subprocess.check_output([reference, str(script), str(fixtures)], text=True, timeout=30))
        product = json.loads(subprocess.check_output([str(binary), str(script), str(fixtures)], text=True, timeout=30))
        self.assertEqual(product, stock)
        env = {**os.environ, "NODE_TEST_PENDING_KEY": "1"}
        subprocess.run([str(binary), str(script), str(fixtures)], env=env, check=True,
                       stdout=subprocess.DEVNULL, timeout=30)

    def test_owned_tls_transport_lifecycle_and_session_contract(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY",
            str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"),
        ))
        if not binary.is_file():
            self.skipTest("native Node artifact not built")
        fixtures = REPO_ROOT / "tests/fixtures/tls"
        subprocess.run([str(binary), str(fixtures / "node-owned-tls-transport.cjs"), str(fixtures)],
                       check=True, timeout=30)

    def test_alpn_certificate_selection_preserves_tls12_cipher(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY",
            str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"),
        ))
        reference = os.environ.get("NODE_REFERENCE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        script = REPO_ROOT / "tests/fixtures/tls/node-alpn-key-selection.cjs"
        for node in (reference, str(binary)):
            with self.subTest(node=node):
                subprocess.run([node, str(script), str(REPO_ROOT / "tests/fixtures"), reference],
                               check=True, timeout=60)

    def test_ecdh_groups_constrain_client_and_server(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY",
            str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"),
        ))
        reference = os.environ.get("NODE_REFERENCE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        fixtures = REPO_ROOT / "tests/fixtures"
        script = fixtures / "tls/node-kx-groups.cjs"
        for server in (reference, str(binary)):
            with self.subTest(server=server):
                env = {**os.environ, "NODE_GROUPS_RESTRICTED": "1"} if server == str(binary) else os.environ
                subprocess.run([server, str(script), str(fixtures), reference, str(binary)],
                               check=True, timeout=60, env=env)

    def test_disjoint_tls_versions_report_peer_protocol_alert(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY",
            str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"),
        ))
        reference = os.environ.get("NODE_REFERENCE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        fixtures = REPO_ROOT / "tests/fixtures"
        script = fixtures / "tls/node-version-alert.cjs"
        for server in (reference, str(binary)):
            with self.subTest(server=server):
                subprocess.run([server, str(script), str(fixtures), reference, str(binary)],
                               check=True, timeout=30)

    def test_alpn_mismatch_reports_local_and_peer_alerts(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY",
            str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"),
        ))
        reference = os.environ.get("NODE_REFERENCE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        fixtures = REPO_ROOT / "tests/fixtures"
        script = fixtures / "tls/node-alpn-alert.cjs"
        for server in (reference, str(binary)):
            with self.subTest(server=server):
                subprocess.run([server, str(script), str(fixtures), reference, str(binary)],
                               check=True, timeout=30)

    def test_configured_signature_schemes_and_shared_results(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY",
            str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"),
        ))
        reference = os.environ.get("NODE_REFERENCE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        fixtures = REPO_ROOT / "tests/fixtures"
        for server in (reference, str(binary)):
            with self.subTest(server=server):
                subprocess.run([server, str(fixtures / "tls/node-sigalgs.cjs"), str(fixtures),
                                reference, str(binary)], check=True, timeout=60)
                subprocess.run([server, str(fixtures / "tls/node-sigalgs-order.cjs"), str(fixtures),
                                reference], check=True, timeout=30)
        subprocess.run([str(binary), "-e", ("const assert=require('assert');const tls=require('tls');"
                        "assert.throws(()=>tls.createSecureContext({sigalgs:'ECDSA+SHA512'}),"
                        "{code:'ERR_CRYPTO_UNSUPPORTED_OPERATION'})")], check=True, timeout=10)

    def test_signature_list_validation_matches_pinned_stock(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY",
            str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"),
        ))
        reference = os.environ.get("NODE_REFERENCE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        script = REPO_ROOT / "tests/fixtures/tls/node-sigalg-validation.cjs"
        stock = json.loads(subprocess.check_output([reference, str(script)], text=True, timeout=20))
        product = json.loads(subprocess.check_output([str(binary), str(script)], text=True, timeout=20))
        self.assertEqual(len(stock), len(product))
        for expected, actual in zip(stock, product):
            with self.subTest(input=expected["input"]):
                self.assertEqual(actual["input"], expected["input"])
                if expected["result"] == "ok":
                    self.assertIn(actual["result"], ("ok", "ERR_CRYPTO_UNSUPPORTED_OPERATION"))
                else:
                    self.assertEqual(actual, expected)

    def test_configured_crls_check_peer_chain(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY",
            str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"),
        ))
        if not binary.is_file():
            self.skipTest("native Node artifact not built")
        fixtures = REPO_ROOT / "tests/fixtures/tls/crl"
        for mode in ("server", "server-record", "client-record", "client-required"):
            direct = "direct" if mode.startswith("server") else "direct-client"
            for name, crl, expected in (
                (direct, "direct-clean-crl.pem", "ok"),
                (direct, "direct-revoked-crl.pem", "CERT_REVOKED"),
                ("good", "revoked-crl.pem", "ok"),
                ("revoked", "revoked-crl.pem", "CERT_REVOKED"),
                ("chain", "intermediate-crl.pem", "UNABLE_TO_GET_CRL"),
                ("revoked", "expired.pem", "CRL_HAS_EXPIRED"),
                ("revoked", "future.pem", "CRL_NOT_YET_VALID"),
                ("revoked", "bad-signature.pem", "CRL_SIGNATURE_FAILURE"),
            ):
                with self.subTest(mode=mode, name=name, crl=crl):
                    result = subprocess.run(
                        [str(binary), str(fixtures.parent / "node-crl-reference.js"),
                         str(fixtures), mode, name, str(fixtures / crl)],
                        check=True, capture_output=True, text=True, timeout=15,
                    )
                    verdict = "rejected" if mode == "client-required" and expected != "ok" else expected
                    self.assertEqual(result.stdout.strip(), verdict)

    def test_default_ca_file_can_contain_inactive_crls(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY",
            str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"),
        ))
        if not binary.is_file():
            self.skipTest("native Node artifact not built")
        fixtures = REPO_ROOT / "tests/fixtures/tls/crl"
        scratch = REPO_ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            bundle = Path(directory) / "ca-and-crl.pem"
            bundle.write_bytes((fixtures / "ca.pem").read_bytes() +
                               (fixtures / "revoked-crl.pem").read_bytes())
            env = {**os.environ, "SSL_CERT_FILE": str(bundle), "SSL_CERT_DIR": ""}
            for mode in ("server-default-ca", "client-default-ca"):
                with self.subTest(mode=mode):
                    result = subprocess.run(
                        [str(binary), "--use-openssl-ca", str(fixtures.parent / "node-crl-reference.js"),
                         str(fixtures), mode, "revoked"],
                        check=True, capture_output=True, text=True, timeout=15, env=env,
                    )
                    self.assertEqual(result.stdout.strip(), "ok")

    def test_default_ca_file_snapshot_survives_context_detachment(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY",
            str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"),
        ))
        if not binary.is_file():
            self.skipTest("native Node artifact not built")
        fixtures = REPO_ROOT / "tests/fixtures/tls"
        scratch = REPO_ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            ca = Path(directory) / "ca.pem"
            env = {**os.environ, "SSL_CERT_FILE": str(ca), "SSL_CERT_DIR": ""}
            subprocess.run([str(binary), "--use-openssl-ca", str(fixtures / "node-default-ca-snapshot.js"),
                            str(fixtures), str(ca)], env=env, check=True, timeout=15)

    def test_negotiated_ephemeral_key_groups(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY",
            str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"),
        ))
        reference = os.environ.get("NODE_REFERENCE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        script = REPO_ROOT / "tests/fixtures/tls/node-ephemeral-key.cjs"
        for node in (reference, str(binary)):
            with self.subTest(node=node):
                subprocess.run([node, str(script), reference], check=True, timeout=30)

    def test_protocol_and_alpn_across_handshake_stages(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY",
            str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"),
        ))
        reference = os.environ.get("NODE_REFERENCE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        fixtures = REPO_ROOT / "tests/fixtures/tls"
        script = fixtures / "node-protocol-alpn.js"
        env = os.environ.copy()
        env.pop("NODE_OPTIONS", None)
        expected = json.loads(subprocess.check_output(
            [reference, str(script), str(fixtures)], env=env, text=True, timeout=30))
        golden = [["TLSv1.3", False]] * 4 + [
            ["TLSv1.3", False], ["TLSv1.2", False],
            ["TLSv1.3", False], ["TLSv1.2", False],
            ["TLSv1.3", False],
        ]
        for version in ("TLSv1.2", "TLSv1.3"):
            for protocol in (False, "\x00\x80\xff", "h2", "http/1.1"):
                golden.extend([[version, protocol], [version, protocol]])
        self.assertEqual(expected, golden)
        actual = json.loads(subprocess.check_output(
            [str(binary), str(script), str(fixtures)], env=env, text=True, timeout=30))
        self.assertEqual(actual, golden)

    def test_rsa_and_ec_identity_slots(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY",
            str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"),
        ))
        reference = os.environ.get("NODE_REFERENCE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        script = REPO_ROOT / "tests/fixtures/tls/node-rsa-identity-slots.cjs"
        for executable in (reference, str(binary)):
            with self.subTest(node=executable):
                subprocess.run([executable, str(script)], check=True, timeout=30)

    def test_owned_ed25519_identity_and_sni_chain(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY",
            str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"),
        ))
        if not binary.is_file():
            self.skipTest("native Node artifact not built")
        scratch = REPO_ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            marker = Path(directory) / "marker"
            env = {**os.environ, "GRAVIOLA_SHIM_MARKER": str(marker), "NODE_RUSTLS_CONTRACT": "1"}
            env.pop("NODE_OPTIONS", None)
            subprocess.run([str(binary), str(REPO_ROOT / "tests/fixtures/tls/owned-ed25519-identity.cjs")],
                           check=True, timeout=30, env=env)
            services = marker.read_text().splitlines()
            self.assertIn("ed25519-import-private-der", services)
            self.assertIn("ed25519-import-encrypted-der", services)
            self.assertIn("rustls-server-handshake", services)

    def test_dynamic_fragment_sizes_on_wire(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY",
            str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"),
        ))
        reference = os.environ.get("NODE_REFERENCE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        fixtures = REPO_ROOT / "tests/fixtures/tls"
        script = fixtures / "node-fragment-records.js"
        env = os.environ.copy()
        env.pop("NODE_OPTIONS", None)
        for executable in (reference, str(binary)):
            with self.subTest(node=executable):
                subprocess.run([executable, str(script), str(fixtures)],
                               check=True, timeout=30, env=env)
        upstream = REPO_ROOT / "build/src/node-v26.14.0/test/parallel/test-tls-max-send-fragment.js"
        if upstream.is_file():
            subprocess.run([str(binary), str(upstream)], check=True, timeout=30, env=env)

    def test_fragment_change_keeps_server_session_resumption(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY",
            str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"),
        ))
        reference = os.environ.get("NODE_REFERENCE")
        openssl = binary.parent / "openssl-cli"
        if not binary.is_file() or not reference or not openssl.is_file():
            self.skipTest("native Node, NODE_REFERENCE and matching openssl-cli are required")
        fixtures = REPO_ROOT / "tests/fixtures/tls"
        scratch_root = REPO_ROOT / ".work/tmp"
        scratch_root.mkdir(parents=True, exist_ok=True)
        env = os.environ.copy()
        env.pop("NODE_OPTIONS", None)
        with tempfile.TemporaryDirectory(dir=scratch_root) as scratch:
            for node in (reference, str(binary)):
                session = Path(scratch) / "session.pem"
                with self.subTest(node=node), subprocess.Popen(
                    [node, str(fixtures / "node-fragment-ticket-server.js"), str(fixtures)],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env,
                ) as server:
                    try:
                        assert server.stdout is not None
                        ready, _, _ = select.select([server.stdout], [], [], 10)
                        self.assertTrue(ready, "server did not report its port")
                        port = server.stdout.readline().strip()
                        self.assertTrue(port.isdecimal(), port)
                        for option, expected in (("-sess_out", "New"), ("-sess_in", "Reused")):
                            result = subprocess.run(
                                [str(openssl), "s_client", "-connect", f"127.0.0.1:{port}",
                                 "-tls1_2", "-servername", "localhost", "-CAfile", str(fixtures / "ca.pem"),
                                 "-verify_hostname", "localhost", option, str(session)],
                                input="", capture_output=True, text=True, timeout=15, check=True,
                            )
                            self.assertRegex(result.stdout, rf"\b{expected},")
                    finally:
                        if server.poll() is None:
                            server.terminate()
                        server.wait(timeout=10)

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
        self.assertEqual(expected[-1]["cipher"], {
            "name": "ECDHE-ECDSA-AES256-GCM-SHA384",
            "standardName": "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            "version": "TLSv1.2",
        })

    def test_cipher_expression_validation_matches_pinned_stock(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY",
            str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"),
        ))
        reference = os.environ.get("NODE_REFERENCE")
        if not binary.is_file() or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        script = REPO_ROOT / "tests/fixtures/tls/node-cipher-validation.cjs"
        stock = json.loads(subprocess.check_output([reference, str(script)], text=True, timeout=30))
        product = json.loads(subprocess.check_output([str(binary), str(script)], text=True, timeout=30))
        self.assertEqual(stock["expressions"], product["expressions"])
        for expression, expected, actual in zip(stock["expressions"], stock["result"], product["result"]):
            with self.subTest(expression=expression):
                self.assertEqual(actual, expected)
        subprocess.run([str(binary), "-e", ("const assert=require('assert');const tls=require('tls');"
                        "assert.throws(()=>tls.createSecureContext().context.setCiphers('HIGH:NOTREAL'),"
                        "{code:'ERR_CRYPTO_OPERATION_FAILED'})")], check=True, timeout=10)

    def test_owned_cipher_and_version_options_remain_transactional(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY",
            str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"),
        ))
        if not binary.is_file():
            self.skipTest("native Node artifact not built")
        fixtures = REPO_ROOT / "tests/fixtures/tls"
        subprocess.run([str(binary), str(fixtures / "node-owned-tls-options.cjs"), str(fixtures)],
                       check=True, timeout=30)

    def test_retired_context_options_are_transactional(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY",
            str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"),
        ))
        if not binary.is_file():
            self.skipTest("native Node artifact not built")
        fixtures = REPO_ROOT / "tests/fixtures/tls"
        env = os.environ.copy()
        env.pop("NODE_OPTIONS", None)
        subprocess.run([str(binary), str(fixtures / "node-retire-context-options.js"), str(fixtures)],
                       check=True, timeout=30, env=env)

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

    def test_bundled_roots_load_like_reference(self):
        binary = os.environ.get("NODE_BUILD_TEST_BINARY")
        reference = os.environ.get("NODE_REFERENCE")
        if not binary or not reference:
            self.skipTest("native Node and pinned reference are required")
        script = ("const tls=require('node:tls'), crypto=require('node:crypto');"
                  "const ctx=tls.createSecureContext({ca:[]});ctx.context.addRootCerts();"
                  "const roots=tls.getCACertificates('bundled');"
                  "console.log(roots.length,crypto.createHash('sha256').update(roots.join('')).digest('hex'));")
        env = os.environ.copy()
        for name in ("NODE_OPTIONS", "NODE_EXTRA_CA_CERTS", "NODE_USE_SYSTEM_CA"):
            env.pop(name, None)
        results = [subprocess.check_output([node, '--use-bundled-ca', '-e', script], env=env, text=True, timeout=30)
                   for node in (reference, binary)]
        self.assertEqual(results[0], results[1])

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


if __name__ == "__main__":
    unittest.main()
