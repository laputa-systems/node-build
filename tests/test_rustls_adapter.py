import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Literal
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from buildsys import rustls_adapter

PAYLOAD_SIZE = 100000
TLS13 = "0x0304"
CERT_UNKNOWN_ISSUER = "7126"
CERT_BAD_SIGNATURE = "7127"
CERT_NOT_VALID_FOR_NAME = "7128"
VERIFIED = "ok"
ALERT_CODES = range(7200, 7235)
RUSTLS_PLAINTEXT_LIMIT = 16 * 1024


class LoopbackTest(unittest.TestCase):
    binary: Path

    @classmethod
    def setUpClass(cls):
        reason = rustls_adapter.unavailable_reason(REPO_ROOT)
        if reason is not None:
            raise unittest.SkipTest(reason)
        cls.binary = rustls_adapter.build_loopback(REPO_ROOT)

    def run_case(self, *, roots: str, chain: str, key: str, server_name: str,
                 alpn: str | None = None,
                 server_close: Literal["notify", "abrupt"] = "notify",
                 verify: Literal["enforce", "record"] = "enforce",
                 connections: int = 1, marker: Path | None = None,
                 sni: Literal["send", "omit"] = "send",
                 versions: Literal["both", "12", "13"] = "both",
                 cipher: str | None = None) -> dict[str, str]:
        fixtures = rustls_adapter.fixtures_dir(REPO_ROOT)
        return rustls_adapter.run_loopback(
            self.binary, ca=fixtures / roots, cert=fixtures / chain, key=fixtures / key,
            server_name=server_name, alpn=alpn, server_close=server_close,
            verify=verify, connections=connections, marker=marker, sni=sni, versions=versions, cipher=cipher,
        )

    def assert_echoed(self, report: dict[str, str], connection: int = 1) -> None:
        suffix = "" if connection == 1 else str(connection)
        client, server = f"client{suffix}.", f"server{suffix}."
        self.assertNotIn(client + "error", report, report)
        self.assertEqual(report[client + "handshake"], "complete", report)
        self.assertEqual(report[client + "protocol"], TLS13, report)
        self.assertEqual(report[client + "early_accepted"], str(PAYLOAD_SIZE // 2), report)
        self.assertGreater(int(report[client + "largest_feed"]), 2 * RUSTLS_PLAINTEXT_LIMIT,
                           report)
        self.assertEqual(report[client + "received"], str(PAYLOAD_SIZE), report)
        self.assertEqual(report[client + "echo"], "match", report)
        self.assertEqual(report[client + "close"], "clean", report)
        self.assertEqual(report[server + "received"], str(PAYLOAD_SIZE), report)
        self.assertEqual(report[server + "close_notify"], "1", report)

    def assert_verdict(self, report: dict[str, str], *, chain: str, name: str,
                       connection: int = 1) -> None:
        client = "client." if connection == 1 else f"client{connection}."
        self.assertEqual(report[client + "verdict_chain"], chain, report)
        self.assertEqual(report[client + "verdict_name"], name, report)
        self.assertEqual(report[client + "peer_chain"], "match", report)

    def assert_rejected(self, report: dict[str, str], code: str) -> None:
        self.assertEqual(report["client.handshake"], "failed", report)
        self.assertEqual(report["client.error_code"], code, report)
        self.assertEqual(report["client.error_cert"], "1", report)
        self.assertIn("invalid peer certificate", report["client.error"], report)
        self.assertEqual(report["client.received"], "0", report)
        self.assertEqual(report["server.received"], "0", report)
        self.assertIn(int(report["server.error_code"]), ALERT_CODES, report)
        self.assertEqual(report["client.verdict_chain"], "unavailable", report)
        self.assertEqual(report["client.verdict_name"], "unavailable", report)

    def test_trusted_server_handshake_and_echo(self):
        report = self.run_case(roots="ca.pem", chain="server.pem", key="server-key.pem",
                               server_name="localhost", alpn="http/1.1")
        self.assert_echoed(report)
        self.assertEqual(report["client.alpn"], "http/1.1", report)
        self.assert_verdict(report, chain=VERIFIED, name=VERIFIED)

    def test_directly_trusted_server_certificate_still_checks_identity_and_purpose(self):
        for verify in ("enforce", "record"):
            for certificate, hostname, expected in (
                ("direct-serverAuth.pem", "localhost", "ok"),
                ("direct-serverAuth.pem", "wrong.test", CERT_NOT_VALID_FOR_NAME),
                ("direct-clientAuth.pem", "localhost", "7129"),
                ("direct-keyCertSign.pem", "localhost", "7129"),
                ("direct-expired.pem", "localhost", "7122"),
                ("direct-nonself.pem", "localhost", CERT_UNKNOWN_ISSUER),
                ("direct-badsig.pem", "localhost", CERT_BAD_SIGNATURE),
            ):
                with self.subTest(verify=verify, certificate=certificate, hostname=hostname):
                    report = self.run_case(roots=certificate, chain=certificate,
                                           key="direct-key.pem", server_name=hostname, verify=verify)
                    if expected == "ok":
                        self.assert_echoed(report)
                        self.assert_verdict(report, chain="ok", name="ok")
                    elif verify == "enforce":
                        self.assert_rejected(report, expected)
                    else:
                        self.assert_echoed(report)
                        chain = "ok" if expected == CERT_NOT_VALID_FOR_NAME else expected
                        name = expected if expected == CERT_NOT_VALID_FOR_NAME else "ok"
                        self.assert_verdict(report, chain=chain, name=name)

    def test_direct_anchor_requires_exact_trusted_certificate(self):
        for verify in ("enforce", "record"):
            with self.subTest(verify=verify):
                report = self.run_case(roots="direct-clientAuth.pem", chain="direct-serverAuth.pem",
                                       key="direct-key.pem", server_name="localhost", verify=verify)
                if verify == "enforce":
                    self.assertEqual(report["client.handshake"], "failed", report)
                    self.assertNotEqual(report["client.error_code"], "0", report)
                else:
                    self.assert_echoed(report)
                    self.assertNotEqual(report["client.verdict_chain"], "ok", report)

    def test_marker_records_only_completed_client_handshakes(self):
        scratch_root = REPO_ROOT / ".work" / "tmp"
        scratch_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch_root) as scratch:
            marker = Path(scratch) / "marker"
            rejected = self.run_case(roots="ca.pem", chain="rogue-server.pem",
                                     key="rogue-server-key.pem", server_name="localhost",
                                     marker=marker)
            self.assert_rejected(rejected, CERT_UNKNOWN_ISSUER)
            self.assertFalse(marker.exists())
            accepted = self.run_case(roots="ca.pem", chain="server.pem", key="server-key.pem",
                                     server_name="localhost", marker=marker)
            self.assert_echoed(accepted)
            self.assertEqual(marker.read_text().splitlines(), ["rustls-client-handshake"])

    def test_cipher_suite_can_be_restricted(self):
        report = self.run_case(roots="ca.pem", chain="server.pem", key="server-key.pem",
                               server_name="localhost", versions="13", cipher="1302")
        self.assert_echoed(report)
        self.assertEqual(report["client.cipher"], "TLS13_AES_256_GCM_SHA384", report)

    def test_protocol_versions_can_be_restricted(self):
        for versions, expected in (("12", "0x0303"), ("13", "0x0304")):
            with self.subTest(versions=versions):
                report = self.run_case(roots="ca.pem", chain="server.pem", key="server-key.pem",
                                       server_name="localhost", versions=versions)
                self.assertNotIn("client.error", report, report)
                self.assertEqual(report["client.handshake"], "complete", report)
                self.assertEqual(report["client.protocol"], expected, report)
                self.assertEqual(report["client.echo"], "match", report)

    def test_sni_can_be_omitted_without_disabling_name_verification(self):
        for sni, expected in (("send", "localhost"), ("omit", "")):
            with self.subTest(sni=sni):
                report = self.run_case(roots="ca.pem", chain="server.pem", key="server-key.pem",
                                       server_name="localhost", sni=sni)
                self.assert_echoed(report)
                self.assertEqual(report["server.server_name"], expected)
                self.assert_verdict(report, chain=VERIFIED, name=VERIFIED)
        report = self.run_case(roots="ca.pem", chain="server.pem", key="server-key.pem",
                               server_name="wrong.test", sni="omit")
        self.assert_rejected(report, CERT_NOT_VALID_FOR_NAME)

    def test_empty_roots_reject_strict_and_record_untrusted_verdict(self):
        scratch_root = REPO_ROOT / ".work" / "tmp"
        scratch_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch_root) as scratch:
            empty = Path(scratch) / "empty.pem"
            empty.write_text("")
            fixtures = rustls_adapter.fixtures_dir(REPO_ROOT)
            def run(verify: Literal["enforce", "record"], key: str) -> dict[str, str]:
                return rustls_adapter.run_loopback(
                    self.binary, ca=empty, cert=fixtures / "server.pem", key=fixtures / key,
                    server_name="localhost", verify=verify,
                )
            self.assert_rejected(run("enforce", "server-key.pem"), CERT_UNKNOWN_ISSUER)
            recorded = run("record", "server-key.pem")
            self.assert_echoed(recorded)
            self.assert_verdict(recorded, chain=CERT_UNKNOWN_ISSUER, name=VERIFIED)
            self.assert_rejected(run("record", "rogue-server-key.pem"), CERT_BAD_SIGNATURE)

    def test_untrusted_issuer_is_rejected(self):
        report = self.run_case(roots="ca.pem", chain="rogue-server.pem",
                               key="rogue-server-key.pem", server_name="localhost")
        self.assert_rejected(report, CERT_UNKNOWN_ISSUER)

    def test_untrusted_chain_verifies_against_its_own_root(self):
        report = self.run_case(roots="rogue-ca.pem", chain="rogue-server.pem",
                               key="rogue-server-key.pem", server_name="localhost")
        self.assert_echoed(report)
        self.assertEqual(report["client.alpn"], "", report)

    def test_abrupt_close_reports_truncation_after_all_data(self):
        report = self.run_case(roots="ca.pem", chain="server.pem", key="server-key.pem",
                               server_name="localhost", server_close="abrupt")
        self.assertNotIn("client.error", report, report)
        self.assertGreater(int(report["client.largest_feed"]), 2 * RUSTLS_PLAINTEXT_LIMIT, report)
        self.assertEqual(report["client.received"], str(PAYLOAD_SIZE), report)
        self.assertEqual(report["client.echo"], "match", report)
        self.assertEqual(report["client.close"], "truncated", report)
        self.assertEqual(report["server.close_notify"], "0", report)

    def test_hostname_mismatch_is_rejected(self):
        report = self.run_case(roots="ca.pem", chain="server.pem", key="server-key.pem",
                               server_name="wrong.test")
        self.assert_rejected(report, CERT_NOT_VALID_FOR_NAME)

    def test_record_mode_completes_untrusted_issuer_and_reports_chain(self):
        report = self.run_case(roots="ca.pem", chain="rogue-server.pem",
                               key="rogue-server-key.pem", server_name="localhost",
                               verify="record")
        self.assert_echoed(report)
        self.assert_verdict(report, chain=CERT_UNKNOWN_ISSUER, name=VERIFIED)

    def test_record_mode_completes_hostname_mismatch_and_reports_name(self):
        report = self.run_case(roots="ca.pem", chain="server.pem", key="server-key.pem",
                               server_name="wrong.test", verify="record")
        self.assert_echoed(report)
        self.assert_verdict(report, chain=VERIFIED, name=CERT_NOT_VALID_FOR_NAME)

    def test_record_mode_reports_chain_and_name_failures_together(self):
        report = self.run_case(roots="ca.pem", chain="rogue-server.pem",
                               key="rogue-server-key.pem", server_name="wrong.test",
                               verify="record")
        self.assert_echoed(report)
        self.assert_verdict(report, chain=CERT_UNKNOWN_ISSUER, name=CERT_NOT_VALID_FOR_NAME)

    def test_record_mode_verifies_every_handshake_of_a_shared_context(self):
        report = self.run_case(roots="ca.pem", chain="server.pem", key="server-key.pem",
                               server_name="localhost", verify="record", connections=2)
        for connection in (1, 2):
            with self.subTest(connection=connection):
                self.assert_echoed(report, connection)
                self.assert_verdict(report, chain=VERIFIED, name=VERIFIED,
                                    connection=connection)

    def test_server_without_its_certificate_key_fails_in_both_modes(self):
        for verify in ("enforce", "record"):
            with self.subTest(verify=verify):
                report = self.run_case(roots="ca.pem", chain="server.pem",
                                       key="rogue-server-key.pem", server_name="localhost",
                                       verify=verify)
                self.assert_rejected(report, CERT_BAD_SIGNATURE)
                self.assertEqual(report["client.peer_chain"], "absent", report)


class HarnessTest(unittest.TestCase):
    def test_native_target_selects_archive_and_system_libraries(self):
        def unwind(target):
            return Path(f"/sysroot/lib/rustlib/{target}/lib/self-contained/libunwind.a")

        for target, libc, expected in (
            ("aarch64-apple-darwin", ("", ""), ("-framework", "Security", "-framework", "CoreFoundation", "-liconv")),
            ("aarch64-unknown-linux-musl", ("musl", "1.2.6"), (str(unwind("aarch64-unknown-linux-musl")), "-lc")),
            ("x86_64-unknown-linux-musl", ("musl", "1.2.6"), (str(unwind("x86_64-unknown-linux-musl")), "-lc")),
        ):
            with self.subTest(target=target), patch.object(rustls_adapter.targets, "native_target", return_value=SimpleNamespace(triple=target)), \
                    patch.object(rustls_adapter.platform, "libc_ver", return_value=libc), \
                    patch.object(rustls_adapter.crypto_shim, "self_contained_unwind", side_effect=unwind):
                self.assertEqual(rustls_adapter.host_libraries(), expected)
                self.assertEqual(rustls_adapter.archive_path(REPO_ROOT),
                                 REPO_ROOT / "build" / "crypto-shim" / target / "libgraviola_node_shim.a")

    def test_glibc_host_does_not_try_musl_archive(self):
        with patch.object(rustls_adapter.targets, "native_target", return_value=SimpleNamespace(triple="aarch64-unknown-linux-musl")), \
                patch.object(rustls_adapter.platform, "libc_ver", return_value=("glibc", "2.39")):
            self.assertIsNone(rustls_adapter.host_libraries())
            self.assertIsNotNone(rustls_adapter.unavailable_reason(REPO_ROOT))
            with self.assertRaises(rustls_adapter.AdapterError):
                rustls_adapter.archive_path(REPO_ROOT)

    def test_missing_archive_skips_with_build_instruction(self):
        if rustls_adapter.host_libraries() is None or shutil.which("clang++") is None:
            self.skipTest("host cannot link the loopback driver")
        scratch_root = REPO_ROOT / ".work" / "tmp"
        scratch_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch_root) as scratch:
            reason = rustls_adapter.unavailable_reason(Path(scratch))
            with self.assertRaises(rustls_adapter.AdapterError):
                rustls_adapter.build_loopback(Path(scratch))
        self.assertIsNotNone(reason)
        assert reason is not None
        self.assertIn("build.py rustls-ffi", reason)

    def test_parses_key_value_lines(self):
        self.assertEqual(
            rustls_adapter.parse_report("client.handshake=complete\nclient.error=a=b\n"),
            {"client.handshake": "complete", "client.error": "a=b"},
        )

    def test_rejects_malformed_and_duplicate_lines(self):
        for text in ("client.handshake\n", "a=1\na=2\n"):
            with self.subTest(text=text), self.assertRaises(rustls_adapter.AdapterError):
                rustls_adapter.parse_report(text)


if __name__ == "__main__":
    unittest.main()
