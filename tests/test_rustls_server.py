import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from buildsys import rustls_adapter


class ServerLoopbackTest(unittest.TestCase):
    def test_owned_pkcs8_identity_and_mismatch(self):
        reason = rustls_adapter.unavailable_reason(REPO_ROOT)
        if reason is not None:
            self.skipTest(reason)
        headers = rustls_adapter.header_dir(REPO_ROOT)
        libraries = rustls_adapter.host_libraries()
        assert headers is not None and libraries is not None
        output = REPO_ROOT / "build/rustls-adapter/identity-der"
        output.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run([
            "clang++", "-std=c++20", "-O1", "-Wall", "-Wextra", "-Werror",
            "-fno-exceptions", "-fno-rtti", "-pthread", "-I", str(REPO_ROOT / "tls"),
            "-I", str(headers), *(str(REPO_ROOT / "tls" / name) for name in
                                ("rustls_client.cc", "rustls_identity.cc", "rustls_server.cc", "trust_store.cc")),
            str(REPO_ROOT / "tests/tls/identity_der.cc"),
            str(rustls_adapter.archive_path(REPO_ROOT)), *libraries, "-o", str(output),
        ], check=True, timeout=300)
        fixtures = REPO_ROOT / "tests/fixtures/tls"
        subprocess.run([str(output), str(fixtures / "ed25519-cert.pem"),
                        str(fixtures / "ed25519-key.der")], check=True, timeout=30)

    def test_stateless_ticket_resumes_without_session_storage(self):
        reason = rustls_adapter.unavailable_reason(REPO_ROOT)
        if reason is not None:
            self.skipTest(reason)
        headers = rustls_adapter.header_dir(REPO_ROOT)
        libraries = rustls_adapter.host_libraries()
        assert headers is not None and libraries is not None
        output = REPO_ROOT / "build/rustls-adapter/ticketer"
        output.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run([
            "clang++", "-std=c++20", "-O1", "-Wall", "-Wextra", "-Werror",
            "-fno-exceptions", "-fno-rtti", "-pthread", "-I", str(REPO_ROOT / "tls"),
            "-I", str(headers), str(REPO_ROOT / "tests/tls/ticketer.cc"),
            str(rustls_adapter.archive_path(REPO_ROOT)), *libraries, "-o", str(output),
        ], check=True, timeout=300)
        fixtures = rustls_adapter.fixtures_dir(REPO_ROOT)
        subprocess.run([
            str(output), *(str(fixtures / name) for name in
                           ("ca.pem", "server.pem", "server-key.pem")),
        ], check=True, timeout=60)

    def test_real_handshake_data_alpn_and_close(self):
        reason = rustls_adapter.unavailable_reason(REPO_ROOT)
        if reason is not None:
            self.skipTest(reason)
        headers = rustls_adapter.header_dir(REPO_ROOT)
        libraries = rustls_adapter.host_libraries()
        assert headers is not None and libraries is not None
        output = REPO_ROOT / "build/rustls-adapter/server-loopback"
        output.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run([
            "clang++", "-std=c++20", "-O1", "-Wall", "-Wextra", "-Werror",
            "-fno-exceptions", "-fno-rtti", "-pthread", "-I", str(REPO_ROOT / "tls"),
            "-I", str(headers), *(str(REPO_ROOT / "tls" / name) for name in
                                ("rustls_client.cc", "rustls_identity.cc", "rustls_server.cc", "trust_store.cc")),
            str(REPO_ROOT / "tests/tls/server_loopback.cc"),
            str(rustls_adapter.archive_path(REPO_ROOT)), *libraries, "-o", str(output),
        ], check=True, timeout=300)
        scratch_root = REPO_ROOT / ".work/tmp"
        scratch_root.mkdir(parents=True, exist_ok=True)
        fixtures = rustls_adapter.fixtures_dir(REPO_ROOT)
        with tempfile.TemporaryDirectory(dir=scratch_root) as scratch:
            marker = Path(scratch) / "marker"
            subprocess.run([
                str(output), *(str(fixtures / name) for name in
                               ("ca.pem", "server.pem", "server-key.pem", "rogue-server-key.pem",
                                "client-ca.pem", "client.pem", "client-key.pem")),
            ], check=True, timeout=60, env={**os.environ, "GRAVIOLA_SHIM_MARKER": str(marker)})
            marks = marker.read_text().splitlines()
            self.assertGreaterEqual(marks.count("rustls-client-handshake"), 4)
            self.assertEqual(marks.count("rustls-server-handshake"), 5)
