import os
import select
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))
from buildsys import rustls_adapter


class NodeTicketTest(unittest.TestCase):
    def test_cluster_serves_tls_without_exporting_ticket_keys(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY", str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node")
        ))
        if not binary.is_file():
            self.skipTest("native Node artifact not built")
        subprocess.run([str(binary), str(REPO_ROOT / "tests/fixtures/tls/node-cluster-ticket-keys.js")],
                       check=True, timeout=15)

    def test_default_session_context_does_not_use_sha1(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY", str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node")
        ))
        if not binary.is_file():
            self.skipTest("native Node artifact not built")
        subprocess.run([str(binary), str(REPO_ROOT / "tests/fixtures/tls/node-session-context.js")],
                       check=True, timeout=10)

    def test_server_resumes_stateless_ticket_across_connections(self):
        binary = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY", str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node")
        ))
        if not binary.is_file():
            self.skipTest("native Node artifact not built")
        reason = rustls_adapter.unavailable_reason(REPO_ROOT)
        if reason is not None:
            self.skipTest(reason)
        headers = rustls_adapter.header_dir(REPO_ROOT)
        libraries = rustls_adapter.host_libraries()
        assert headers is not None and libraries is not None
        client = REPO_ROOT / "build/rustls-adapter/node-ticket-client"
        client.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run([
            "clang++", "-std=c++20", "-O1", "-Wall", "-Wextra", "-Werror",
            "-fno-exceptions", "-fno-rtti", "-pthread", "-I", str(REPO_ROOT / "tls"),
            "-I", str(headers), *(str(REPO_ROOT / "tls" / name) for name in
                                ("rustls_client.cc", "rustls_identity.cc", "trust_store.cc")),
            str(REPO_ROOT / "tests/tls/node_ticket_client.cc"),
            str(rustls_adapter.archive_path(REPO_ROOT)), *libraries, "-o", str(client),
        ], check=True, timeout=300)
        scratch_root = REPO_ROOT / ".work/tmp"
        scratch_root.mkdir(parents=True, exist_ok=True)
        fixtures = rustls_adapter.fixtures_dir(REPO_ROOT)
        with tempfile.TemporaryDirectory(dir=scratch_root) as scratch:
            marker = Path(scratch) / "marker"
            env = {**os.environ, "GRAVIOLA_SHIM_MARKER": str(marker)}
            with subprocess.Popen([str(binary), str(fixtures / "node-ticket-server.js"), str(fixtures)],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env) as server:
                try:
                    assert server.stdout is not None
                    ready, _, _ = select.select([server.stdout], [], [], 10)
                    self.assertTrue(ready, "server did not report its ports")
                    ports = server.stdout.readline().strip().split()
                    self.assertEqual(len(ports), 5, ports)
                    self.assertTrue(all(port.isdecimal() for port in ports), ports)
                    subprocess.run([str(client), str(fixtures / "ca.pem"), *ports],
                                   check=True, timeout=30, env=env)
                finally:
                    if server.poll() is None:
                        server.terminate()
                    server.wait(timeout=10)
            marks = marker.read_text().splitlines()
            self.assertGreaterEqual(marks.count("rustls-server-handshake"), 13)
