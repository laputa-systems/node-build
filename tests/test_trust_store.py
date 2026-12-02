import re
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from buildsys import rustls_adapter


class TrustStoreTest(unittest.TestCase):
    def test_roots_and_precedence(self):
        reason = rustls_adapter.unavailable_reason(REPO_ROOT)
        if reason is not None:
            self.skipTest(reason)
        headers = rustls_adapter.header_dir(REPO_ROOT)
        libraries = rustls_adapter.host_libraries()
        assert headers is not None and libraries is not None
        output = REPO_ROOT / "build" / "trust-store" / "contract"
        output.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run([
            "clang++", "-std=c++20", "-O1", "-Wall", "-Wextra", "-Werror",
            "-fno-exceptions", "-fno-rtti", "-pthread", "-I", str(REPO_ROOT / "tls"),
            "-I", str(headers), str(REPO_ROOT / "tls" / "trust_store.cc"),
            str(REPO_ROOT / "tests" / "tls" / "trust_store.cc"),
            str(rustls_adapter.archive_path(REPO_ROOT)), *libraries, "-o", str(output),
        ], check=True, timeout=300)
        fixtures = rustls_adapter.fixtures_dir(REPO_ROOT)
        arguments = [str(output), *(str(fixtures / name) for name in (
            "ca.pem", "rogue-ca.pem", "server.pem", "server-key.pem",
            "rogue-server.pem", "rogue-server-key.pem",
        ))]
        header = REPO_ROOT / "build" / "src" / "node-v26.14.0" / "src" / "node_root_certs.h"
        if header.is_file():
            fragments = re.findall(r'^"([^"\\]*(?:\\.[^"\\]*)*)"',
                                   header.read_text(), re.MULTILINE)
            pem = output.parent / "node-roots.pem"
            pem.write_text("".join(fragment.replace(r"\n", "\n") for fragment in fragments))
            arguments.append(str(pem))
        subprocess.run(arguments, check=True, timeout=60)


if __name__ == "__main__":
    unittest.main()
