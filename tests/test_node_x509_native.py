import os
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


class NodeX509NativeTest(unittest.TestCase):
    def test_certificate_getters_match_locked_reference(self):
        candidate = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY",
            str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"),
        ))
        reference = os.environ.get("NODE_REFERENCE")
        source = os.environ.get("NODE_SOURCE")
        if not candidate.is_file() or not reference or not source:
            self.skipTest("native Node, NODE_REFERENCE and NODE_SOURCE are required")
        version = subprocess.run(
            [reference, "-p", "process.versions.node + '/' + process.versions.openssl"],
            capture_output=True, text=True, check=True, timeout=30,
        )
        self.assertEqual(version.stdout, "26.14.0/3.5.9\n")
        fixtures = Path(source) / "test/fixtures"
        paths = [path for path in (fixtures / "keys").rglob("*") if path.is_file()
                 and (path.suffix == ".cer" or b"-----BEGIN CERTIFICATE-----" in path.read_bytes())]
        paths += [fixtures / f"x509-escaping/alt-{i}-cert.pem" for i in range(31)]
        paths += [fixtures / f"x509-escaping/info-{i}-cert.pem" for i in range(5)]
        paths.sort()
        self.assertGreaterEqual(len(paths), 36)
        env = os.environ.copy()
        env.pop("NODE_OPTIONS", None)
        script = REPO_ROOT / "tests/fixtures/x509/getters.js"
        outputs = []
        scratch = REPO_ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            marker = Path(directory) / "marker"
            for binary in (reference, candidate):
                run_env = env.copy()
                if binary == candidate:
                    run_env["GRAVIOLA_SHIM_MARKER"] = str(marker)
                else:
                    run_env.pop("GRAVIOLA_SHIM_MARKER", None)
                result = subprocess.run(
                    [str(binary), str(script), *(str(path) for path in paths)],
                    capture_output=True, text=True, check=True, timeout=60, env=run_env,
                )
                outputs.append(result.stdout.splitlines())
            self.assertGreaterEqual(len(outputs[0]), 80)
            self.assertEqual(outputs[0], outputs[1])
            marks = set(marker.read_text().splitlines())
            self.assertTrue({f"x509:{field}" for field in (1, 2, 3, 4, 6, 7, 8)} <= marks)
            self.assertTrue({"x509:other", "x509:ca", "x509:usages", "x509:time", "x509:extensions", "x509:tbs", "sha1", "sha256", "sha512"} <= marks)

    def test_tls_peer_fields_match_locked_reference(self):
        candidate = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY",
            str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"),
        ))
        reference = os.environ.get("NODE_REFERENCE")
        if not candidate.is_file() or not reference:
            self.skipTest("native Node and NODE_REFERENCE are required")
        version = subprocess.run(
            [reference, "-p", "process.versions.node + '/' + process.versions.openssl"],
            capture_output=True, text=True, check=True, timeout=30,
        )
        self.assertEqual(version.stdout, "26.14.0/3.5.9\n")
        scratch = REPO_ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            marker = Path(directory) / "marker"
            outputs = []
            for binary in (reference, candidate):
                env = os.environ.copy()
                env.pop("NODE_OPTIONS", None)
                env.pop("NODE_EXTRA_CA_CERTS", None)
                if binary == candidate:
                    env["GRAVIOLA_SHIM_MARKER"] = str(marker)
                else:
                    env.pop("GRAVIOLA_SHIM_MARKER", None)
                result = subprocess.run(
                    [str(binary), str(REPO_ROOT / "tests/fixtures/x509/peer.js"),
                     str(REPO_ROOT / "tests/fixtures/tls")],
                    capture_output=True, text=True, check=True, timeout=30, env=env,
                )
                outputs.append(result.stdout)
            self.assertEqual(outputs[0], outputs[1])
            marks = set(marker.read_text().splitlines())
            self.assertTrue({f"x509:{field}" for field in (3, 6, 7, 8)} <= marks)
            self.assertTrue({"x509:other", "x509:ca", "x509:usages", "sha1", "sha256", "sha512"} <= marks)


if __name__ == "__main__":
    unittest.main()
