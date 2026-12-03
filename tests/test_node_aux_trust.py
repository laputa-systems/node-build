import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class AuxiliaryTrustTest(unittest.TestCase):
    def test_auxiliary_restrictions_preserve_each_certificate_source(self):
        binary = Path(os.environ.get("NODE_BUILD_TEST_BINARY", ROOT / "build/src/node-v26.14.0/out/Release/node"))
        if not binary.is_file():
            self.skipTest("native Node artifact is required")
        fixtures = ROOT / "tests/fixtures/tls"
        scratch = ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as temp:
            root = Path(temp)
            plain = fixtures / "ca.pem"
            cases = {"plain": (plain, "ok")}
            for name, args, expected in (
                ("alias", ["-setalias", "ordinary alias"], "ok"),
                ("alias-trust", ["-setalias", "with trust", "-addtrust", "serverAuth"], "restricted"),
                ("alias-reject", ["-setalias", "with reject", "-addreject", "serverAuth"], "restricted"),
                ("trust", ["-addtrust", "serverAuth"], "restricted"),
                ("reject", ["-addreject", "serverAuth"], "restricted"),
            ):
                result = root / f"{name}.pem"
                subprocess.run(["openssl", "x509", "-in", str(plain), "-trustout", *args,
                                "-out", str(result)], check=True, timeout=30)
                cases[name] = (result, expected)
            duplicate = root / "duplicate.pem"
            duplicate.write_bytes(plain.read_bytes() + cases["reject"][0].read_bytes())
            cases["duplicate"] = (duplicate, "restricted")
            for name, (ca, expected) in cases.items():
                for mode in ("explicit", "file", "directory"):
                    with self.subTest(case=name, mode=mode):
                        env = os.environ.copy()
                        for key in ("NODE_OPTIONS", "NODE_EXTRA_CA_CERTS", "NODE_USE_SYSTEM_CA"):
                            env.pop(key, None)
                        env["SSL_CERT_FILE"] = str(ca) if mode == "file" else ""
                        directory = root / f"{name}-dir"
                        directory.mkdir(exist_ok=True)
                        if mode == "directory":
                            shutil.copyfile(ca, directory / "528011b8.0")
                        env["SSL_CERT_DIR"] = str(directory) if mode == "directory" else ""
                        args = [str(binary)]
                        if mode != "explicit":
                            args.append("--use-openssl-ca")
                        args.extend([str(fixtures / "node-aux-trust.cjs"), str(fixtures), mode, str(ca), expected])
                        subprocess.run(args, env=env, check=True, timeout=30)
            for initial, replacement, expected in (
                (cases["plain"][0], cases["reject"][0], "ok"),
                (cases["reject"][0], cases["plain"][0], "restricted"),
            ):
                snapshot = root / "snapshot.pem"
                shutil.copyfile(initial, snapshot)
                env = os.environ.copy()
                for key in ("NODE_OPTIONS", "NODE_EXTRA_CA_CERTS", "NODE_USE_SYSTEM_CA"):
                    env.pop(key, None)
                env.update(SSL_CERT_FILE=str(snapshot), SSL_CERT_DIR="")
                subprocess.run([str(binary), "--use-openssl-ca", str(fixtures / "node-aux-trust.cjs"),
                                str(fixtures), "snapshot", str(snapshot), expected, str(replacement)],
                               env=env, check=True, timeout=30)
