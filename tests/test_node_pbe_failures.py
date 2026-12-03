import json
import os
import shlex
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def command_from_dep(source: Path, name: str) -> list[str]:
    paths = list((source / "out/Release/.deps").rglob(name))
    if len(paths) != 1:
        raise RuntimeError(f"expected one {name} dependency record, got {len(paths)}")
    line = paths[0].read_text().splitlines()[0]
    return shlex.split(line.split(" := ", 1)[1])


def set_output(command: list[str], output: Path) -> None:
    index = command.index("-o")
    command[index + 1] = str(output)


class PbeFailureTest(unittest.TestCase):
    def test_provider_failures_are_reported(self):
        source_name = os.environ.get("NODE_TEST_PBE_SOURCE")
        shim_name = os.environ.get("NODE_TEST_PBE_SHIM")
        if sys.platform != "darwin" or not source_name or not shim_name:
            self.skipTest("Darwin built source and shim archive are required")
        source = Path(source_name).resolve(strict=True)
        shim = Path(shim_name).resolve(strict=True)
        scratch = ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            temp = Path(directory)
            obj = temp / "crypto_keys.o"
            double = temp / "pbe_failure_double.o"
            archive = temp / "libnode_base.a"
            binary = temp / "node"
            compile_command = command_from_dep(source, "crypto_keys.o.d")
            old_target = compile_command[compile_command.index("-o") + 1]
            suffix = "/out/Release/obj.target/node_base/src/crypto/crypto_keys.o"
            if not old_target.endswith(suffix):
                self.fail("unexpected crypto_keys object path")
            old_source = old_target[:-len(suffix)]
            compile_command = [arg.replace(old_source, str(source)) for arg in compile_command]
            set_output(compile_command, obj)
            compile_command[compile_command.index("-MF") + 1] = str(temp / "crypto_keys.d")
            compile_command.extend([
                "-Dgshim_pbe_encrypt_pkcs8=test_pbe_encrypt_pkcs8",
                "-Dgshim_pbe_encrypted_data=test_pbe_encrypted_data",
                "-Dgshim_pbe_encrypted_free=test_pbe_encrypted_free",
                "-Dgshim_ed25519_export_encrypted=test_ed25519_export_encrypted",
                "-Dgshim_x25519_export_encrypted=test_x25519_export_encrypted",
            ])
            subprocess.run(compile_command, cwd=source / "out", check=True, timeout=120)
            symbols = subprocess.check_output(["nm", "-g", str(shim)], text=True, timeout=120)
            double_command = ["c++", "-std=c++20", "-arch", "arm64", "-mmacosx-version-min=26.0"]
            if "_gshim_pbe_encrypt_traditional" not in symbols:
                double_command.append("-DTEST_NEEDS_TRADITIONAL_STUB")
            double_command.extend(["-c", str(ROOT / "tests/fixtures/crypto/pbe-failure-double.cc"), "-o", str(double)])
            subprocess.run(double_command, check=True, timeout=30)
            subprocess.run(["cp", "-c", str(source / "out/Release/libnode_base.a"), str(archive)], check=True, timeout=120)
            subprocess.run(["ar", "-r", str(archive), str(obj), str(double)], check=True, timeout=120)
            subprocess.run(["ranlib", str(archive)], check=True, timeout=120)
            link = command_from_dep(source, "node.d")
            link = [arg.replace(old_source, str(source)) for arg in link]
            link = [arg.replace(str(source / "out/Release/libnode_base.a"), str(archive)) for arg in link]
            link = [str(shim) if arg.endswith("/libgraviola_node_shim.a") else arg for arg in link]
            set_output(link, binary)
            subprocess.run(link, cwd=source / "out", check=True, timeout=120)
            fixture = ROOT / "tests/fixtures/crypto/pbe-failure-export.cjs"
            markers = {"aes-128-cbc": "pbe-null-handle", "aes-192-cbc": "pbe-null-data",
                       "aes-256-cbc": "pbe-empty-data"}
            messages = {"ec": "PKCS#8 encryption failed", "rsa": "PKCS#8 encryption failed",
                        "mlkem": "Failed to encode ML-KEM key", "ed25519": "Failed to encode Ed25519 key",
                        "x25519": "Failed to encode X25519 key"}
            environment = os.environ.copy()
            environment.pop("NODE_OPTIONS", None)
            for kind, message in messages.items():
                for cipher, marker in markers.items():
                    for fmt in ("der", "pem"):
                        with self.subTest(kind=kind, cipher=cipher, format=fmt):
                            result = subprocess.run([str(binary), str(fixture), kind, cipher, fmt],
                                                    capture_output=True, text=True, timeout=30, check=True, env=environment)
                            self.assertEqual(result.stderr.strip(), marker)
                            self.assertEqual(json.loads(result.stdout),
                                             {"code": "ERR_CRYPTO_OPERATION_FAILED", "message": message})
