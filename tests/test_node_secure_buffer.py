import os
import platform
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class SecureBufferTest(unittest.TestCase):
    def test_addon_initialized_heap_tracks_backing_store(self):
        node = Path(os.environ.get("NODE_BUILD_TEST_BINARY", ROOT / "build/src/node-v26.14.0/out/Release/node"))
        source = Path(os.environ.get("NODE_TEST_SOURCE", ROOT / "build/src/node-v26.14.0"))
        compiler = shutil.which("c++")
        arch = platform.machine().lower()
        configs = {("darwin", "arm64"): "darwin64-arm64-cc",
                   ("linux", "aarch64"): "linux-aarch64", ("linux", "x86_64"): "linux-x86_64"}
        config = configs.get((sys.platform, arch))
        if not config or not node.is_file() or not source.is_dir() or not compiler:
            self.skipTest("supported native Node source, compiler and binary are required")
        scratch = ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        env = os.environ.copy()
        env.pop("NODE_OPTIONS", None)
        with tempfile.TemporaryDirectory(dir=scratch) as tmp:
            addon = Path(tmp) / "secure-heap.node"
            includes = [source / "src", source / "deps/openssl/openssl/include",
                        source / "deps/openssl/config/archs" / config / "asm/include"]
            flags = ["-bundle", "-undefined", "dynamic_lookup"] if sys.platform == "darwin" else ["-fPIC", "-shared"]
            command = [compiler, "-std=c++20", *flags,
                       "-DNODE_GYP_MODULE_NAME=secure_heap_test", *[f"-I{path}" for path in includes],
                       str(ROOT / "tests/fixtures/crypto/secure-heap-addon.cc"), "-o", str(addon)]
            subprocess.run(command, env=env, check=True, timeout=60)
            reference = os.environ.get("NODE_REFERENCE")
            binaries = [str(node), *([reference] if reference else [])]
            for binary in binaries:
                result = subprocess.run([binary, "--expose-gc", "--expose-internals",
                                         str(ROOT / "tests/fixtures/crypto/secure-heap-addon.cjs"), str(addon),
                                         "owned" if binary == str(node) else "stock"],
                                        env=env, capture_output=True, text=True, check=True, timeout=60)
                self.assertEqual(result.stdout, "secure heap provenance passed\n")
