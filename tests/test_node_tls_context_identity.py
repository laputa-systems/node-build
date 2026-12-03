import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class ContextIdentityTest(unittest.TestCase):
    def test_exposed_context_mutation_updates_new_connections(self):
        binary = Path(os.environ.get('NODE_BUILD_TEST_BINARY', ROOT / 'build/src/node-v26.14.0/out/Release/node'))
        source = Path(os.environ.get('NODE_TEST_SOURCE', ROOT / 'build/src/node-v26.14.0'))
        reference = os.environ.get('NODE_REFERENCE')
        compiler = shutil.which('c++')
        openssl = shutil.which('openssl')
        if sys.platform != 'darwin' or not binary.is_file() or not source.is_dir() or not reference or not compiler or not openssl:
            self.skipTest('macOS native Node source, compiler, openssl, product and stock Node are required')
        scratch = ROOT / '.work/tmp'
        scratch.mkdir(parents=True, exist_ok=True)
        fixture = ROOT / 'tests/fixtures/tls/native-context-identity.cjs'
        env = os.environ.copy()
        env.pop('NODE_OPTIONS', None)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            addon = Path(directory) / 'identity.node'
            includes = [source / 'src', source / 'deps/v8/include', source / 'deps/uv/include',
                        source / 'deps/openssl/openssl/include',
                        source / 'deps/openssl/config/archs/darwin64-arm64-cc/asm/include']
            command = [compiler, '-std=c++20', '-bundle', '-undefined', 'dynamic_lookup',
                       '-DNODE_GYP_MODULE_NAME=identity_test', *[f'-I{path}' for path in includes],
                       str(ROOT / 'tests/fixtures/tls/native-context-identity.cc'), '-o', str(addon)]
            subprocess.run(command, env=env, check=True, timeout=60)
            for node in (reference, str(binary)):
                with self.subTest(node=node):
                    subprocess.run([node, str(fixture), str(addon), openssl], env=env, check=True, timeout=30)
