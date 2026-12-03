import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class NativeContextExposureTest(unittest.TestCase):
    def test_legacy_openssl_setup_is_only_reached_through_exposure(self):
        source = Path(os.environ.get('NODE_TEST_SOURCE', ROOT / 'build/src/node-v26.14.0'))
        context_cc = source / 'src/crypto/crypto_context.cc'
        if not context_cc.is_file():
            self.skipTest('patched native Node source is required for source instrumentation')

        text = context_cc.read_text(encoding='utf-8')
        init_start = text.index('void SecureContext::Init(')
        init_end = text.index(
            'std::shared_ptr<node_rustls::ServerContext> SecureContext::FindRustlsServerContext',
            init_start,
        )
        init = text[init_start:init_end]
        expose_start = text.index('SSL_CTX* SecureContext::ExposeSSLContext()')
        expose_end = text.index('\n}', expose_start)
        expose = text[expose_start:expose_end]
        moved = (
            'SSL_CTX_set_app_data',
            'InstallCertVerifyCallback',
            'SSL_CTX_set_options',
            'SSL_CTX_clear_mode',
            'SSL_CTX_set_session_cache_mode',
        )

        for name in moved:
            with self.subTest(initializer=name):
                self.assertNotIn(name, init)
                self.assertIn(name, expose)
        self.assertEqual(text.count('InstallCertVerifyCallback(ctx_.get())'), 1)
        self.assertIn('legacy_ssl_context_initialized_', expose)
        self.assertIn('if (!ctx_) return nullptr;', expose)
        self.assertIn('rustls_node_cert_compression_register', init)

        getter_start = text.index('void SecureContext::CtxGetter(')
        getter_end = text.index('\n}', getter_start)
        self.assertIn('sc->ExposeSSLContext()', text[getter_start:getter_end])
        helper_start = text.index('NODE_EXTERN SSL_CTX* GetSSLCtx(')
        helper_end = text.index('\n}', helper_start)
        self.assertIn('sc->ExposeSSLContext()', text[helper_start:helper_end])

        options_start = text.index('void SecureContext::SetOptions(')
        options_end = text.index('void SecureContext::SetSessionIdContext(', options_start)
        self.assertIn('SSL_CTX_set_options', text[options_start:options_end])

    def test_addon_exposure_flags_cache_and_rustls_handshake(self):
        binary = Path(os.environ.get(
            'NODE_BUILD_TEST_BINARY', ROOT / 'build/src/node-v26.14.0/out/Release/node',
        ))
        source = Path(os.environ.get('NODE_TEST_SOURCE', ROOT / 'build/src/node-v26.14.0'))
        compiler = shutil.which('c++')
        if (sys.platform != 'darwin' or not binary.is_file() or not source.is_dir() or
                not compiler):
            self.skipTest('macOS native Node source, compiler and product are required')

        scratch = ROOT / '.work/tmp'
        scratch.mkdir(parents=True, exist_ok=True)
        addon_source = ROOT / 'tests/fixtures/tls/native-context-exposure.cc'
        fixture = ROOT / 'tests/fixtures/tls/native-context-exposure.cjs'
        env = os.environ.copy()
        env.pop('NODE_OPTIONS', None)
        arch = 'darwin64-arm64-cc/asm/include' if os.uname().machine == 'arm64' else \
            'darwin64-x86_64-cc/asm/include'
        includes = [
            source / 'src',
            source / 'deps/v8/include',
            source / 'deps/uv/include',
            source / 'deps/openssl/openssl/include',
            source / 'deps/openssl/config/archs' / arch,
        ]
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            addon = Path(directory) / 'context_exposure.node'
            command = [
                compiler, '-std=c++20', '-bundle', '-undefined', 'dynamic_lookup',
                '-DNODE_GYP_MODULE_NAME=context_exposure',
                *[f'-I{path}' for path in includes], str(addon_source), '-o', str(addon),
            ]
            subprocess.run(command, env=env, check=True, timeout=60)
            subprocess.run([str(binary), str(fixture), str(addon)], env=env, check=True,
                           timeout=45)


if __name__ == '__main__':
    unittest.main()
