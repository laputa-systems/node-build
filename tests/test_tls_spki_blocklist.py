import hashlib
import json
import os
import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def sequence(content: bytes) -> bytes:
    length = len(content)
    if length < 128:
        return b'\x30' + bytes([length]) + content
    encoded = length.to_bytes((length.bit_length() + 7) // 8, 'big')
    return b'\x30' + bytes([0x80 | len(encoded)]) + encoded + content


class NodeSpkiBlocklistTest(unittest.TestCase):
    def test_locked_node_entries_equal_active_webpki_entries(self):
        node_source = Path(os.environ.get('NODE_SOURCE', ROOT / 'build/src/node-v26.14.0'))
        webpki = Path(os.environ.get('WEBPKI_SOURCE', ROOT / 'build/crypto-shim/vendor/rustls-webpki-0.103.17'))
        context = node_source / 'src/crypto/crypto_context.cc'
        verifier = webpki / 'src/verify_cert.rs'
        if not context.is_file() or not verifier.is_file():
            self.skipTest('locked Node and patched webpki sources are required')
        node_list = context.read_text().split('constexpr SpkiHash kBlockedSPKIs[] = {', 1)[1].split('\n};', 1)[0]
        self.assertEqual(hashlib.sha256(node_list.encode()).hexdigest(),
                         'e82366592a29a4d46aa305f49e007e534dffa7846f95d909e81ede451cbbcf54')
        node_hashes = {
            bytes(int(value, 16) for value in re.findall(r'0x([0-9a-f]{2})', entry))
            for entry in re.findall(r'\{([^{}]+)\}', node_list)
        }
        source = verifier.read_text().split('pub(crate) const DISTRUSTED_SPKIS: &[&[u8]] = &[', 1)[1].split('\n];', 1)[0]
        names = re.findall(r'include_bytes!\("([^"]+)"\)', source)
        raw = [(verifier.parent / name).read_bytes() for name in names]
        for entry in re.findall(r'&\[([^\[\]]+)\]', source):
            raw.append(bytes(int(value, 16) for value in re.findall(r'0x([0-9a-f]{2})', entry)))
        webpki_hashes = {hashlib.sha256(sequence(value)).digest() for value in raw}
        self.assertEqual(len(node_hashes), 9)
        self.assertEqual(len(webpki_hashes), 9)
        self.assertEqual(webpki_hashes, node_hashes)

    def test_stock_server_fixtures_and_role_matrix(self):
        source = Path(os.environ.get('NODE_SOURCE', ROOT / 'build/src/node-v26.14.0'))
        binary = Path(os.environ.get('NODE_BUILD_TEST_BINARY', source / 'out/Release/node'))
        reference = os.environ.get('NODE_REFERENCE')
        stock_test = source / 'test/parallel/test-tls-spki-blocklist.js'
        if not stock_test.is_file() or not binary.is_file() or not reference:
            self.skipTest('native Node, locked source and NODE_REFERENCE are required')
        expected = [
            [role, strict, trusted, {'authorized': False, 'code': 'CERT_REVOKED'}]
            for role in ('server', 'client') for strict in (False, True) for trusted in (True, False)
        ]
        for runtime in (reference, str(binary)):
            stock = subprocess.run(
                [runtime, '--test', '--test-reporter=tap',
                 '--test-name-pattern=SPKI blocklist on the server certificate|SPKI blocklist on certificates outside the verified chain',
                 str(stock_test)],
                cwd=source, capture_output=True, text=True, timeout=90, check=False,
            )
            self.assertEqual(stock.returncode, 0, stock.stdout + stock.stderr)
            self.assertIn('# pass 7', stock.stdout)
            self.assertIn('# fail 0', stock.stdout)
            result = subprocess.run(
                [runtime, str(ROOT / 'tests/fixtures/tls/node-spki-blocklist.js'), str(source / 'test/fixtures/keys')],
                cwd=source, capture_output=True, text=True, timeout=30, check=True,
            )
            values = json.loads(result.stdout)
            self.assertEqual(values[:8], expected)
            self.assertEqual(values[8][0], 'guard-trusted')
            self.assertTrue(values[8][1]['authorized'])
            self.assertEqual([row[0] for row in values[9:]], ['guard-untrusted', 'guard-missing'])
            self.assertTrue(all(not row[1]['authorized'] for row in values[9:]))


if __name__ == '__main__':
    unittest.main()
