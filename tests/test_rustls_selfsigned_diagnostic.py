import tarfile
import tempfile
import unittest
from pathlib import Path

from buildlib import locks

from buildsys import node, rustls_adapter

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / 'tests/fixtures/tls'


class SelfSignedDiagnosticTest(unittest.TestCase):
    def test_selected_peer_root_is_diagnostic_only(self):
        reason = rustls_adapter.unavailable_reason(ROOT)
        if reason:
            self.skipTest(reason)
        entry = locks.load_sources(ROOT / 'sources.lock.json').get('node')
        archive = node.cached_source(ROOT, entry)
        if not archive.is_file():
            self.skipTest('pinned Node source archive is unavailable')
        locks.verify_file(archive, entry)
        scratch = ROOT / '.work/tmp'
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            root = Path(directory)
            with tarfile.open(archive, 'r:gz') as source:
                for name in ('agent10-cert.pem', 'agent10-key.pem', 'ca2-cert.pem'):
                    member = source.extractfile(f'node-v{entry.version}/test/fixtures/keys/{name}')
                    if member is None:
                        self.fail(f'missing locked fixture: {name}')
                    (root / name).write_bytes(member.read())
            chain = (root / 'agent10-cert.pem').read_bytes()
            (root / 'full.pem').write_bytes(chain + (root / 'ca2-cert.pem').read_bytes())
            leaf = chain.split(b'-----END CERTIFICATE-----', 1)[0] + b'-----END CERTIFICATE-----\n'
            (root / 'missing.pem').write_bytes(leaf + (root / 'ca2-cert.pem').read_bytes())
            binary = rustls_adapter.build_loopback(ROOT)
            def verify(cert, ca, mode, version):
                return rustls_adapter.run_loopback(binary, ca=ca, cert=root / cert, key=root / 'agent10-key.pem',
                                                   server_name='agent10.example.com', verify=mode, versions=version)

            for version in ('12', '13'):
                with self.subTest(version=version):
                    strict = verify('full.pem', FIXTURES / 'client-ca.pem', 'enforce', version)
                    self.assertEqual((strict['client.handshake'], strict['client.error_code']), ('failed', '7162'))
                    relaxed = verify('full.pem', FIXTURES / 'client-ca.pem', 'record', version)
                    self.assertEqual((relaxed['client.handshake'], relaxed['client.verdict_chain']), ('complete', '7162'))
                    missing = verify('missing.pem', FIXTURES / 'client-ca.pem', 'enforce', version)
                    self.assertEqual(missing['client.handshake'], 'failed')
                    self.assertNotEqual(missing['client.error_code'], '7162')
                    trusted = verify('full.pem', root / 'ca2-cert.pem', 'record', version)
                    self.assertEqual((trusted['client.handshake'], trusted['client.verdict_chain']), ('complete', 'ok'))


if __name__ == '__main__':
    unittest.main()
