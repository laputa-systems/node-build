import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from tests.test_node_x509_native import read_tlv, san_certificate, tlv

ROOT = Path(__file__).resolve().parents[1]


def certificate(san, subject):
    der = san_certificate(tlv(0x30, san))
    _, outer, _ = read_tlv(der, 0)
    _, body, tbs_end = read_tlv(der, outer)
    cursor = body
    if der[cursor] == 0xa0:
        _, _, cursor = read_tlv(der, cursor)
    for _ in range(4):
        _, _, cursor = read_tlv(der, cursor)
    start = cursor
    _, _, end = read_tlv(der, start)
    entries = []
    for oid, tag, value in subject:
        entries.append(tlv(0x31, tlv(0x30, tlv(0x06, oid) + tlv(tag, value))))
    name = tlv(0x30, b''.join(entries))
    return tlv(0x30, tlv(0x30, der[body:start] + name + der[end:tbs_end]) + der[tbs_end:])


class X509NameOptionsTest(unittest.TestCase):
    def test_name_options_match_pinned_reference(self):
        binary = Path(os.environ.get('NODE_BUILD_TEST_BINARY', ROOT / 'build/src/node-v26.14.0/out/Release/node'))
        reference = os.environ.get('NODE_REFERENCE')
        if not binary.is_file() or not reference:
            self.skipTest('native Node and NODE_REFERENCE are required')
        scratch = ROOT / '.work/tmp'
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            directory = Path(directory)
            cases = []
            cn = b'\x55\x04\x03'
            email = b'\x2a\x86\x48\x86\xf7\x0d\x01\x09\x01'
            subjects = [(cn, 12, b'Common.example.test'), (email, 22, b'Alice@Subject.test')]
            patterns = [b'*.example.test', b'foo*.example.test', b'*bar.example.test',
                        b'f*o.example.test', b'*.test', b'xn--*.example.test', b'bad_.example.test',
                        b'Exact.example.test', b'<html>.example.test']
            for index, pattern in enumerate(patterns):
                path = directory / f'{index}.der'
                path.write_bytes(certificate(tlv(0x82, pattern) + tlv(0x81, b'Alice@Example.test') + tlv(0x87, bytes([127, 0, 0, 1])), subjects))
                for host in ('www.example.test', 'foo.example.test', 'foobar.example.test',
                             'x.bar.example.test', 'xn--x.example.test', 'EXACT.example.test',
                             '<html>.example.test', '.example.test', '.test', 'Common.example.test',
                             '', 'a\0b', 'Exact.example.test\0'):
                    for options in ({}, {'subject': 'always'}, {'subject': 'never'}, {'wildcards': False},
                                    {'partialWildcards': False}, {'multiLabelWildcards': True},
                                    {'singleLabelSubdomains': True}):
                        cases.append([str(path), 'checkHost', host, options])
                for name in ('Alice@example.test', 'alice@example.test', 'Alice@subject.test',
                             '', 'a\0b', 'Alice@example.test\0'):
                    for options in ({}, {'subject': 'always'}, {'subject': 'never'}):
                        cases.append([str(path), 'checkEmail', name, options])
                for ip in ('127.0.0.1', '127.0.0.2', '::1', 'invalid', '127.0.0.1\0'):
                    cases.append([str(path), 'checkIP', ip, {'subject': 'always'}])
            path = directory / 'subject.der'
            path.write_bytes(certificate(tlv(0x86, b'https://example.test'), subjects))
            for method, name in (('checkHost', 'COMMON.example.test'), ('checkEmail', 'Alice@subject.test')):
                for options in ({}, {'subject': 'never'}, {'subject': 'always'}):
                    cases.append([str(path), method, name, options])
            complex_path = directory / 'complex.der'
            other_name = tlv(0xa0, tlv(0x06, b'\x2a\x03') + tlv(0xa0, tlv(0x0c, b'value')))
            complex_path.write_bytes(certificate(other_name + tlv(0x87, bytes([127, 0, 0, 1])), subjects))
            cases.append([str(complex_path), 'checkIP', '127.0.0.1', {}])
            unicode_path = directory / 'unicode.der'
            unicode_path.write_bytes(certificate(tlv(0x86, b'https://example.test'), [(cn, 12, 'München.test'.encode())]))
            cases.append([str(unicode_path), 'checkHost', 'München.test', {}])
            cases.extend([
                [str(path), 'checkHost', 'x', {'subject': 'invalid'}],
                [str(path), 'checkHost', 'x', {'wildcards': 'yes'}],
                [str(path), 'checkEmail', 42, {}],
                [str(path), 'checkIP', None, {}],
            ])
            corpus = directory / 'cases.json'
            corpus.write_text(json.dumps(cases))
            script = ROOT / 'tests/fixtures/x509/check-names.js'
            marker = directory / 'marker'
            outputs = []
            for runtime in (reference, str(binary)):
                env = {**os.environ, 'GRAVIOLA_SHIM_MARKER': str(marker)}
                result = subprocess.run([runtime, str(script), str(corpus)], env=env, check=True,
                                        capture_output=True, text=True, timeout=60)
                outputs.append(json.loads(result.stdout))
            for case, expected, actual in zip(cases, *outputs, strict=True):
                self.assertEqual(actual, expected, case)
            marks = marker.read_text().splitlines()
            self.assertEqual(marks.count('x509:check-host'), 760)
            self.assertEqual(marks.count('x509:check-email'), 138)
            self.assertEqual(marks.count('x509:check-ip'), 28)


if __name__ == '__main__':
    unittest.main()
