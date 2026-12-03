import base64
import json
import os
import ssl
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


def length(size):
    if size < 128:
        return bytes([size])
    encoded = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(encoded)]) + encoded


def tlv(tag, body):
    return bytes([tag]) + length(len(body)) + body


def read_tlv(data, offset):
    start = offset
    offset += 1
    size = data[offset]
    offset += 1
    if size & 0x80:
        count = size & 0x7f
        size = int.from_bytes(data[offset:offset + count], "big")
        offset += count
    return data[start], offset, offset + size


def varied_subject_certificate(invalid=False):
    pem = (REPO_ROOT / "tests/fixtures/test-cert.pem").read_bytes()
    der = base64.b64decode(b"".join(pem.splitlines()[1:-1]))
    _, outer, _ = read_tlv(der, 0)
    _, body, tbs_end = read_tlv(der, outer)
    cursor = body
    if der[cursor] == 0xa0:
        _, _, cursor = read_tlv(der, cursor)
    for _ in range(4):
        _, _, cursor = read_tlv(der, cursor)
    subject_start = cursor
    _, _, subject_end = read_tlv(der, subject_start)
    attribute = lambda oid, tag, value: tlv(0x30, tlv(0x06, oid) + tlv(tag, value))
    cn = b"\x55\x04\x03"
    unknown = b"\x2a\x03\x04"
    first = tlv(0x31, attribute(cn, 0x0c, b"first\x00value") + attribute(unknown, 0x0c, b"other"))
    second = tlv(0x31, attribute(cn, 0x1e, "München".encode("utf-16-be")))
    third = tlv(0x31, attribute(b"\x55\x04\x0a", 0x02 if invalid else 0x03,
                                b"\x01" if invalid else b"\x00\x01"))
    subject = tlv(0x30, first + second + third)
    tbs = tlv(0x30, der[body:subject_start] + subject + der[subject_end:tbs_end])
    return tlv(0x30, tbs + der[tbs_end:])


def version_certificate(value):
    pem = (REPO_ROOT / "tests/fixtures/test-cert.pem").read_bytes()
    der = base64.b64decode(b"".join(pem.splitlines()[1:-1]))
    _, outer, _ = read_tlv(der, 0)
    _, body, tbs_end = read_tlv(der, outer)
    _, _, version_end = read_tlv(der, body)
    version = b"" if value is None else tlv(0xa0, tlv(0x02, value))
    return tlv(0x30, tlv(0x30, version + der[version_end:tbs_end]) + der[tbs_end:])


def san_certificate(value, duplicate=False):
    pem = (REPO_ROOT / "tests/fixtures/test-cert.pem").read_bytes()
    der = base64.b64decode(b"".join(pem.splitlines()[1:-1]))
    _, outer, _ = read_tlv(der, 0)
    _, body, tbs_end = read_tlv(der, outer)
    cursor = body
    if der[cursor] == 0xa0:
        _, _, cursor = read_tlv(der, cursor)
    for _ in range(6):
        _, _, cursor = read_tlv(der, cursor)
    wrapper = cursor
    _, wrapper_body, wrapper_end = read_tlv(der, wrapper)
    _, extensions, extensions_end = read_tlv(der, wrapper_body)
    cursor = extensions
    rewritten = []
    while cursor < extensions_end:
        _, content, end = read_tlv(der, cursor)
        _, oid_start, oid_end = read_tlv(der, content)
        if der[oid_start:oid_end] == b"\x55\x1d\x11":
            extension = tlv(0x30, tlv(0x06, b"\x55\x1d\x11") + tlv(0x04, value))
            rewritten.append(extension)
            if duplicate:
                rewritten.append(extension)
        else:
            rewritten.append(der[cursor:end])
        cursor = end
    new_wrapper = tlv(0xa3, tlv(0x30, b"".join(rewritten)))
    tbs = tlv(0x30, der[body:wrapper] + new_wrapper + der[wrapper_end:tbs_end])
    return tlv(0x30, tbs + der[tbs_end:])


def unknown_signature_certificate():
    pem = (REPO_ROOT / "tests/fixtures/test-cert.pem").read_bytes()
    der = base64.b64decode(b"".join(pem.splitlines()[1:-1]))
    _, outer, _ = read_tlv(der, 0)
    _, _, tbs_end = read_tlv(der, outer)
    _, _, algorithm_end = read_tlv(der, tbs_end)
    unknown_oid = tlv(0x06, b"\x2b\x06\x01\x04\x01\x86\x8d\x1f\x01")
    algorithm = tlv(0x30, unknown_oid + tlv(0x05, b""))
    return tlv(0x30, der[outer:tbs_end] + algorithm + der[algorithm_end:])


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
        extra_corpus = os.environ.get("NODE_X509_NATIVE_CORPUS")
        if extra_corpus:
            extra_paths = sorted(Path(extra_corpus).glob("*.cer"))
            self.assertGreaterEqual(len(extra_paths), 339)
            paths += extra_paths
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
            varied = Path(directory) / "varied-name.cer"
            varied.write_bytes(varied_subject_certificate())
            paths.append(varied)
            invalid_name = Path(directory) / "invalid-integer-name.cer"
            invalid_name.write_bytes(varied_subject_certificate(invalid=True))
            paths.append(invalid_name)
            unknown = Path(directory) / "unknown-signature.cer"
            unknown.write_bytes(unknown_signature_certificate())
            paths.append(unknown)
            malformed = Path(directory) / "malformed-san.cer"
            malformed.write_bytes(san_certificate(b"\x30\x00"))
            paths.append(malformed)
            ipv6_san = tlv(0x30, tlv(0x87, b"\x00" * 15 + b"\x01"))
            ipv6 = Path(directory) / "ipv6-san.cer"
            ipv6.write_bytes(san_certificate(ipv6_san))
            paths.append(ipv6)
            duplicate = Path(directory) / "duplicate-san.cer"
            duplicate.write_bytes(san_certificate(ipv6_san, duplicate=True))
            paths.append(duplicate)
            email_san = tlv(0x30, tlv(0x81, b"Alice@example.test") + tlv(0x81, b"second@example.test"))
            email = Path(directory) / "email-san.cer"
            email.write_bytes(san_certificate(email_san))
            paths.append(email)
            duplicate_email = Path(directory) / "duplicate-email.cer"
            duplicate_email.write_bytes(san_certificate(email_san, duplicate=True))
            paths.append(duplicate_email)
            complex_email = Path(directory) / "complex-email.cer"
            complex_email.write_bytes(san_certificate(tlv(0x30, tlv(0x81, b"Alice@example.test") + tlv(0xa0, tlv(0x06, b"\x2a\x03") + tlv(0xa0, tlv(0x0c, b"value"))))))
            paths.append(complex_email)
            dns_san = tlv(0x30, tlv(0x82, b"Example.test") + tlv(0x82, b"second.example.test"))
            dns = Path(directory) / "dns-san.cer"
            dns.write_bytes(san_certificate(dns_san))
            paths.append(dns)
            wildcard_dns = Path(directory) / "wildcard-dns.cer"
            wildcard_dns.write_bytes(san_certificate(tlv(0x30, tlv(0x82, b"*.example.test"))))
            paths.append(wildcard_dns)
            duplicate_dns = Path(directory) / "duplicate-dns.cer"
            duplicate_dns.write_bytes(san_certificate(dns_san, duplicate=True))
            paths.append(duplicate_dns)
            for index, value in enumerate((None, b"\x00", b"\x01", b"\x02", b"\x03", b"\xff")):
                version = Path(directory) / f"version-{index}.cer"
                version.write_bytes(version_certificate(value))
                paths.append(version)
            ed25519 = Path(directory) / "ed25519.cer"
            subprocess.run(
                [reference, str(REPO_ROOT / "tests/fixtures/x509/signed.js"), str(ed25519)],
                capture_output=True, text=True, check=True, timeout=30, env=env,
            )
            paths.append(ed25519)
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
            ip_marker = Path(directory) / "ipv6-marker"
            ip_env = env.copy()
            ip_env["GRAVIOLA_SHIM_MARKER"] = str(ip_marker)
            subprocess.run(
                [str(candidate), "-e", "const c=new(require('crypto').X509Certificate)(require('fs').readFileSync(process.argv[1]));if(c.checkIP('::1')!=='::1')process.exitCode=1", str(ipv6)],
                capture_output=True, text=True, check=True, timeout=30, env=ip_env,
            )
            self.assertEqual(ip_marker.read_text().splitlines().count("x509:check-ip"), 1)
            duplicate_marker = Path(directory) / "duplicate-marker"
            duplicate_env = env.copy()
            duplicate_env["GRAVIOLA_SHIM_MARKER"] = str(duplicate_marker)
            subprocess.run(
                [str(candidate), "-e", "const c=new(require('crypto').X509Certificate)(require('fs').readFileSync(process.argv[1]));if(c.checkIP('::1')!==undefined)process.exitCode=1", str(duplicate)],
                capture_output=True, text=True, check=True, timeout=30, env=duplicate_env,
            )
            self.assertNotIn("x509:check-ip", duplicate_marker.read_text().splitlines())
            email_marker = Path(directory) / "email-marker"
            email_env = env.copy()
            email_env["GRAVIOLA_SHIM_MARKER"] = str(email_marker)
            subprocess.run(
                [str(candidate), "-e", "const c=new(require('crypto').X509Certificate)(require('fs').readFileSync(process.argv[1]));if(c.checkEmail('Alice@EXAMPLE.TEST')!=='Alice@EXAMPLE.TEST'||c.checkEmail('alice@example.test')!==undefined)process.exitCode=1", str(email)],
                capture_output=True, text=True, check=True, timeout=30, env=email_env,
            )
            self.assertEqual(email_marker.read_text().splitlines().count("x509:check-email"), 2)
            host_marker = Path(directory) / "host-marker"
            host_env = env.copy()
            host_env["GRAVIOLA_SHIM_MARKER"] = str(host_marker)
            subprocess.run(
                [str(candidate), "-e", "const c=new(require('crypto').X509Certificate)(require('fs').readFileSync(process.argv[1]));if(c.checkHost('EXAMPLE.TEST')!=='Example.test'||c.checkHost('missing.test')!==undefined)process.exitCode=1", str(dns)],
                capture_output=True, text=True, check=True, timeout=30, env=host_env,
            )
            self.assertEqual(host_marker.read_text().splitlines().count("x509:check-host"), 2)
            for unsupported in (duplicate_dns,):
                unsupported_marker = Path(directory) / (unsupported.stem + "-host-marker")
                unsupported_env = env.copy()
                unsupported_env["GRAVIOLA_SHIM_MARKER"] = str(unsupported_marker)
                subprocess.run(
                    [str(candidate), "-e", "const c=new(require('crypto').X509Certificate)(require('fs').readFileSync(process.argv[1]));void c.checkHost('www.example.test')", str(unsupported)],
                    capture_output=True, text=True, check=True, timeout=30, env=unsupported_env,
                )
                self.assertNotIn("x509:check-host", unsupported_marker.read_text().splitlines())
            for unsupported in (duplicate_email,):
                unsupported_marker = Path(directory) / (unsupported.stem + "-marker")
                unsupported_env = env.copy()
                unsupported_env["GRAVIOLA_SHIM_MARKER"] = str(unsupported_marker)
                subprocess.run(
                    [str(candidate), "-e", "const c=new(require('crypto').X509Certificate)(require('fs').readFileSync(process.argv[1]));void c.checkEmail('Alice@example.test')", str(unsupported)],
                    capture_output=True, text=True, check=True, timeout=30, env=unsupported_env,
                )
                self.assertNotIn("x509:check-email", unsupported_marker.read_text().splitlines())
            complex_marker = Path(directory) / "complex-email-owned-marker"
            complex_env = env.copy()
            complex_env["GRAVIOLA_SHIM_MARKER"] = str(complex_marker)
            subprocess.run(
                [str(candidate), "-e", "const c=new(require('crypto').X509Certificate)(require('fs').readFileSync(process.argv[1]));if(c.checkEmail('Alice@example.test')!=='Alice@example.test')process.exitCode=1", str(complex_email)],
                capture_output=True, text=True, check=True, timeout=30, env=complex_env,
            )
            self.assertIn("x509:check-email", complex_marker.read_text().splitlines())
            marks = set(marker.read_text().splitlines())
            self.assertTrue({f"x509:{field}" for field in (1, 2, 3, 4, 6, 7, 8)} <= marks)
            self.assertTrue({"x509:other", "x509:ca", "x509:usages", "x509:time", "x509:extensions", "x509:tbs", "x509:subject-name", "x509:issuer-name", "x509:signature", "x509:version", "x509:pem", "sha1", "sha256", "sha512"} <= marks)

    def test_owned_handle_is_reused_for_certificate_getters(self):
        candidate = Path(os.environ.get(
            "NODE_BUILD_TEST_BINARY",
            str(REPO_ROOT / "build/src/node-v26.14.0/out/Release/node"),
        ))
        if not candidate.is_file():
            self.skipTest("native Node artifact not built")
        scratch = REPO_ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            marker = Path(directory) / "marker"
            env = os.environ.copy()
            env.pop("NODE_OPTIONS", None)
            env["GRAVIOLA_SHIM_MARKER"] = str(marker)
            script = (
                "const c=new(require('crypto').X509Certificate)(require('fs').readFileSync(process.argv[1]));"
                "for(let i=0;i<3;i++){void c.subject;void c.issuer;void c.subjectName;"
                "void c.extensions;void c.signature;void c.tbs;void c.ca;}"
                "void c.toLegacyObject();void c.checkIP('127.0.0.1');void c.checkIP('::1');"
            )
            subprocess.run(
                [str(candidate), "-e", script, str(REPO_ROOT / "tests/fixtures/test-cert.pem")],
                capture_output=True, text=True, check=True, timeout=30, env=env,
            )
            marks = marker.read_text().splitlines()
            self.assertEqual(marks.count("x509:input"), 1)
            self.assertEqual(marks.count("x509:new"), 3)
            self.assertEqual(marks.count("x509:spki"), 1)
            self.assertEqual(marks.count("x509:check-ip"), 2)

    def test_direct_input_precedence_matches_reference(self):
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
            root = Path(directory)
            for mode in ("pem", "der", "der-tail", "der-two", "der-embedded-pem", "pem-two", "pem-prefix", "pem-mismatch"):
                with self.subTest(mode=mode):
                    marker = root / mode
                    env = os.environ.copy()
                    env.pop("NODE_OPTIONS", None)
                    env.pop("GRAVIOLA_SHIM_MARKER", None)
                    outputs = []
                    for binary in (reference, candidate):
                        run_env = env.copy()
                        if binary == candidate:
                            run_env["GRAVIOLA_SHIM_MARKER"] = str(marker)
                        result = subprocess.run(
                            [str(binary), str(REPO_ROOT / "tests/fixtures/x509/input-mode.js"), mode,
                             str(REPO_ROOT / "tests/fixtures/test-cert.pem"), str(REPO_ROOT / "tests/fixtures/tls/server.pem")],
                            capture_output=True, text=True, check=True, timeout=30, env=run_env,
                        )
                        outputs.append(result.stdout)
                    self.assertEqual(outputs[0], outputs[1])
                    marks = marker.read_text().splitlines()
                    # The fixture also constructs the first certificate to obtain its DER.
                    expected = 3 if mode == "der-two" else 2 if mode in ("pem", "der", "der-tail") else 1
                    self.assertEqual(marks.count("x509:input"), expected)

    def test_ed25519_peer_details_use_owned_der(self):
        self.check_named_peer("ed25519", "x509:spki")

    def test_p384_peer_details_use_owned_der(self):
        self.check_named_peer("p384", "x509:p384")

    def test_self_issued_name_canonicalization_fallback(self):
        self.check_named_peer("ed25519", "x509:spki", "mixed-name")

    def test_invalid_peer_time_keeps_original_handle_path(self):
        self.check_named_peer("ed25519", "x509:spki", "invalid-time")

    def check_named_peer(self, algorithm, service, variant=""):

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
            root = Path(directory)
            der, key, cert, ready, marker = (root / name for name in ("cert.der", "key.pem", "cert.pem", "ready", "marker"))
            env = os.environ.copy()
            env.pop("NODE_OPTIONS", None)
            env.pop("GRAVIOLA_SHIM_MARKER", None)
            subprocess.run(
                [reference, str(REPO_ROOT / "tests/fixtures/x509/signed.js"), str(der), str(key), algorithm, variant],
                capture_output=True, text=True, check=True, timeout=30, env=env,
            )
            cert.write_text(ssl.DER_cert_to_PEM_cert(der.read_bytes()))
            server = subprocess.Popen(
                [reference, str(REPO_ROOT / "tests/fixtures/x509/ed-peer-server.js"), str(cert), str(key), "0", str(ready)],
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=env,
            )
            try:
                deadline = time.monotonic() + 10
                while not ready.exists() and server.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue(ready.exists(), f"{algorithm} TLS server did not start")
                port = int(ready.read_text())
                outputs = []
                for binary in (reference, candidate):
                    run_env = env.copy()
                    if binary == candidate:
                        run_env["GRAVIOLA_SHIM_MARKER"] = str(marker)
                    result = subprocess.run(
                        [str(binary), str(REPO_ROOT / "tests/fixtures/x509/ed-peer-client.js"), str(port)],
                        capture_output=True, text=True, check=True, timeout=30, env=run_env,
                    )
                    outputs.append(result.stdout)
                if variant == "invalid-time":
                    stock, product = (json.loads(output) for output in outputs)
                    self.assertFalse(stock[0])
                    self.assertFalse(product[0])
                    self.assertEqual(stock[2:], product[2:])
                else:
                    self.assertEqual(outputs[0], outputs[1])
                x509_results = []
                x509_marker = root / "x509-marker"
                for binary in (reference, candidate):
                    x509_env = env.copy()
                    if binary == candidate:
                        x509_env["GRAVIOLA_SHIM_MARKER"] = str(x509_marker)
                    result = subprocess.run(
                        [str(binary), str(REPO_ROOT / "tests/fixtures/x509/peer-x509-client.js"), str(port)],
                        capture_output=True, text=True, check=True, timeout=30, env=x509_env,
                    )
                    x509_results.append(result.stdout)
                self.assertEqual(x509_results[0], x509_results[1])
                if variant == "invalid-time":
                    self.assertNotIn("x509:eligible", x509_marker.read_text().splitlines())
                else:
                    self.assertEqual(x509_marker.read_text().splitlines().count("x509:eligible"), 1)
                if variant == "invalid-time":
                    for binary in (reference, candidate):
                        result = subprocess.run(
                            [str(binary), str(REPO_ROOT / "tests/fixtures/x509/ed-peer-client.js"), str(port), "strict"],
                            capture_output=True, text=True, check=True, timeout=30, env=env,
                        )
                        self.assertTrue(result.stdout.strip())
                if variant != "invalid-time":
                    strict_results = []
                    strict_marker = root / "strict-marker"
                    for binary in (reference, candidate):
                        strict_env = env.copy()
                        if binary == candidate:
                            strict_env["GRAVIOLA_SHIM_MARKER"] = str(strict_marker)
                        result = subprocess.run(
                            [str(binary), str(REPO_ROOT / "tests/fixtures/x509/ed-peer-client.js"), str(port), "strict"],
                            capture_output=True, text=True, check=True, timeout=30, env=strict_env,
                        )
                        strict_results.append(result.stdout)
                    self.assertEqual(strict_results, ["DEPTH_ZERO_SELF_SIGNED_CERT\n"] * 2)
                    strict_marks = strict_marker.read_text().splitlines()
                    self.assertIn("x509:subject-der", strict_marks)
                    self.assertIn("x509:issuer-der", strict_marks)
                if not variant:
                    trusted_results = []
                    for binary in (reference, candidate):
                        result = subprocess.run(
                            [str(binary), str(REPO_ROOT / "tests/fixtures/x509/ed-peer-client.js"), str(port), "trusted", str(cert)],
                            capture_output=True, text=True, check=True, timeout=30, env=env,
                        )
                        trusted_results.append(result.stdout)
                    self.assertEqual(trusted_results[0], trusted_results[1])
                    bad_host_results = []
                    for binary in (reference, candidate):
                        result = subprocess.run(
                            [str(binary), str(REPO_ROOT / "tests/fixtures/x509/ed-peer-client.js"), str(port), "bad-host", str(cert)],
                            capture_output=True, text=True, check=True, timeout=30, env=env,
                        )
                        bad_host_results.append(result.stdout)
                    self.assertEqual(bad_host_results, ["ERR_TLS_CERT_ALTNAME_INVALID\n"] * 2)
                marks = marker.read_text().splitlines()
                self.assertGreaterEqual(marks.count(service), 2)
                if variant != "invalid-time":
                    # Unknown-issuer diagnostics also parse the peer to check configured intermediates.
                    self.assertEqual(marks.count("x509:new"),
                                     marks.count("x509:spki") + marks.count("x509:subject-der") + 1)
            finally:
                if server.poll() is None:
                    server.terminate()
                try:
                    server.communicate(timeout=10)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.communicate(timeout=10)

    def test_peer_x509_chain_and_clone_match_reference(self):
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
            root = Path(directory)
            fixture = REPO_ROOT / "tests/fixtures/tls"
            chain = root / "chain.pem"
            chain.write_bytes((fixture / "server.pem").read_bytes() + (fixture / "ca.pem").read_bytes())
            ready, marker = root / "ready", root / "marker"
            env = os.environ.copy()
            env.pop("NODE_OPTIONS", None)
            env.pop("NODE_EXTRA_CA_CERTS", None)
            env.pop("GRAVIOLA_SHIM_MARKER", None)
            server = subprocess.Popen(
                [reference, str(REPO_ROOT / "tests/fixtures/x509/ed-peer-server.js"), str(chain),
                 str(fixture / "server-key.pem"), "0", str(ready)],
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=env,
            )
            try:
                deadline = time.monotonic() + 10
                while not ready.exists() and server.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue(ready.exists(), "chain TLS server did not start")
                outputs = []
                for binary in (reference, candidate):
                    run_env = env.copy()
                    if binary == candidate:
                        run_env["GRAVIOLA_SHIM_MARKER"] = str(marker)
                    result = subprocess.run(
                        [str(binary), str(REPO_ROOT / "tests/fixtures/x509/peer-chain-client.js"),
                         ready.read_text(), str(fixture / "ca.pem")],
                        capture_output=True, text=True, check=True, timeout=30, env=run_env,
                    )
                    outputs.append(result.stdout)
                self.assertEqual(outputs[0], outputs[1])
                self.assertEqual(marker.read_text().splitlines().count("x509:eligible"), 2)
            finally:
                if server.poll() is None:
                    server.terminate()
                try:
                    server.communicate(timeout=10)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.communicate(timeout=10)

    def test_rsa_peer_details_use_owned_der(self):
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
            root = Path(directory)
            cert = REPO_ROOT / "tests/fixtures/test-cert.pem"
            key = REPO_ROOT / "tests/fixtures/test-key.pem"
            ready, marker = root / "ready", root / "marker"
            env = os.environ.copy()
            env.pop("NODE_OPTIONS", None)
            env.pop("NODE_EXTRA_CA_CERTS", None)
            env.pop("GRAVIOLA_SHIM_MARKER", None)
            server = subprocess.Popen(
                [reference, str(REPO_ROOT / "tests/fixtures/x509/ed-peer-server.js"), str(cert), str(key), "0", str(ready)],
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=env,
            )
            try:
                deadline = time.monotonic() + 10
                while not ready.exists() and server.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue(ready.exists(), "RSA TLS server did not start")
                port = ready.read_text()
                outputs = []
                for binary in (reference, candidate):
                    run_env = env.copy()
                    if binary == candidate:
                        run_env["GRAVIOLA_SHIM_MARKER"] = str(marker)
                    result = subprocess.run(
                        [str(binary), str(REPO_ROOT / "tests/fixtures/x509/rsa-peer-client.js"), port, str(cert)],
                        capture_output=True, text=True, check=False, timeout=30, env=run_env,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    outputs.append(result.stdout)
                stock, product = (json.loads(output) for output in outputs)
                self.assertEqual(stock[1:], product[1:])
                marks = marker.read_text().splitlines()
                self.assertGreaterEqual(marks.count("x509:spki"), 2)
                self.assertNotIn("x509:p256", marks)
                self.assertGreaterEqual(marks.count("x509:rsa"), 4)
                self.assertEqual(marks.count("x509:new"), marks.count("x509:spki"))
                x509_marker = root / "rsa-x509-marker"
                x509_results = []
                for binary in (reference, candidate):
                    x509_env = env.copy()
                    if binary == candidate:
                        x509_env["GRAVIOLA_SHIM_MARKER"] = str(x509_marker)
                    result = subprocess.run(
                        [str(binary), str(REPO_ROOT / "tests/fixtures/x509/peer-x509-client.js"), port, "localhost"],
                        capture_output=True, text=True, check=True, timeout=30, env=x509_env,
                    )
                    x509_results.append(result.stdout)
                self.assertEqual(x509_results[0], x509_results[1])
                self.assertEqual(x509_marker.read_text().splitlines().count("x509:eligible"), 1)
            finally:
                if server.poll() is None:
                    server.terminate()
                try:
                    server.communicate(timeout=10)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.communicate(timeout=10)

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
            self.assertTrue({"x509:other", "x509:ca", "x509:usages", "x509:subject-name", "x509:issuer-name", "sha1", "sha256", "sha512"} <= marks)
            calls = marker.read_text().splitlines()
            self.assertGreaterEqual(calls.count("x509:p256"), 2)
            self.assertEqual(calls.count("x509:new"), 3)
            self.assertEqual(calls.count("x509:p256") - calls.count("x509:new"), 2)


if __name__ == "__main__":
    unittest.main()
