import unittest

from buildsys import ratchets


class RatchetTest(unittest.TestCase):
    def test_nm_counts_only_requested_global_symbol_kind(self):
        output = "                 U _EVP_EncryptInit\n00000000 T _EVP_DigestInit\n00000000 t _private\n"
        prefix = "_" if ratchets.sys.platform != "darwin" else ""
        self.assertEqual(ratchets.nm_symbols(output, undefined=True), {prefix + "EVP_EncryptInit"})
        self.assertEqual(ratchets.nm_symbols(output, undefined=False), {prefix + "EVP_DigestInit"})

    def test_census_rejects_new_symbols_and_permits_retirement(self):
        self.assertEqual(ratchets.compare_census({"a", "c"}, ["a", "b"]), {"c"})
        with self.assertRaises(ratchets.RatchetError):
            ratchets.compare_census({"a"}, {"a": 1})

    def test_suite_requires_complete_tap_and_tagged_baseline(self):
        report = "TAP version 13\n1..2\nok 1 parallel/test-crypto-a\nnot ok 2 parallel/test-tls-b\n"
        observed = ratchets.parse_tap(report)
        self.assertEqual(observed, {"parallel/test-tls-b"})
        self.assertEqual(ratchets.compare_suite(observed, {"parallel/test-tls-b": "T2b"}), set())
        self.assertEqual(ratchets.compare_suite(observed, {"other": "retire"}), observed)
        for invalid in (report.replace("1..2", "1..3"), report.replace("not ok 2", "not ok 1")):
            with self.subTest(invalid=invalid), self.assertRaises(ratchets.RatchetError):
                ratchets.parse_tap(invalid)
        with self.assertRaises(ratchets.RatchetError):
            ratchets.compare_suite(observed, {"parallel/test-tls-b": "unassigned"})
