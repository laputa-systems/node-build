import hashlib
import io
import json
import subprocess
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from buildsys import icu4x, inputs

REPO_ROOT = Path(__file__).resolve().parents[1]
TRIPLE = "x86_64-unknown-linux-musl"


class ICU4XProducerTest(unittest.TestCase):
    def setUp(self):
        scratch = REPO_ROOT / ".work"
        scratch.mkdir(exist_ok=True)
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(dir=scratch)))
        self.manifest = self.root / icu4x.WORKSPACE
        self.manifest.mkdir(parents=True)
        self.lock = self.manifest / "Cargo.lock"
        (self.root / "bootstrap.lock.json").write_bytes((REPO_ROOT / "bootstrap.lock.json").read_bytes())
        payload = b'[package]\nname = "sample"\nversion = "1.2.3"\n'
        tar = io.BytesIO()
        with tarfile.open(fileobj=tar, mode="w:gz") as archive:
            member = tarfile.TarInfo("sample-1.2.3/Cargo.toml")
            member.size = len(payload)
            archive.addfile(member, io.BytesIO(payload))
        self.crate = tar.getvalue()
        self.checksum = hashlib.sha256(self.crate).hexdigest()
        self.lock.write_text(
            '[[package]]\nname = "sample"\nversion = "1.2.3"\n'
            f'source = "{icu4x.CRATES_IO}"\nchecksum = "{self.checksum}"\n'
        )
        ucd = io.BytesIO()
        with zipfile.ZipFile(ucd, "w") as archive:
            archive.writestr("auxiliary/GraphemeBreakTest.txt", "test cases")
            for name in ("root_emoji", "root_eor", "root_search", "ar_compat", "de_phonebook"):
                archive.writestr(f"collation/unihan/{name}_meta.toml", "")
            archive.writestr(
                "cldr-core/supplemental/parentLocales.json",
                '{"supplemental":{"parentLocales":{"parentLocale":{"en-GB":"en-001"}}}}',
            )
            archive.writestr(
                "cldr-core/supplemental/likelySubtags.json",
                '{"supplemental":{"likelySubtags":{"de":"de-Latn-DE"}}}',
            )
            archive.writestr(
                "cldr-core/supplemental/calendarPreferenceData.json",
                '{"supplemental":{"calendarPreferenceData":{"001":["gregorian"]}}}',
            )
            archive.writestr(
                "cldr-core/supplemental/weekData.json",
                '{"supplemental":{"weekData":{"firstDay":{"001":"mon","US":"sun"},'
                '"weekendStart":{"001":"sat"},"weekendEnd":{"001":"sun"}}}}',
            )
            archive.writestr(
                "cldr-core/supplemental/territoryInfo.json",
                '{"supplemental":{"territoryInfo":{"US":{}}}}',
            )
            archive.writestr(
                "cldr-core/supplemental/plurals.json",
                '{"supplemental":{"plurals-type-cardinal":{"en":{},"pt-PT":{},"und":{}}}}',
            )
            archive.writestr("cldr-core/defaultContent.json", '{"defaultContent":[]}')
            archive.writestr(
                "cldr-bcp47/bcp47/calendar.json",
                '{"keyword":{"u":{"ca":{"islamicc":{"_preferred":"islamic-civil"},'
                '"gregory":{"_alias":"gregorian"}}}}}',
            )
            archive.writestr(
                "cldr-bcp47/bcp47/transform.json",
                '{"keyword":{"t":{"m0":{"prprname":{"_alias":"names"}}}}}',
            )
            archive.writestr(
                "cldr-localenames-full/main/en-001/territories.json",
                '{"main":{"en-001":{"localeDisplayNames":{"territories":{"MM":"Myanmar","MM-alt-short":"MM"}}}}}',
            )
            archive.writestr(
                "cldr-localenames-full/main/en/localeDisplayNames.json",
                '{"main":{"en":{"localeDisplayNames":{"types":{"calendar":{"roc":"Minguo","core":"not a calendar"}}}}}}',
            )
            archive.writestr(
                "cldr-localenames-full/main/fr/languages.json",
                '{"main":{"fr":{"localeDisplayNames":{"languages":{"de":"allemand","es":"espagnol","fr":"français"}}}}}',
            )
            archive.writestr(
                "cldr-localenames-full/main/en/scripts.json",
                '{"main":{"en":{"localeDisplayNames":{"scripts":{"Saur":"Saurashtra"}}}}}',
            )
            archive.writestr(
                "cldr-localenames-full/main/de/scripts.json",
                '{"main":{"de":{"localeDisplayNames":{"scripts":{"Saur":"Saurashtra"}}}}}',
            )
            archive.writestr(
                "cldr-numbers-full/main/en/currencies.json",
                '{"main":{"en":{"numbers":{"currencies":{"USD":{"displayName":"US Dollar",'
                '"displayName-count-one":"US dollar","displayName-count-other":"US dollars",'
                '"symbol":"$","symbol-alt-narrow":"$"}}}}}}',
            )
            archive.writestr(
                "cldr-numbers-full/main/en/numbers.json",
                json.dumps({"main": {"en": {"numbers": {
                    "decimalFormats-numberSystem-latn": {
                        "standard": "#,##0.###",
                        "short": {"decimalFormat": {
                            "1000-count-one": "0K", "1000-count-other": "0K",
                        }},
                        "long": {"decimalFormat": {
                            "1000-count-one": "0 thousand", "1000-count-other": "0 thousand",
                        }},
                    },
                    "currencyFormats-numberSystem-latn": {
                        "standard": "¤#,##0.00",
                        "accounting": "¤#,##0.00;(¤#,##0.00)",
                        "short": {"standard": {
                            "1000-count-one": "¤0K", "1000-count-other": "¤0K",
                        }},
                        "unitPattern-count-one": "{0} {1}",
                        "unitPattern-count-other": "{0} {1}",
                    },
                }}}}),
            )
            archive.writestr(
                "cldr-units-full/main/en/units.json",
                json.dumps({"main": {"en": {"units": {
                    width: {
                        "per": {"compoundUnitPattern": "{0} per {1}"},
                        "length-meter": {
                            "unitPattern-count-one": "{0} meter",
                            "unitPattern-count-other": "{0} meters",
                            "perUnitPattern": "{0} per meter",
                        },
                    }
                    for width in ("long", "short", "narrow")
                }}}}),
            )
            for locale, fields in (
                ("und", {field: {"displayName": field} for field in icu4x.display_fields.FIELDS}),
                ("en-001", {"week-short": {"displayName": "wk."}}),
                ("en-GB", {"week": {"displayName": "week (GB)"}}),
            ):
                archive.writestr(
                    f"cldr-dates-full/main/{locale}/dateFields.json",
                    json.dumps({"main": {locale: {"dates": {"fields": fields}}}}),
                )
            archive.writestr(
                "cldr-core/supplemental/currencyData.json",
                '{"supplemental":{"currencyData":{"fractions":{'
                '"DEFAULT":{"_digits":"2"},"JPY":{"_digits":"0"},"RSD":{"_digits":"0"},'
                '"CHF":{"_digits":"2","_cashRounding":"5"}}}}}',
            )
            archive.writestr(
                "cldr-dates-full/main/fr/ca-gregorian.json",
                json.dumps({"main": {"fr": {"dates": {"calendars": {"gregorian": {
                    "dateTimeFormats": {"intervalFormats": {"intervalFormatFallback": "{0} au {1}"}}
                }}}}}}),
            )
            archive.writestr(
                "cldr-core/supplemental/numberingSystems.json",
                '{"supplemental":{"numberingSystems":{'
                '"fullwide":{"_type":"numeric","_digits":"０１２３４５６７８９"},'
                '"roman":{"_type":"algorithmic"}}}}',
            )
            archive.writestr(
                "cldr-numbers-full/main/fr/numbers.json",
                '{"main":{"fr":{"numbers":{"symbols-numberSystem-latn":'
                '{"percentSign":"%","exponential":"E","infinity":"∞","nan":"NaN"},'
                '"percentFormats-numberSystem-latn":{"standard":"#,##0 %"}}}}}',
            )
        self.ucd = ucd.getvalue()
        inputs.render_json({"schema_version": 1, "inputs": [{
            "name": "unicode-ucd", "version": "17.0.0",
            "url": "https://www.unicode.org/Public/17.0.0/ucd/UCD.zip",
            "sha256": hashlib.sha256(self.ucd).hexdigest(), "size": len(self.ucd),
        }, {
            "name": "icu4x-icuexport", "version": "78.3",
            "url": "https://example.test/export.zip",
            "sha256": hashlib.sha256(self.ucd).hexdigest(), "size": len(self.ucd),
        }, {
            "name": "icu4x-cldr", "version": "48.0.0",
            "url": "https://example.test/cldr.zip",
            "sha256": hashlib.sha256(self.ucd).hexdigest(), "size": len(self.ucd),
        }, {
            "name": "icu4x-tzdb", "version": "2026c",
            "url": "https://example.test/tzdb.tar.gz",
            "sha256": self.checksum, "size": len(self.crate),
        }]}, self.root / "sources.lock.json")

    def acquire(self):
        def download(entry, path):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(self.crate if path.suffix in (".crate", ".gz") else self.ucd)
            return path

        with patch.object(icu4x.locks, "fetch_input", side_effect=download) as fetch:
            paths = icu4x.fetch(self.root)
        self.assertEqual(
            [call.args[0].url for call in fetch.call_args_list],
            ["https://www.unicode.org/Public/17.0.0/ucd/UCD.zip",
             "https://example.test/export.zip",
             "https://example.test/cldr.zip",
             "https://example.test/tzdb.tar.gz",
             "https://static.crates.io/crates/sample/sample-1.2.3.crate"],
        )
        return paths

    def test_missing_and_corrupt_inputs_fail_before_compilation(self):
        with (
            patch.object(icu4x.subprocess, "run") as run,
            patch.object(icu4x.locks, "fetch_input") as fetch,
        ):
            with self.assertRaisesRegex(icu4x.ICU4XError, "run fetch --icu4x first"):
                icu4x.build(self.root, TRIPLE, 2)
            fetch.assert_not_called()
            run.assert_not_called()
        ucd, export, cldr, tzdb, crate = self.acquire()
        for path in (ucd, export, cldr, tzdb, crate):
            with self.subTest(path=path.name), patch.object(icu4x.subprocess, "run") as run:
                original = path.read_bytes()
                path.write_bytes(bytes([original[0] ^ 1]) + original[1:])
                with self.assertRaisesRegex(icu4x.ICU4XError, "sha256 .* != pinned"):
                    icu4x.build(self.root, TRIPLE, 2)
                run.assert_not_called()
                path.write_bytes(original)

    def test_build_uses_verified_offline_workspace_and_publishes_archive(self):
        self.acquire()
        calls = []

        def run(argv, *, env, check):
            self.assertTrue(check)
            calls.append(argv[-1] if argv[0] == "rustup" else Path(argv[0]).name)
            data = Path(env["NODE_ICU4X_DATA"])
            work = data.parent
            self.assertEqual(env["RUSTC_WRAPPER"], "kache")
            self.assertEqual(env["CARGO_NET_OFFLINE"], "true")
            if argv[0] == "rustup":
                self.assertIn("--frozen", argv)
                self.assertTrue((work / icu4x.VENDOR / "sample-1.2.3/.cargo-checksum.json").is_file())
            if argv[-1] == "node-icu4x":
                self.assertTrue(data.joinpath("mod.rs").is_file())
                generated_digits = (data / "currency_digits.rs").read_text()
                self.assertIn('(*b"JPY", 0)', generated_digits)
                self.assertNotIn('b"RSD"', generated_digits)
                self.assertNotIn('b"CHF"', generated_digits)
                generated_aliases = (data / "locale_aliases.rs").read_text()
                self.assertIn('(("u", "ca", "islamicc"), "islamic-civil")', generated_aliases)
                self.assertIn('(("t", "m0", "names"), "prprname")', generated_aliases)
                self.assertNotIn('"gregorian"', generated_aliases)
                generated_fields = (data / "display_fields.rs").read_text()
                self.assertIn('("en-GB", 1)', generated_fields)
                self.assertIn('"wk."', generated_fields)
                self.assertIn('"week (GB)"', generated_fields)
                self.assertIn(TRIPLE, argv)
                artifact = work / "target" / TRIPLE / "release/libnode_icu4x.a"
                artifact.parent.mkdir(parents=True)
                artifact.write_bytes(b"static archive")
            elif argv[0] != "rustup":
                self.assertEqual(
                    (argv[1] / "ucd/auxiliary/GraphemeBreakTest.txt").read_text(), "test cases",
                )
                self.assertEqual(argv[2].read_bytes(), self.ucd)
                self.assertEqual(argv[3].read_bytes(), self.ucd)
                self.assertTrue((argv[4] / "sample-1.2.3/Cargo.toml").is_file())
                data.mkdir()
                data.joinpath("mod.rs").write_text("generated data")

        def generate(ucd, export, dest):
            self.assertEqual(ucd.read_bytes(), self.ucd)
            self.assertEqual(export.read_bytes(), self.ucd)
            dest.write_text("generated properties")

        with (
            patch.object(icu4x.subprocess, "run", side_effect=run),
            patch.object(icu4x.regexp_data, "generate", side_effect=generate),
        ):
            result = icu4x.build(self.root, TRIPLE, 2)
        self.assertEqual(calls, ["node-icu4x-generator", "node-icu4x-generator", "node-icu4x"])
        self.assertEqual(result.read_bytes(), b"static archive")
        self.assertEqual(result.with_name("mod.rs").read_text(), "generated data")
        digits = result.with_name("numbering_digits.rs").read_text()
        self.assertIn(r"""("fullwide", ['\u{ff10}'""", digits)
        self.assertNotIn("roman", digits)
        affixes = result.with_name("number_affixes.rs").read_text(encoding="utf-8")
        self.assertIn('(("fr", "latn"), Affixes("#,##0 %", "%", "E", "∞", "NaN", "~", "{0}–{1}"))', affixes)
        number_format = result.with_name("number_format_data.rs").read_text(encoding="utf-8")
        self.assertIn('("latn", NumberSystemPatterns("#,##0.###", "¤#,##0.00"', number_format)
        self.assertIn('("USD", CurrencyNames(Some("$"), Some("$")', number_format)
        self.assertIn('(3, -3, ["0K"', number_format)
        self.assertIn('("meter", UnitPatterns(', number_format)
        self.assertIn('Some("{0} per meter")', number_format)
        ranges = result.with_name("date_range_patterns.rs").read_text(encoding="utf-8")
        self.assertIn('("fr", "{0} au {1}")', ranges)
        names = result.with_name("display_locale_names.rs").read_text()
        self.assertIn('"Myanmar"', names)
        self.assertIn('"Minguo"', names)
        self.assertIn('"Sourashtra"', names)
        self.assertIn('"Saurashtra"', names)
        self.assertIn('"US Dollar"', names)
        self.assertNotIn('"not a calendar"', names)
        language = names.split("mod language {", 1)[1].split("mod variant {", 1)[0]
        self.assertIn('concat!(\n    "",\n    "allemand",\n    "espagnol",\n    "français",', language)
        self.assertIn("LABEL_OFFSETS: &[u32] = &[\n    0, 0, 8, 16, 25,", language)
        keywords = result.with_name("node-collation-keywords.h").read_text()
        self.assertIn('kAllCollations = "compat emoji eor phonebk"', keywords)
        self.assertIn('kRootCollations = "emoji eor"', keywords)
        self.assertIn('{"de", "Latn", "phonebk"}', keywords)
        self.assertNotIn("search", keywords)
        metadata = result.with_name("node-locale-metadata.h").read_text()
        self.assertIn('kCalendarInventory = "gregory islamic-civil"', metadata)
        self.assertIn('kPluralLocales[] = {\n  "en",\n  "pt-PT",\n};', metadata)
        self.assertIn('{"001", "gregory"}', metadata)
        self.assertIn('{"US", "767"}', metadata)
        self.assertEqual(result.with_name(icu4x.regexp_data.PROPERTY_HEADER).read_text(), "generated properties")
        self.assertEqual(list(result.parent.glob("build-*")), [])

        def fail_build(argv, *, env, check):
            if argv[-1] == "node-icu4x":
                raise subprocess.CalledProcessError(1, argv)
            run(argv, env=env, check=check)

        with (
            patch.object(icu4x.subprocess, "run", side_effect=fail_build),
            patch.object(icu4x.regexp_data, "generate", side_effect=generate),
            self.assertRaises(icu4x.ICU4XError),
        ):
            icu4x.build(self.root, TRIPLE, 2)
        self.assertEqual(result.read_bytes(), b"static archive")
        self.assertEqual(list(result.parent.glob("build-*")), [])
