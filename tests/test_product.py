import hashlib
import json
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from buildlib import macho

from buildsys import (
    macho_paths,
    node,
    product,
    qualify_runner,
    relocate,
    reproduce,
    smoke,
    validate_product,
)
from buildsys import package as packager
from tests.test_elf import build_image


def build_version_command(platform: int = 1, minos: int = 26 << 16,
                         sdk: int = 27 << 16) -> bytes:
    return struct.pack("<2I4I", 0x32, 24, platform, minos, sdk, 0)


def named_command(cmd: int, name: str) -> bytes:
    encoded = name.encode() + b"\x00"
    size = 12 + len(encoded)
    padding = b"\x00" * (-size % 8)
    return struct.pack("<3I", cmd, size + len(padding), 12) + encoded + padding


def make_macho(commands, *, cputype: int = macho.CPU_TYPE_ARM64,
               filetype: int = macho.MH_EXECUTE, flags: int = macho.MH_PIE) -> bytes:
    body = b"".join(commands)
    header = struct.pack(
        "<IiiIIIII", 0xFEEDFACF, cputype, 3, filetype, len(commands), len(body), flags, 0
    )
    return header + body


def write_temp(data: bytes) -> Path:
    path = REPO_ROOT / ".work" / "tmp" / "macho-probe"
    path.write_bytes(data)
    return path


class MachOTest(unittest.TestCase):
    def tearDown(self):
        (REPO_ROOT / ".work" / "tmp" / "macho-probe").unlink(missing_ok=True)

    def test_reads_pie_flag(self):
        info = macho.read_header(write_temp(make_macho([build_version_command()])))
        self.assertTrue(info.pie)
        self.assertTrue(info.is_64)
        self.assertEqual(info.arch, "arm64")
        self.assertEqual(info.kind, "execute")

    def test_reads_non_pie_flag(self):
        info = macho.read_header(write_temp(make_macho([build_version_command()], flags=0)))
        self.assertFalse(info.pie)

    def test_distinguishes_x86_64(self):
        info = macho.read_header(
            write_temp(make_macho([build_version_command()], cputype=macho.CPU_TYPE_X86_64))
        )
        self.assertEqual(info.arch, "x86_64")

    def test_rejects_fat(self):
        path = write_temp(b"\xca\xfe\xba\xbe" + b"\x00" * 28)
        with self.assertRaises(macho.MachOError):
            macho.read_header(path)

    def test_rejects_garbage(self):
        with self.assertRaises(macho.MachOError):
            macho.read_header(write_temp(b"not a mach-o file at all!!!!!!!!"))

    def test_rejects_truncated_commands(self):
        header = struct.pack("<IiiIIIII", 0xFEEDFACF, macho.CPU_TYPE_ARM64, 3, 2, 1, 24, 0x200000, 0)
        with self.assertRaises(macho.MachOError):
            macho.load_commands(write_temp(header + b"\x32\x00"))

    def test_build_version_floor(self):
        version = macho.build_version(write_temp(make_macho([build_version_command()])))
        assert version is not None
        self.assertEqual(version.minos, "26.0")
        self.assertEqual(version.platform_name, "macos")

    def test_missing_build_version_is_none(self):
        self.assertIsNone(macho.build_version(write_temp(make_macho([]))))

    def test_dependencies_and_rpaths(self):
        image = make_macho([
            named_command(0x0C, "/usr/lib/libc++.1.dylib"),
            named_command(0x8000001C, "@loader_path/../lib"),
        ])
        path = write_temp(image)
        self.assertEqual(macho.dependencies(path), ["/usr/lib/libc++.1.dylib"])
        self.assertEqual(macho.rpaths(path), ["@loader_path/../lib"])

    def test_string_offset_outside_command_rejected(self):
        bad = struct.pack("<3I", 0x0C, 12, 9999)
        with self.assertRaises(macho.MachOError):
            macho.dependencies(write_temp(make_macho([bad])))

    def test_inspect_report_shape(self):
        report = macho.inspect(write_temp(make_macho([build_version_command()])))
        self.assertEqual(
            (report["arch"], report["kind"], report["pie"], report["minos"]),
            ("arm64", "execute", True, "26.0"),
        )

    def test_system_load_path(self):
        self.assertTrue(macho_paths.system_load_path("/usr/lib/libc++.1.dylib"))
        self.assertTrue(macho_paths.system_load_path("/System/Library/Frameworks/CoreFoundation.framework"))
        self.assertFalse(macho_paths.system_load_path("/opt/local/lib/libx.dylib"))
        self.assertFalse(macho_paths.system_load_path("/usr/lib/"))


class MachOPathTest(unittest.TestCase):
    def test_references_resolve_against_the_image_or_actual_executables(self):
        with tempfile.TemporaryDirectory(dir=REPO_ROOT / ".work" / "tmp") as temp:
            outside = Path(temp).resolve()
            install = outside / "node"
            image = install / "lib" / "artifact.dylib"
            node_path = install / "bin" / "node"
            helper = install / "helpers" / "tool"
            for entry in (image, node_path, helper):
                entry.parent.mkdir(parents=True)
                entry.touch()
            self.assertEqual(macho_paths.resolve_image_path("@loader_path", image, install), image.parent)
            self.assertEqual(macho_paths.resolve_image_path("@loader_path/artifact.dylib", image, install), image)
            self.assertEqual(macho_paths.resolve_image_path("@executable_path", image, install, node_path), node_path.parent)
            self.assertIsNone(macho_paths.resolve_image_path("@executable_path", image, install))
            self.assertIsNone(macho_paths.resolve_image_path("@executable_path/program", image, install))
            self.assertEqual(
                macho_paths.rpath_directories("@executable_path", image, install, [node_path, helper]),
                [node_path.parent, helper.parent],
            )
            self.assertEqual(
                macho_paths.rpath_directories("@executable_path/resources", image, install, [node_path, helper]),
                [node_path.parent / "resources", helper.parent / "resources"],
            )
            self.assertEqual(macho_paths.rpath_directories("@loader_path/artifact.dylib", image, install, [node_path]), [image])
            self.assertEqual(macho_paths.rpath_directories("@loader_path", image, install, [node_path]), [image.parent])
            self.assertEqual(macho_paths.rpath_directories("/usr/lib", image, install, [node_path]), [])
            self.assertEqual(macho_paths.resolve_image_path(str(node_path), image, install), node_path)
            self.assertIsNone(macho_paths.resolve_image_path(str(outside / "README"), image, install))
            self.assertIsNone(macho_paths.resolve_image_path("artifact.dylib", image, install))
            self.assertFalse(macho_paths.path_inside_root(Path("bin/node"), install))

    def test_system_paths_use_the_normalized_system_spelling(self):
        self.assertTrue(macho_paths.system_load_path("/usr/lib/libSystem.B.dylib"))
        self.assertTrue(macho_paths.system_load_path("/System/Library/Frameworks/CoreFoundation.framework"))
        self.assertFalse(macho_paths.system_load_path("/usr/lib//libSystem.B.dylib"))
        self.assertFalse(macho_paths.system_load_path("/opt/fixture/lib/runtime.dylib"))
        self.assertFalse(macho_paths.system_load_path("/System/Library/"))


class QualificationReceiptTest(unittest.TestCase):
    triple = "aarch64-apple-darwin"

    def test_date_time_format_contract_requires_the_icu4x_profile(self):
        tests = REPO_ROOT / "tests"
        for baseline, expected in (("icu4x", True), ("static-zone", False), ("small-icu", False), ("stock", False)):
            output = (tests / f"date-time-format-{baseline}.json").read_text(encoding="utf-8")
            with self.subTest(baseline=baseline), patch.object(
                smoke, "run_node", return_value=subprocess.CompletedProcess([], 0, stdout=output),
            ):
                finding = qualify_runner.check_date_time_format_contract(self.root / "node", self.work, tests)
                self.assertEqual(finding.ok, expected)

    def test_currency_contract_requires_the_icu4x_profile(self):
        tests = REPO_ROOT / "tests"
        stock = (tests / "number-format-stock.json").read_text(encoding="utf-8")
        icu4x = (tests / "number-format-icu4x.json").read_text(encoding="utf-8")
        self.assertEqual(json.loads(icu4x)["defaultFractionDigits"], json.loads(stock)["defaultFractionDigits"])
        for output, expected in ((icu4x, True), (stock, False)):
            with self.subTest(icu4x=expected), patch.object(
                smoke, "run_node", return_value=subprocess.CompletedProcess([], 0, stdout=output),
            ):
                self.assertEqual(qualify_runner.check_number_format_contract(self.root / "node", self.work, tests).ok, expected)

    def test_number_rendering_contract_requires_the_icu4x_profile(self):
        tests = REPO_ROOT / "tests"
        for baseline, expected in (("icu4x", True), ("small-icu", False), ("stock", False)):
            output = (tests / f"number-rendering-{baseline}.json").read_text(encoding="utf-8")
            with self.subTest(baseline=baseline), patch.object(
                smoke, "run_node", return_value=subprocess.CompletedProcess([], 0, stdout=output),
            ):
                finding = qualify_runner.check_number_rendering_contract(self.root / "node", self.work, tests)
                self.assertEqual(finding.ok, expected)

    def test_duration_contract_rejects_new_output(self):
        tests = REPO_ROOT / "tests"
        shipped = (tests / "duration-format-small-icu.json").read_text(encoding="utf-8")
        stock = (tests / "duration-format-stock.json").read_text(encoding="utf-8")
        for output, expected in ((shipped, True), (stock, False)):
            with self.subTest(matches_shipped=expected), patch.object(
                smoke, "run_node", return_value=subprocess.CompletedProcess([], 0, stdout=output),
            ):
                finding = qualify_runner.check_duration_format_contract(
                    self.root / "node", self.work, tests,
                )
                self.assertEqual(finding.ok, expected)

    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=REPO_ROOT / ".work" / "tmp")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.archive = (
            self.root / "dist" / self.triple
            / product.archive_name(product.NODE_VERSION, self.triple)
        )
        self.archive.parent.mkdir(parents=True)
        self.work = self.root / "build" / self.triple / "qualify"
        self.receipt = self.work / "qualify-record.json"

    def write_archive(self, *, with_binary: bool):
        source = self.root / "fixture"
        source.mkdir()
        if with_binary:
            binary = source / "bin" / "node"
            binary.parent.mkdir()
            binary.write_bytes(b"node fixture")
        with tarfile.open(self.archive, "w:xz") as bundle:
            bundle.add(source, arcname="node")

    def test_missing_archive_and_missing_binary_leave_no_receipt(self):
        with self.assertRaisesRegex(qualify_runner.QualifyError, "no packaged archive"):
            qualify_runner.qualify(self.root, self.triple)
        self.assertFalse(self.work.exists())
        self.write_archive(with_binary=False)
        with self.assertRaisesRegex(qualify_runner.QualifyError, "archive has no bin/node"):
            qualify_runner.qualify(self.root, self.triple)
        self.assertFalse(self.receipt.exists())

    def test_qualification_persists_check_results_and_clears_the_previous_extraction(self):
        self.write_archive(with_binary=True)
        self.work.mkdir(parents=True)
        old_file = self.work / "old"
        old_file.write_text("previous run", encoding="utf-8")
        extracted = self.work / "extracted" / "node"
        content = validate_product.ProductFinding("native image", True, "arm64")
        compiler = smoke.SmokeFinding("compile addon", True, "compiled")
        network = smoke.SmokeFinding("loopback", False, "failed")
        moved = relocate.RelocationFinding("run after move", True, "executed")
        with (
            ExitStack() as stack,
            patch.object(validate_product, "validate_install_tree", return_value=[content]) as validate,
            patch.object(smoke, "run_suite", return_value=[compiler, network]) as run_smoke,
            patch.object(qualify_runner, "check_segmenter_contract", return_value=compiler) as segmenter,
            patch.object(qualify_runner, "check_normalization_contract", return_value=compiler) as normalization,
            patch.object(qualify_runner, "check_casing_contract", return_value=compiler) as casing,
            patch.object(qualify_runner, "check_properties_contract", return_value=compiler) as properties,
            patch.object(qualify_runner, "check_regexp_case_contract", return_value=compiler) as regexp_case,
            patch.object(
                qualify_runner, "check_collation_contract",
                return_value=smoke.SmokeFinding("collation-contract", True, "stock collation matches"),
            ) as collation,
            patch.object(
                qualify_runner, "check_collation_keywords_contract",
                return_value=smoke.SmokeFinding("collation-keywords-contract", True, "shipped collation keywords match"),
            ) as collation_keywords,
            patch.object(
                qualify_runner, "check_list_format_contract",
                return_value=smoke.SmokeFinding("list-format-contract", True, "stock list formatting matches"),
            ) as list_format,
            patch.object(
                qualify_runner, "check_plural_rules_contract",
                return_value=smoke.SmokeFinding("plural-rules-contract", True, "stock plural rules matches"),
            ) as plural_rules,
            patch.object(
                qualify_runner, "check_relative_time_contract",
                return_value=smoke.SmokeFinding("relative-time-contract", True, "stock relative time formatting matches"),
            ) as relative_time,
            patch.object(
                qualify_runner, "check_number_format_contract",
                return_value=smoke.SmokeFinding("number-format-contract", True, "stock currency precision matches"),
            ) as number_format,
            patch.object(
                qualify_runner, "check_decimal_rounding_contract",
                return_value=smoke.SmokeFinding("decimal-rounding-contract", True, "stock decimal rounding matches"),
            ) as decimal_rounding,
            patch.object(
                qualify_runner, "check_duration_format_contract",
                return_value=smoke.SmokeFinding(
                    "duration-format-contract", True, "shipped small-ICU duration formatting matches",
                ),
            ) as duration_format,
            patch.object(
                qualify_runner, "check_display_fields_contract",
                return_value=smoke.SmokeFinding(
                    "display-fields-contract", True, "stock date-time field naming matches",
                ),
            ) as display_fields,
            patch.object(
                qualify_runner, "check_display_region_calendar_contract",
                return_value=smoke.SmokeFinding(
                    "display-region-calendar-contract", True,
                    "shipped small-ICU region, calendar, script and currency naming matches",
                ),
            ) as display_region_calendar,
            patch.object(
                qualify_runner, "check_temporal_zoneinfo_contract",
                return_value=smoke.SmokeFinding(
                    "temporal-zoneinfo-contract", True, "stock Temporal time-zone conversions matches",
                ),
            ) as temporal,
        ):
            move = stack.enter_context(patch.object(relocate, "verify_relocation", return_value=[moved]))
            transcode = stack.enter_context(patch.object(
                qualify_runner, "check_transcode_contract",
                return_value=smoke.SmokeFinding("transcode-contract", True, "stock Buffer transcoding matches"),
            ))
            text_decoder = stack.enter_context(patch.object(
                qualify_runner, "check_text_decoder_contract",
                return_value=smoke.SmokeFinding(
                    "text-decoder-contract", True, "shipped small-ICU streaming TextDecoder matches",
                ),
            ))
            display_language = stack.enter_context(patch.object(
                qualify_runner, "check_display_language_contract",
                return_value=smoke.SmokeFinding("display-language-contract", True, "shipped small-ICU language naming matches"),
            ))
            number_rendering = stack.enter_context(patch.object(
                qualify_runner, "check_number_rendering_contract",
                return_value=smoke.SmokeFinding(
                    "number-rendering-contract", True, "shipped small-ICU number rendering matches",
                ),
            ))
            legacy_break = stack.enter_context(patch.object(
                qualify_runner, "check_legacy_break_contract",
                return_value=smoke.SmokeFinding("legacy-break-contract", True, "raw V8 matches"),
            ))
            locale = stack.enter_context(patch.object(
                qualify_runner, "check_locale_contract",
                return_value=smoke.SmokeFinding("locale-contract", True, "locale canonicalization, negotiation and supported-value inventories match"),
            ))
            date_time = stack.enter_context(patch.object(
                qualify_runner, "check_date_time_format_contract",
                return_value=smoke.SmokeFinding("date-time-format-contract", True, "static-zone date and time formatting matches"),
            ))
            with self.assertRaisesRegex(qualify_runner.QualifyError, "qualification failed: loopback"):
                qualify_runner.qualify(self.root, self.triple)
            self.assertFalse(old_file.exists())
            self.assertEqual((extracted / "bin" / "node").read_bytes(), b"node fixture")
            self.assertTrue((self.work / "smoke-work").is_dir())
            stage = str(self.root / "build" / self.triple / "stage").encode()
            source = str(self.root / "build" / "src" / f"node-v{product.NODE_VERSION}").encode()
            validate.assert_called_once_with(extracted, "arm64", "26.0", [stage], [source], family="macos")
            run_smoke.assert_called_once_with(
                extracted / "bin" / "node", extracted, extracted / "include" / "node",
                self.work / "smoke-work", self.root / "tests" / "fixtures", self.triple,
            )
            segmenter.assert_called_once_with(extracted / "bin" / "node", self.work / "smoke-work", self.root / "tests")
            locale.assert_called_once_with(extracted / "bin" / "node", self.work / "smoke-work", self.root / "tests")
            legacy_break.assert_called_once_with(
                extracted / "bin" / "node", self.work / "smoke-work", self.root / "tests",
                extracted / "include" / "node", is_linux=False,
            )
            normalization.assert_called_once_with(extracted / "bin" / "node", self.work / "smoke-work", self.root / "tests")
            casing.assert_called_once_with(extracted / "bin" / "node", self.work / "smoke-work", self.root / "tests")
            properties.assert_called_once_with(extracted / "bin" / "node", self.work / "smoke-work", self.root / "tests")
            regexp_case.assert_called_once_with(extracted / "bin" / "node", self.work / "smoke-work", self.root / "tests")
            collation.assert_called_once_with(extracted / "bin" / "node", self.work / "smoke-work", self.root / "tests")
            collation_keywords.assert_called_once_with(extracted / "bin" / "node", self.work / "smoke-work", self.root / "tests")
            list_format.assert_called_once_with(extracted / "bin" / "node", self.work / "smoke-work", self.root / "tests")
            plural_rules.assert_called_once_with(extracted / "bin" / "node", self.work / "smoke-work", self.root / "tests")
            relative_time.assert_called_once_with(extracted / "bin" / "node", self.work / "smoke-work", self.root / "tests")
            number_format.assert_called_once_with(extracted / "bin" / "node", self.work / "smoke-work", self.root / "tests")
            number_rendering.assert_called_once_with(
                extracted / "bin" / "node", self.work / "smoke-work", self.root / "tests",
            )
            decimal_rounding.assert_called_once_with(
                extracted / "bin" / "node", self.work / "smoke-work", self.root / "tests",
            )
            duration_format.assert_called_once_with(
                extracted / "bin" / "node", self.work / "smoke-work", self.root / "tests",
            )
            display_fields.assert_called_once_with(
                extracted / "bin" / "node", self.work / "smoke-work", self.root / "tests",
            )
            display_region_calendar.assert_called_once_with(
                extracted / "bin" / "node", self.work / "smoke-work", self.root / "tests",
            )
            temporal.assert_called_once_with(extracted / "bin" / "node", self.work / "smoke-work", self.root / "tests")
            date_time.assert_called_once_with(extracted / "bin" / "node", self.work / "smoke-work", self.root / "tests")
            transcode.assert_called_once_with(extracted / "bin" / "node", self.work / "smoke-work", self.root / "tests")
            text_decoder.assert_called_once_with(
                extracted / "bin" / "node", self.work / "smoke-work", self.root / "tests",
            )
            display_language.assert_called_once_with(extracted / "bin" / "node", self.work / "smoke-work", self.root / "tests")
            move.assert_called_once_with(
                extracted, self.work / "reloc-a", self.work / "reloc b with spaces", [stage], [source],
            )
            failed = json.loads(self.receipt.read_text(encoding="utf-8"))
            self.assertEqual(failed, {
                "archive": str(self.archive),
                "sha256": hashlib.sha256(self.archive.read_bytes()).hexdigest(),
                "product_checks": [{"name": "native image", "ok": True, "detail": "arm64"}],
                "smoke": [
                    {"name": "compile addon", "ok": True, "detail": "compiled"},
                    {"name": "loopback", "ok": False, "detail": "failed"},
                    {"name": "compile addon", "ok": True, "detail": "compiled"},
                    {"name": "locale-contract", "ok": True, "detail": "locale canonicalization, negotiation and supported-value inventories match"},
                    {"name": "legacy-break-contract", "ok": True, "detail": "raw V8 matches"},
                    {"name": "compile addon", "ok": True, "detail": "compiled"},
                    {"name": "compile addon", "ok": True, "detail": "compiled"},
                    {"name": "compile addon", "ok": True, "detail": "compiled"},
                    {"name": "compile addon", "ok": True, "detail": "compiled"},
                    {"name": "collation-contract", "ok": True, "detail": "stock collation matches"},
                    {"name": "collation-keywords-contract", "ok": True, "detail": "shipped collation keywords match"},
                    {"name": "list-format-contract", "ok": True, "detail": "stock list formatting matches"},
                    {"name": "plural-rules-contract", "ok": True, "detail": "stock plural rules matches"},
                    {"name": "relative-time-contract", "ok": True, "detail": "stock relative time formatting matches"},
                    {"name": "number-format-contract", "ok": True, "detail": "stock currency precision matches"},
                    {"name": "number-rendering-contract", "ok": True, "detail": "shipped small-ICU number rendering matches"},
                    {"name": "decimal-rounding-contract", "ok": True, "detail": "stock decimal rounding matches"},
                    {"name": "duration-format-contract", "ok": True, "detail": "shipped small-ICU duration formatting matches"},
                    {"name": "display-fields-contract", "ok": True, "detail": "stock date-time field naming matches"},
                    {"name": "display-region-calendar-contract", "ok": True,
                     "detail": "shipped small-ICU region, calendar, script and currency naming matches"},
                    {"name": "temporal-zoneinfo-contract", "ok": True,
                     "detail": "stock Temporal time-zone conversions matches"},
                    {"name": "date-time-format-contract", "ok": True, "detail": "static-zone date and time formatting matches"},
                    {"name": "transcode-contract", "ok": True, "detail": "stock Buffer transcoding matches"},
                    {"name": "text-decoder-contract", "ok": True, "detail": "shipped small-ICU streaming TextDecoder matches"},
                    {"name": "display-language-contract", "ok": True, "detail": "shipped small-ICU language naming matches"},
                ],
                "relocation": [{"name": "run after move", "ok": True, "detail": "executed"}],
                "smoke_passed": 24,
                "smoke_total": 25,
            })
            validate.return_value = [validate_product.ProductFinding("native image", False, "wrong platform")]
            move.return_value = [relocate.RelocationFinding("run after move", False, "missing binary")]
            with self.assertRaisesRegex(qualify_runner.QualifyError, r"qualification failed: native image, loopback, run after move$"):
                qualify_runner.qualify(self.root, self.triple)
            validate.return_value = [content]
            run_smoke.return_value = [compiler]
            move.return_value = [moved]
            result = qualify_runner.qualify(self.root, self.triple)
            self.assertEqual(result, json.loads(self.receipt.read_text(encoding="utf-8")))
            self.assertEqual(result["smoke_total"], 24)
            self.assertEqual(result["smoke_passed"], 24)


class DisplayRegionCalendarContractTest(unittest.TestCase):
    def test_contract_rejects_a_changed_fallback_or_resolved_locale(self):
        tests = REPO_ROOT / "tests"
        expected = json.loads((tests / "display-region-calendar-small-icu.json").read_text(encoding="utf-8"))
        with patch.object(smoke, "run_node") as run:
            run.return_value = subprocess.CompletedProcess([], 0, json.dumps(expected), "")
            self.assertTrue(qualify_runner.check_display_region_calendar_contract(Path("node"), tests, tests).ok)
            original = expected[0][0]["locale"]
            expected[0][0]["locale"] = "zz"
            run.return_value = subprocess.CompletedProcess([], 0, json.dumps(expected), "")
            self.assertFalse(qualify_runner.check_display_region_calendar_contract(Path("node"), tests, tests).ok)
            expected[0][0]["locale"] = original
            expected[0][1][-1] = None
            run.return_value = subprocess.CompletedProcess([], 0, json.dumps(expected), "")
            self.assertFalse(qualify_runner.check_display_region_calendar_contract(Path("node"), tests, tests).ok)


class DisplayFieldsContractTest(unittest.TestCase):
    def test_contract_rejects_a_changed_field_label(self):
        tests = REPO_ROOT / "tests"
        expected = json.loads((tests / "display-fields-stock.json").read_text(encoding="utf-8"))
        with patch.object(smoke, "run_node") as run:
            run.return_value = subprocess.CompletedProcess([], 0, json.dumps(expected), "")
            self.assertTrue(qualify_runner.check_display_fields_contract(Path("node"), tests, tests).ok)
            expected[0][0][1][0] = "changed"
            run.return_value = subprocess.CompletedProcess([], 0, json.dumps(expected), "")
            self.assertFalse(qualify_runner.check_display_fields_contract(Path("node"), tests, tests).ok)


class NormalizationContractTest(unittest.TestCase):
    def test_contract_rejects_changed_utf16_output(self):
        tests = REPO_ROOT / "tests"
        stock = (tests / "normalization-stock.json").read_text(encoding="utf-8")
        with patch.object(smoke, "run_node") as run:
            run.return_value = subprocess.CompletedProcess([], 0, stock, "")
            self.assertTrue(qualify_runner.check_normalization_contract(Path("node"), tests, tests).ok)
            changed = json.loads(stock)
            changed["cases"][11][0] = "\ufffd"
            run.return_value = subprocess.CompletedProcess([], 0, json.dumps(changed), "")
            self.assertFalse(qualify_runner.check_normalization_contract(Path("node"), tests, tests).ok)


class CasingContractTest(unittest.TestCase):
    def test_contract_rejects_changed_contextual_casing(self):
        tests = REPO_ROOT / "tests"
        stock = (tests / "casing-stock.json").read_text(encoding="utf-8")
        with patch.object(smoke, "run_node") as run:
            run.return_value = subprocess.CompletedProcess([], 0, stock, "")
            self.assertTrue(qualify_runner.check_casing_contract(Path("node"), tests, tests).ok)
            changed = {**json.loads(stock), "coerced": "i"}
            run.return_value = subprocess.CompletedProcess([], 0, json.dumps(changed), "")
            self.assertFalse(qualify_runner.check_casing_contract(Path("node"), tests, tests).ok)


class PropertiesContractTest(unittest.TestCase):
    def test_contract_rejects_changed_terminal_width(self):
        tests = REPO_ROOT / "tests"
        stock = (tests / "properties-stock.json").read_text(encoding="utf-8")
        with patch.object(smoke, "run_node") as run:
            run.return_value = subprocess.CompletedProcess([], 0, stock, "")
            self.assertTrue(qualify_runner.check_properties_contract(Path("node"), tests, tests).ok)
            run.assert_called_once_with(Path("node"), ["--expose-internals", str(tests / "properties-contract.cjs")], tests)
            changed = json.loads(stock)
            changed["widths"][0][0] = 0
            run.return_value = subprocess.CompletedProcess([], 0, json.dumps(changed), "")
            self.assertFalse(qualify_runner.check_properties_contract(Path("node"), tests, tests).ok)


class CollationContractTest(unittest.TestCase):
    def test_contract_rejects_a_locale_compare_divergence(self):
        tests = REPO_ROOT / "tests"
        expected = json.loads((tests / "collation-stock.json").read_text(encoding="utf-8"))
        with patch.object(smoke, "run_node") as run:
            run.return_value = subprocess.CompletedProcess([], 0, json.dumps(expected), "")
            self.assertTrue(qualify_runner.check_collation_contract(Path("node"), tests, tests).ok)
            expected["options"][0][1][1][1] *= -1
            run.return_value = subprocess.CompletedProcess([], 0, json.dumps(expected), "")
            self.assertFalse(qualify_runner.check_collation_contract(Path("node"), tests, tests).ok)


class ListFormatContractTest(unittest.TestCase):
    def test_contract_rejects_a_part_boundary_change_with_the_same_text(self):
        tests = REPO_ROOT / "tests"
        expected = json.loads((tests / "list-format-stock.json").read_text(encoding="utf-8"))
        with patch.object(smoke, "run_node") as run:
            run.return_value = subprocess.CompletedProcess([], 0, json.dumps(expected), "")
            self.assertTrue(qualify_runner.check_list_format_contract(Path("node"), tests, tests).ok)
            expected["options"][0][1][5][1][1]["type"] = "element"
            run.return_value = subprocess.CompletedProcess([], 0, json.dumps(expected), "")
            self.assertFalse(qualify_runner.check_list_format_contract(Path("node"), tests, tests).ok)


class PluralRulesContractTest(unittest.TestCase):
    def test_contract_rejects_a_range_category_change(self):
        tests = REPO_ROOT / "tests"
        expected = json.loads((tests / "plural-rules-stock.json").read_text(encoding="utf-8"))
        with patch.object(smoke, "run_node") as run:
            run.return_value = subprocess.CompletedProcess([], 0, json.dumps(expected), "")
            self.assertTrue(qualify_runner.check_plural_rules_contract(Path("node"), tests, tests).ok)
            expected[0][2][0] = "changed"
            run.return_value = subprocess.CompletedProcess([], 0, json.dumps(expected), "")
            self.assertFalse(qualify_runner.check_plural_rules_contract(Path("node"), tests, tests).ok)


class RelativeTimeContractTest(unittest.TestCase):
    def test_contract_rejects_a_changed_unit_output(self):
        tests = REPO_ROOT / "tests"
        expected = json.loads((tests / "relative-time-stock.json").read_text(encoding="utf-8"))
        with patch.object(smoke, "run_node") as run:
            run.return_value = subprocess.CompletedProcess([], 0, json.dumps(expected), "")
            self.assertTrue(qualify_runner.check_relative_time_contract(Path("node"), tests, tests).ok)
            expected["rows"][0][1][0] = "changed"
            run.return_value = subprocess.CompletedProcess([], 0, json.dumps(expected), "")
            self.assertFalse(qualify_runner.check_relative_time_contract(Path("node"), tests, tests).ok)


class SegmenterContractTest(unittest.TestCase):
    def test_contract_requires_stock_segmentation_and_shipped_locale_resolution(self):
        tests = REPO_ROOT / "tests"
        small = (tests / "segmenter-small-icu.json").read_text()
        stock = (tests / "segmenter-stock.json").read_text()
        expected = json.loads(stock)
        shipped = json.loads(small)
        expected["resolutions"] = shipped["resolutions"]
        for row, old_row in zip(expected["cases"], shipped["cases"], strict=True):
            row["result"]["resolved"] = old_row["result"]["resolved"]
        with patch.object(smoke, "run_node") as run:
            run.return_value = subprocess.CompletedProcess([], 0, small, "")
            self.assertFalse(qualify_runner.check_segmenter_contract(Path("node"), tests, tests).ok)
            run.return_value.stdout = json.dumps(expected, separators=(",", ":"))
            self.assertTrue(qualify_runner.check_segmenter_contract(Path("node"), tests, tests).ok)
            run.return_value.stdout = stock
            self.assertFalse(qualify_runner.check_segmenter_contract(Path("node"), tests, tests).ok)
            run.return_value.stdout = json.dumps(expected, separators=(",", ":")).replace(
                '"segment":"Hello"', '"segment":"hellO"', 1,
            )
            self.assertFalse(qualify_runner.check_segmenter_contract(Path("node"), tests, tests).ok)


class ReproduceReceiptTest(unittest.TestCase):
    def check_reproduction(self, triple, images, normalized, verdict, offsets, *, previous=True):
        with tempfile.TemporaryDirectory(dir=REPO_ROOT / ".work" / "tmp") as temp:
            root = Path(temp)
            work = root / "build" / triple
            source = root / "build" / "src"
            retained = root / "build" / "reproduce-keep"
            unrelated = root / "build" / "other-target"
            if previous:
                for directory in (work, source, retained, unrelated):
                    directory.mkdir(parents=True, exist_ok=True)
                    (directory / "old").write_bytes(b"previous")
            remaining = iter(images)

            def build_fresh(repo, target, jobs, cache):
                self.assertEqual((repo, target, jobs, cache), (root, triple, 3, node.CompilerCache.NONE))
                self.assertFalse(work.exists())
                self.assertFalse(source.exists())
                source.mkdir()
                work.mkdir()
                output = work / "node"
                output.write_bytes(next(remaining))
                return output

            with patch.object(node, "build", side_effect=build_fresh) as builder:
                result = reproduce.reproduce(root, triple, 3)
            self.assertEqual(builder.call_count, 2)
            if previous:
                self.assertEqual((unrelated / "old").read_bytes(), b"previous")
            self.assertIn("build", {path.name for path in root.iterdir()})
            self.assertIn("reproduce-keep", {path.name for path in retained.parent.iterdir()})
            self.assertIn("reproduce-record.json", {path.name for path in work.iterdir()})
            self.assertEqual(sorted(path.name for path in retained.iterdir()), ["attempt-1-node", "attempt-2-node"])
            self.assertEqual((retained / "attempt-1-node").read_bytes(), images[0])
            self.assertEqual((retained / "attempt-2-node").read_bytes(), images[1])
            self.assertEqual(result, {
                "triple": triple,
                "attempts": [
                    {
                        "attempt": index,
                        "raw_sha256": hashlib.sha256(raw).hexdigest(),
                        "normalized_sha256": hashlib.sha256(clean).hexdigest(),
                        "size": len(raw),
                    }
                    for index, (raw, clean) in enumerate(zip(images, normalized, strict=True), 1)
                ],
                "raw_match": images[0] == images[1],
                "normalized_match": normalized[0] == normalized[1],
                "differing_chunk_offsets": offsets,
                "verdict": verdict,
            })
            self.assertEqual(json.loads((work / "reproduce-record.json").read_text(encoding="utf-8")), result)

    def test_persists_exact_normalized_and_divergent_macho_results(self):
        first = make_macho([struct.pack("<II16s", macho.LC_UUID, 24, bytes(range(16)))])
        relink = make_macho([struct.pack("<II16s", macho.LC_UUID, 24, bytes(reversed(range(16))))])
        clean = make_macho([struct.pack("<II16s", macho.LC_UUID, 24, bytes(16))])
        triple = "aarch64-apple-darwin"
        cases = (
            (first, clean, "bit-for-bit reproducible", []),
            (relink, clean, "content identical outside Mach-O signing metadata (UUID and ad-hoc signature regenerate per link)", []),
            (relink + b"changed", clean + b"changed", "content differs beyond signing metadata; not reproducible", [0, len(clean)]),
        )
        for second, clean_second, verdict, offsets in cases:
            with self.subTest(verdict=verdict):
                self.check_reproduction(triple, (first, second), (clean, clean_second), verdict, offsets)

    def test_reports_elf_build_id_only_changes(self):
        first = build_image()
        self.assertEqual(first[-20:], bytes([171]) * 20)
        second = first[:-20] + bytes(range(20))
        clean = first[:-20] + bytes(20)
        self.check_reproduction(
            "x86_64-unknown-linux-musl", (first, second), (clean, clean),
            "content identical outside ELF build-ID (NT_GNU_BUILD_ID regenerates per link)", [], previous=False,
        )


class RelocateTest(unittest.TestCase):
    def test_relocation_runs_the_installed_node_under_both_paths(self):
        with tempfile.TemporaryDirectory(dir=REPO_ROOT / ".work" / "tmp") as temp:
            work = Path(temp)
            stage = work / "original"
            binary = stage / "bin" / "node"
            binary.parent.mkdir(parents=True)
            binary.write_text(
                "#!/bin/sh\n"
                '[ "$1" = "--version" ] || exit 8\n'
                '# /fixture/source/checkout\n'
                'printf "v26.12.1\\n"\n',
                encoding="utf-8",
            )
            binary.chmod(0o755)
            (stage / "default.conf").write_bytes(b"fixture settings")
            (stage / "settings.conf").symlink_to("default.conf")
            first = work / "relocated"
            second = work / "relocated with spaces"
            findings = relocate.verify_relocation(
                stage, first, second, [b"/fixture/stage"], [b"/fixture/source/checkout"],
            )
            self.assertEqual(findings, [
                relocate.RelocationFinding("no-stage-refs", True, "no stage path leaks"),
                relocate.RelocationFinding("info-source-refs", True, "1 upstream-inert config strings"),
                relocate.RelocationFinding("relocate-plain", True, "v26.12.1"),
                relocate.RelocationFinding("relocate-with spaces", True, "v26.12.1"),
            ])
            self.assertEqual((first / "bin" / "node").read_bytes(), binary.read_bytes())
            self.assertEqual((second / "bin" / "node").read_bytes(), binary.read_bytes())
            self.assertFalse((second / "settings.conf").is_symlink())
            self.assertEqual((second / "settings.conf").read_bytes(), b"fixture settings")

    def test_relocation_reports_existing_paths_and_failed_programs(self):
        with tempfile.TemporaryDirectory(dir=REPO_ROOT / ".work" / "tmp") as temp:
            work = Path(temp)
            stage = work / "original"
            binary = stage / "bin" / "node"
            binary.parent.mkdir(parents=True)
            binary.write_text(
                "#!/bin/sh\n# /fixture/stage\n"
                'printf "fixture failure\\n" >&2\nexit 7\n',
                encoding="utf-8",
            )
            binary.chmod(0o755)
            first = work / "existing"
            first.mkdir()
            old = first / "keep"
            old.write_bytes(b"previous run")
            second = work / "fresh with spaces"
            findings = relocate.verify_relocation(stage, first, second, [b"/fixture/stage"], [])
            self.assertEqual(findings, [
                relocate.RelocationFinding("no-stage-refs", False, "stage prefixes: [b'/fixture/stage']"),
                relocate.RelocationFinding("info-source-refs", True, "none"),
                relocate.RelocationFinding("relocate-plain", False, f"refusing to overwrite existing directory: {first}"),
                relocate.RelocationFinding("relocate-with spaces", False, f"{second / 'bin' / 'node'} --version failed: fixture failure\n"),
            ])
            self.assertEqual(old.read_bytes(), b"previous run")
            self.assertEqual((second / "bin" / "node").read_bytes(), binary.read_bytes())

    def test_version_probe_uses_the_default_and_requested_deadlines(self):
        binary = Path("/fixture/path with spaces/node")
        command = [str(binary), "--version"]
        result = subprocess.CompletedProcess(command, 0, stdout="v26.12.1\n", stderr="")
        with patch.object(relocate.subprocess, "run", return_value=result) as run:
            self.assertEqual(relocate.run_version(binary), "v26.12.1")
            self.assertEqual(run.call_args.kwargs.get("timeout"), 60)
            self.assertEqual(relocate.run_version(binary, timeout=3), "v26.12.1")
            self.assertEqual(run.call_args.kwargs.get("timeout"), 3)

    def test_forbidden_ref_detected(self):
        binary = REPO_ROOT / ".work" / "tmp" / "blob.bin"
        binary.write_bytes(b"\x00built in /some/build/dir\x00")
        try:
            hits = relocate.scan_forbidden_refs(binary, [b"/some/build/dir", b"/other"])
            self.assertEqual(hits, [b"/some/build/dir"])
        finally:
            binary.unlink(missing_ok=True)

    def test_copy_refuses_overwrite(self):
        source = REPO_ROOT / ".work" / "tmp" / "copy-src"
        source.mkdir(parents=True, exist_ok=True)
        try:
            with self.assertRaises(FileExistsError):
                relocate.copy_tree(source, REPO_ROOT / ".work" / "tmp")
        finally:
            source.rmdir()


class InstalledProductTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=REPO_ROOT / ".work" / "tmp")
        self.addCleanup(temp.cleanup)
        self.install = Path(temp.name) / "node"
        self.binary = self.install / "bin" / "node"
        self.binary.parent.mkdir(parents=True)

    def test_checks_linux_release_layout_and_distinguishes_embedded_paths(self):
        headers = self.install / "include" / "node"
        headers.mkdir(parents=True)
        (headers / "node_api.h").write_bytes(b"node API")
        (headers / "node.h").write_bytes(b"node headers")
        (self.install / "LICENSE").write_bytes(b"license fixture")
        source = b"/fixture/source/node"
        stage = b"/fixture/stage/node"
        base = build_image()
        self.binary.write_bytes(base + source)
        findings = validate_product.validate_install_tree(
            self.install, "x86_64", "1.2.6", [stage], [source], family="linux-musl"
        )
        self.assertEqual([finding.name for finding in findings if not finding.ok], [])
        for name, detail in (("layout-LICENSE", "present"), ("header-node_api.h", "present"), ("absent-bin/npm", "absent")):
            self.assertIn(validate_product.ProductFinding(name, True, detail), findings)
        self.assertIn(validate_product.ProductFinding("info-source-refs", True, "1 upstream-inert config strings"), findings)
        self.assertIn(validate_product.ProductFinding("no-stage-refs", True, "no stage path leaks"), findings)

        (headers / "node_api.h").unlink()
        (self.install / "LICENSE").unlink()
        (self.binary.parent / "npm").write_bytes(b"unexpected tool")
        self.binary.write_bytes(base + stage)
        findings = validate_product.validate_install_tree(
            self.install, "x86_64", "1.2.6", [stage], [source], family="linux-musl"
        )
        self.assertEqual([finding for finding in findings if not finding.ok], [
            validate_product.ProductFinding("layout-LICENSE", False, "missing"),
            validate_product.ProductFinding("header-node_api.h", False, "missing"),
            validate_product.ProductFinding("absent-bin/npm", False, "must not ship"),
            validate_product.ProductFinding("no-stage-refs", False, f"stage prefixes: {[stage]}"),
        ])
        self.assertIn(validate_product.ProductFinding("info-source-refs", True, "none"), findings)

    def test_layout_rejects_excluded_entries_with_missing_symlink_targets(self):
        relative_paths = ("bin/npm", "bin/npx", "lib/node_modules")
        for relative in relative_paths:
            path = self.install / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.symlink_to("missing-payload")
        failures = [
            finding for finding in validate_product.validate_layout(self.install)
            if finding.name.startswith("absent-") and not finding.ok
        ]
        self.assertEqual(failures, [
            validate_product.ProductFinding(f"absent-{relative}", False, "must not ship")
            for relative in relative_paths
        ])

    def test_classifies_macos_architecture_platform_minimum_and_signature(self):
        self.binary.write_bytes(make_macho([build_version_command(), named_command(macho.LC_LOAD_DYLIB, "/usr/lib/libc++.1.dylib")]))
        with patch.object(macho, "signature_status", return_value=(True, "fixture signature")):
            findings = validate_product.macho_tree_checks(self.install, "arm64", "26.0")
        self.assertEqual([finding for finding in findings if not finding.ok], [])

        self.binary.write_bytes(make_macho(
            [build_version_command(platform=2, minos=25 << 16)], cputype=macho.CPU_TYPE_X86_64, flags=0,
        ))
        with patch.object(macho, "signature_status", return_value=(False, "invalid fixture signature")):
            failures = [finding for finding in validate_product.macho_tree_checks(self.install, "arm64", "26.0") if not finding.ok]
        self.assertEqual(failures, [
            validate_product.ProductFinding("macho-arch", False, "bin/node: x86_64"),
            validate_product.ProductFinding("macho-platform", False, "bin/node: ios"),
            validate_product.ProductFinding("macho-minos", False, "bin/node: expected 26.0, got 25.0"),
            validate_product.ProductFinding("macho-signatures", False, "bin/node: invalid fixture signature"),
            validate_product.ProductFinding("macho-non-pie", False, "bin/node"),
        ])

    def test_macos_requires_bin_node_to_be_the_executable_image(self):
        helper = self.binary.with_name("helper")
        helper.write_bytes(make_macho([build_version_command()]))
        self.binary.write_bytes(make_macho([build_version_command()], filetype=macho.MH_DYLIB))
        with patch.object(macho, "signature_status", return_value=(True, "fixture signature")):
            wrong_kind = validate_product.macho_tree_checks(self.install, "arm64", "26.0")
            self.assertEqual([finding for finding in wrong_kind if not finding.ok], [
                validate_product.ProductFinding("macho-required-images", False, "missing executable: bin/node"),
            ])
            self.binary.write_bytes(make_macho([build_version_command()]))
            validate_product.gate(validate_product.macho_tree_checks(self.install, "arm64", "26.0"))

    def test_macos_runtime_search_resolves_a_sibling_library(self):
        library = self.install / "lib" / "fixture.dylib"
        library.parent.mkdir()
        library.write_bytes(make_macho([build_version_command()], filetype=macho.MH_DYLIB))
        self.binary.write_bytes(make_macho([
            build_version_command(),
            named_command(macho.LC_RPATH, "@loader_path/../lib"),
            named_command(macho.LC_LOAD_DYLIB, "@rpath/fixture.dylib"),
        ]))
        with patch.object(macho, "signature_status", return_value=(True, "fixture signature")):
            findings = validate_product.macho_tree_checks(self.install, "arm64", "26.0")
            self.assertEqual([finding for finding in findings if not finding.ok], [])
            library.unlink()
            failed = [finding for finding in validate_product.macho_tree_checks(self.install, "arm64", "26.0") if not finding.ok]
        self.assertEqual(failed, [
            validate_product.ProductFinding("macho-unresolved-deps", False, "bin/node -> @rpath/fixture.dylib"),
        ])


class GateTest(unittest.TestCase):
    def test_gate_rejects_failure(self):
        findings = [validate_product.ProductFinding("x", False, "bad")]
        with self.assertRaises(validate_product.GateError):
            validate_product.gate(findings)

    def test_gate_accepts_all_ok(self):
        findings = [validate_product.ProductFinding("x", True, "good")]
        validate_product.gate(findings)

    def test_prune_removes_excluded_payload(self):
        root = REPO_ROOT / ".work" / "tmp" / "prune-root"
        (root / "bin").mkdir(parents=True, exist_ok=True)
        (root / "bin" / "npm").write_text("x", encoding="utf-8")
        (root / "share" / "man").mkdir(parents=True, exist_ok=True)
        try:
            removed = packager.prune_to_contract(root)
            self.assertIn("bin/npm", removed)
            self.assertIn("share", removed)
            self.assertFalse((root / "bin" / "npm").exists())
        finally:
            import shutil

            shutil.rmtree(root, ignore_errors=True)

    def test_archive_refuses_overwrite(self):
        root = REPO_ROOT / ".work" / "tmp" / "arch-root"
        root.mkdir(parents=True, exist_ok=True)
        archive = REPO_ROOT / ".work" / "tmp" / "existing.tar.gz"
        archive.write_bytes(b"x")
        try:
            with self.assertRaises(packager.PackageError):
                packager.create_archive(root, archive)
        finally:
            archive.unlink(missing_ok=True)
            root.rmdir()

    def test_archive_is_deterministic_under_node_prefix(self):
        import os
        import shutil
        import tarfile
        import time

        root = REPO_ROOT / ".work" / "tmp" / "det-root"
        (root / "bin").mkdir(parents=True, exist_ok=True)
        (root / "bin" / "node").write_bytes(b"binary")
        (root / "bin" / "node").chmod(0o755)
        (root / "LICENSE").write_text("license", encoding="utf-8")
        first = REPO_ROOT / ".work" / "tmp" / "det-first.tar.xz"
        second = REPO_ROOT / ".work" / "tmp" / "det-second.tar.xz"
        try:
            packager.create_archive(root, first)
            os.utime(root / "LICENSE", (time.time() + 3600, time.time() + 3600))
            packager.create_archive(root, second)
            self.assertEqual(first.read_bytes(), second.read_bytes())
            with tarfile.open(first) as tar:
                names = [member.name for member in tar.getmembers()]
            self.assertEqual(names, ["node", "node/LICENSE", "node/bin", "node/bin/node"])
        finally:
            shutil.rmtree(root, ignore_errors=True)
            first.unlink(missing_ok=True)
            second.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
