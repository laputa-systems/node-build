import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from buildlib import locks
from buildlib import targets as host_targets

import build
from buildsys import bootstrap, budgets, inputs, node, product, recipes, targets


class TargetTest(unittest.TestCase):
    def test_darwin_arm64_supported(self):
        wanted = targets.target_for_triple("aarch64-apple-darwin")
        self.assertEqual(wanted.machine, "arm64")
        self.assertEqual(wanted.family, "macos")
        self.assertEqual(wanted.cpu_baseline_cflag, "-mcpu=apple-m1")

    def test_linux_x64_musl_supported(self):
        wanted = targets.target_for_triple("x86_64-unknown-linux-musl")
        self.assertEqual(wanted.machine, "x86_64")
        self.assertEqual(wanted.family, "linux-musl")
        self.assertEqual(wanted.cpu_baseline_cflag, "-march=x86-64-v3 -madx -maes -mpclmul")

    def test_linux_arm64_musl_supported(self):
        wanted = targets.target_for_triple("aarch64-unknown-linux-musl")
        self.assertEqual(wanted.machine, "aarch64")
        self.assertEqual(wanted.family, "linux-musl")
        self.assertEqual(wanted.cpu_baseline_cflag, "-march=armv8-a+crypto")
        self.assertEqual(wanted.deployment_target, "1.2.6")

    def test_unknown_triple_rejected(self):
        with self.assertRaisesRegex(targets.UnsupportedTargetError, "target not implemented"):
            targets.target_for_triple("unknown")

    def test_target_extension_preserves_buildlib_platform_fields(self):
        triple = "x86_64-unknown-linux-musl"
        target = targets._extend(triple, cpu_baseline_cflag="-march=x86-64-v3 -madx -maes -mpclmul", deployment_target="1.2.6")
        base = host_targets.target_for_triple(triple)
        self.assertEqual(target.triple, base.triple)
        self.assertEqual(target.executable_format, base.executable_format)
        self.assertEqual(target.musl_loader, base.musl_loader)
        self.assertEqual(target.cpu_baseline_cflag, "-march=x86-64-v3 -madx -maes -mpclmul")
        self.assertEqual(target.deployment_target, "1.2.6")

    def test_native_target_uses_the_node_build_baseline(self):
        for system, machine, triple, baseline in (
            ("Darwin", "arm64", "aarch64-apple-darwin", "-mcpu=apple-m1"),
            ("Linux", "x86_64", "x86_64-unknown-linux-musl", "-march=x86-64-v3 -madx -maes -mpclmul"),
            ("Linux", "aarch64", "aarch64-unknown-linux-musl", "-march=armv8-a+crypto"),
        ):
            with (
                self.subTest(system=system, machine=machine),
                patch.object(host_targets.platform, "system", return_value=system),
                patch.object(host_targets.platform, "machine", return_value=machine),
            ):
                self.assertEqual(targets.native_target().cpu_baseline_cflag, baseline)
                self.assertEqual(build.resolve_target(None), triple)

    def test_omitted_target_selects_native_linux_arm64(self):
        with (
            patch.object(host_targets.platform, "system", return_value="Linux"),
            patch.object(host_targets.platform, "machine", return_value="aarch64"),
            redirect_stderr(io.StringIO()) as stderr,
        ):
            self.assertEqual(build.resolve_target(None), "aarch64-unknown-linux-musl")
        self.assertEqual(stderr.getvalue(), "")


class ArchiveBudgetTest(unittest.TestCase):
    triple = "aarch64-apple-darwin"

    def setUp(self):
        scratch = REPO_ROOT / ".work" / "tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        directory = tempfile.TemporaryDirectory(dir=scratch)
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.archive = self.root / "dist" / self.triple / product.archive_name(product.NODE_VERSION, self.triple)
        self.archive.parent.mkdir(parents=True)
        payloads = {"bin/node": b"node" * 4, "LICENSE": b"license\n"}
        with tarfile.open(self.archive, "w:xz") as tar:
            for name, data in payloads.items():
                member = tarfile.TarInfo(name)
                member.size = len(data)
                tar.addfile(member, io.BytesIO(data))
            link = tarfile.TarInfo("bin/node-tool")
            link.type = tarfile.SYMTYPE
            link.linkname = "node"
            tar.addfile(link)
        self.compressed = self.archive.stat().st_size
        self.payload = sum(map(len, payloads.values()))

    def write_budget(self, compressed: int, payload: int) -> None:
        limits = {"compressed_max_bytes": compressed, "installed_payload_max_bytes": payload}
        record = {"schema_version": 1, "targets": {self.triple: limits}}
        (self.root / "release-budgets.json").write_text(json.dumps(record))

    def test_archive_budget_accepts_exact_ceilings(self):
        self.write_budget(self.compressed, self.payload)
        record = budgets.check_budgets(self.root, self.triple)
        self.assertEqual(record, {
            "triple": self.triple, "compressed": self.compressed, "payload": self.payload,
            "ceilings": {"compressed_max_bytes": self.compressed, "installed_payload_max_bytes": self.payload},
            "ok": True,
        })

    def test_archive_budget_reports_every_exceeded_ceiling(self):
        for compressed, payload, expected in (
            (0, self.payload, ["compressed"]),
            (self.compressed - 1, self.payload, ["compressed"]),
            (self.compressed, self.payload - 1, ["payload"]),
            (self.compressed - 1, self.payload - 1, ["compressed", "payload"]),
        ):
            with self.subTest(compressed=compressed, payload=payload):
                self.write_budget(compressed, payload)
                with self.assertRaises(budgets.BudgetError) as error:
                    budgets.check_budgets(self.root, self.triple)
                self.assertEqual([failure.split()[0] for failure in str(error.exception).split("; ")], expected)

    def test_archive_budget_requires_the_target_and_archive(self):
        self.write_budget(self.compressed, self.payload)
        with self.assertRaisesRegex(budgets.BudgetError, "x86_64-unknown-linux-musl"):
            budgets.check_budgets(self.root, "x86_64-unknown-linux-musl")
        self.archive.unlink()
        with self.assertRaisesRegex(budgets.BudgetError, "missing archive"):
            budgets.check_budgets(self.root, self.triple)

    def test_archive_budget_rejects_invalid_byte_ceilings_at_the_cli(self):
        for field, value in (
            ("compressed_max_bytes", "invalid"),
            ("installed_payload_max_bytes", True),
            ("compressed_max_bytes", -1),
            ("installed_payload_max_bytes", None),
        ):
            with self.subTest(field=field, value=value):
                limits: dict[str, object] = {
                    "compressed_max_bytes": self.compressed, "installed_payload_max_bytes": self.payload,
                }
                limits[field] = value
                document = {"schema_version": 1, "targets": {self.triple: limits}}
                (self.root / "release-budgets.json").write_text(json.dumps(document))
                stdout, stderr = io.StringIO(), io.StringIO()
                with patch.object(build, "REPO_ROOT", self.root), redirect_stdout(stdout), redirect_stderr(stderr):
                    self.assertEqual(build.main(["check-budgets", "--target", self.triple]), 2)
                self.assertEqual(stdout.getvalue(), "")
                self.assertIn(f"{self.triple}.{field}", stderr.getvalue())


class ProductTest(unittest.TestCase):
    def test_archive_and_manifest_names(self):
        self.assertEqual(
            product.archive_name("26.12.1", "aarch64-apple-darwin"),
            "node-26.12.1-aarch64-apple-darwin.tar.xz",
        )
        self.assertEqual(
            product.manifest_name("26.12.1", "x86_64-unknown-linux-musl"),
            "node-26.12.1-x86_64-unknown-linux-musl.manifest.json",
        )

    def test_release_assets_are_sorted_and_checksummed(self):
        assets = product.expected_release_assets(
            "26.12.1", ("x86_64-unknown-linux-musl", "aarch64-apple-darwin")
        )
        self.assertEqual(
            assets,
            (
                "SHA256SUMS",
                "node-26.12.1-aarch64-apple-darwin.manifest.json",
                "node-26.12.1-aarch64-apple-darwin.tar.xz",
                "node-26.12.1-x86_64-unknown-linux-musl.manifest.json",
                "node-26.12.1-x86_64-unknown-linux-musl.tar.xz",
            ),
        )


class InputsTest(unittest.TestCase):
    def test_render_json_creates_parents_and_rewrites_a_stable_record(self):
        tmp_root = REPO_ROOT / ".work" / "tmp"
        tmp_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=tmp_root) as scratch:
            record = Path(scratch) / "metadata" / "stage" / "package.json"
            inputs.render_json({"z": "café", "a": True}, record)
            self.assertEqual(record.read_bytes(), b'{\n  "a": true,\n  "z": "caf\\u00e9"\n}\n')
            inputs.render_json({"a": None}, record)
            self.assertEqual(record.read_bytes(), b'{\n  "a": null\n}\n')

    def test_extract_creates_nested_destination_for_a_regular_archive(self):
        tmp_root = REPO_ROOT / ".work" / "tmp"
        tmp_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=tmp_root) as scratch:
            root = Path(scratch)
            source = root / "source"
            source.mkdir()
            (source / "note.txt").write_bytes(b"fixture source")
            archive = root / "source.tar.xz"
            with tarfile.open(archive, "w:xz") as bundle:
                bundle.add(source, arcname="source")
            destination = root / "cache" / "unpacked"
            inputs.safe_extract(archive, destination)
            self.assertEqual((destination / "source" / "note.txt").read_bytes(), b"fixture source")

    def test_lock_schema_loads(self):
        entry = locks.load_sources(REPO_ROOT / "sources.lock.json").get("node")
        self.assertEqual(entry.version, product.NODE_VERSION)
        self.assertEqual(len(entry.sha256), 64)

    def test_lock_files_use_schema_version_one(self):
        for name in ("sources.lock.json", "bootstrap.lock.json", "release-budgets.json"):
            data = json.loads((REPO_ROOT / name).read_text(encoding="utf-8"))
            self.assertEqual(data["schema_version"], 1, name)
            self.assertNotIn("comment", data, name)
        budgets = locks.load_budgets(REPO_ROOT / "release-budgets.json").targets
        self.assertEqual(sorted(budgets), list(targets.SUPPORTED_TRIPLES))
        locks.load_bootstrap(REPO_ROOT / "bootstrap.lock.json")

    def test_buildlib_pin_is_one_version_everywhere(self):
        pinned = locks.load_sources(REPO_ROOT / "sources.lock.json").get("laputa-buildlib")
        wheel = pinned.url.rsplit("/", 1)[1]
        self.assertEqual(wheel, f"laputa_buildlib-{pinned.version}-py3-none-any.whl")
        self.assertIn(
            f'"laputa-buildlib=={pinned.version}"',
            (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"),
        )
        uv_lock = (REPO_ROOT / "uv.lock").read_text(encoding="utf-8")
        self.assertIn(f'{{ url = "{pinned.url}", hash = "sha256:{pinned.sha256}" }}', uv_lock)

    def test_vendored_bootstrap_pins_the_same_wheel_as_the_source_lock(self):
        pinned = locks.load_sources(REPO_ROOT / "sources.lock.json").get("laputa-buildlib")
        wheel_lines = [
            line.split()
            for line in (REPO_ROOT / "bootstrap" / "python.lock").read_text(encoding="utf-8").splitlines()
            if line.startswith("wheel ")
        ]
        self.assertEqual(len(wheel_lines), 1)
        _, url, sha256 = wheel_lines[0]
        self.assertEqual(url, pinned.url)
        self.assertEqual(sha256, pinned.sha256)

    def test_buildsys_refuses_to_import_without_the_pinned_wheel(self):
        script = (
            "import importlib.util, sys\n"
            "real = importlib.util.find_spec\n"
            "importlib.util.find_spec = lambda name: None if name == 'buildlib' else real(name)\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "try:\n"
            "    import buildsys\n"
            "except ModuleNotFoundError as error:\n"
            "    print(error)\n"
            "    raise SystemExit(3)\n"
            "raise SystemExit(0)\n"
        )
        completed = subprocess.run(
            [sys.executable, "-c", script, str(REPO_ROOT)], capture_output=True, text=True, check=False,
        )
        self.assertEqual(completed.returncode, 3, completed.stderr)
        self.assertIn("sh bootstrap/buildlib-run --", completed.stdout)

    def test_safe_extract_rejects_escape(self):
        archive = REPO_ROOT / ".work" / "tmp" / "evil.tar"
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as tar:
            info = tarfile.TarInfo(name="../../evil.txt")
            payload = b"evil"
            info.size = len(payload)
            tar.addfile(info, io.BytesIO(payload))
        archive.write_bytes(buffer.getvalue())
        try:
            with self.assertRaises(inputs.UnsafeArchiveError):
                inputs.safe_extract(archive, REPO_ROOT / ".work" / "tmp" / "evil-out")
        finally:
            archive.unlink(missing_ok=True)

    def test_safe_extract_rejects_symlink(self):
        archive = REPO_ROOT / ".work" / "tmp" / "link.tar"
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as tar:
            info = tarfile.TarInfo(name="link")
            info.type = tarfile.SYMTYPE
            info.linkname = "/etc/passwd"
            tar.addfile(info)
        archive.write_bytes(buffer.getvalue())
        try:
            with self.assertRaises(inputs.UnsafeArchiveError):
                inputs.safe_extract(archive, REPO_ROOT / ".work" / "tmp" / "link-out")
        finally:
            archive.unlink(missing_ok=True)


class RecipesTest(unittest.TestCase):
    def test_linux_link_flags_reach_build_environment(self):
        recipe = recipes.recipe_for_triple("x86_64-unknown-linux-musl")
        self.assertEqual(
            node.configure_env(recipe)["LDFLAGS"],
            "-static-libstdc++ -static-libgcc -fuse-ld=mold",
        )

    def test_native_recipes_preserve_release_baselines(self):
        cases = (
            ("aarch64-apple-darwin", "mac", "arm64", ["-mcpu=apple-m1"], "26.0"),
            ("x86_64-unknown-linux-musl", "linux", "x64", ["-march=x86-64-v3", "-madx", "-maes", "-mpclmul"], "1.2.6"),
            ("aarch64-unknown-linux-musl", "linux", "arm64", ["-march=armv8-a+crypto"], "1.2.6"),
        )
        for triple, os_name, cpu, cflags, deployment in cases:
            with self.subTest(triple=triple):
                recipe = recipes.recipe_for_triple(triple)
                self.assertEqual(recipe["cflags"], cflags)
                self.assertEqual(node.configure_env(recipe)["CFLAGS"], " ".join(cflags))
                self.assertEqual(node.configure_env(recipe)["CXXFLAGS"], " ".join(cflags))
                self.assertEqual(recipe["optimization"], "-O3")
                self.assertEqual(recipe["deployment_target"], deployment)
                self.assertEqual(
                    recipes.configure_command("/tmp/nowhere", recipe),
                    [
                        "./configure",
                        f"--dest-os={os_name}",
                        f"--dest-cpu={cpu}",
                        "--without-npm",
                        "--with-intl=icu4x",
                    ],
                )

    def test_unknown_target_reports_the_triple(self):
        with self.assertRaisesRegex(recipes.BannedFlagError, "no recipe for target: unknown"):
            recipes.recipe_for_triple("unknown")

    def test_banned_flags_rejected(self):
        for banned in ("-march=native", "-ffast-math", "--fully-static", "--enable-thin-lto"):
            with self.subTest(flag=banned):
                bad = recipes.macos_recipe()
                bad["cflags"] = [banned]
                with self.assertRaisesRegex(recipes.BannedFlagError, f"banned flag: {banned}"):
                    recipes.validate_recipe(bad)

    def test_incomplete_recipe_reports_the_missing_field(self):
        for field in ("configure", "cflags", "optimization", "deployment_target"):
            with self.subTest(field=field):
                bad = recipes.macos_recipe()
                del bad[field]
                with self.assertRaisesRegex(recipes.BannedFlagError, f"missing required key: {field}"):
                    recipes.validate_recipe(bad)

    def test_missing_required_arg_rejected(self):
        for flag in ("--without-npm", "--with-intl=icu4x"):
            with self.subTest(flag=flag):
                bad = recipes.macos_recipe()
                bad["configure"].remove(flag)
                with self.assertRaisesRegex(recipes.BannedFlagError, f"missing required configure argument: {flag}"):
                    recipes.validate_recipe(bad)


class PatchTest(unittest.TestCase):
    def test_segmenter_patches_apply_inside_checkout_and_reject_drift(self):
        with tempfile.TemporaryDirectory(dir=REPO_ROOT / ".work" / "tmp") as scratch:
            source = Path(scratch)
            target = source / "v8.txt"
            target.write_text("icu\n")
            fixture = source / "grapheme.patch"
            fixture.write_text("--- a/v8.txt\n+++ b/v8.txt\n@@ -1 +1 @@\n-icu\n+rust\n")
            segmenter = source / "segmenter.patch"
            segmenter.write_text("--- a/v8.txt\n+++ b/v8.txt\n@@ -1 +1 @@\n-rust\n+rust-dict\n")
            with patch.object(node, "GRAPHEME_PATCH", fixture), patch.object(node, "SEGMENTER_PATCH", segmenter):
                node._apply_patch(source, fixture)
                node.apply_segmenter_patches(source)
                node.apply_segmenter_patches(source)
                self.assertEqual(target.read_text(), "rust-dict\n")
                target.write_text("unexpected\n")
                with self.assertRaisesRegex(node.BuildError, r"grapheme\.patch failed"):
                    node.apply_segmenter_patches(source)

    def test_grapheme_archive_staging_preserves_unchanged_link_input(self):
        with tempfile.TemporaryDirectory(dir=REPO_ROOT / ".work" / "tmp") as scratch:
            source = Path(scratch)
            archive = source / "libnode_icu4x.a"
            archive.write_bytes(b"first archive")
            archive.with_name(node.REGEXP_CASE_DATA).write_bytes(b"case data")
            archive.with_name("node-collation-keywords.h").write_bytes(b"keywords")
            archive.with_name("node-locale-metadata.h").write_bytes(b"metadata")
            property_header = node.regexp_data.PROPERTY_HEADER
            archive.with_name(property_header).write_bytes(b"property data")
            triple = "x86_64-unknown-linux-musl"
            with patch.object(node.icu4x, "build", return_value=archive) as producer:
                node.prepare_segmenter_archive(REPO_ROOT, source, triple, 2)
                producer.assert_called_once_with(REPO_ROOT, triple, 2)
                staged = source / "out/Release" / archive.name
                self.assertEqual(staged.read_bytes(), b"first archive")
                self.assertEqual((source / "node-build-icu4x/node-locale-metadata.h").read_bytes(), b"metadata")
                self.assertEqual((source / "node-build-icu4x" / property_header).read_bytes(), b"property data")
                self.assertEqual(
                    (source / "node-build-icu4x" / node.REGEXP_CASE_DATA).read_bytes(),
                    b"case data",
                )
                self.assertEqual(
                    (source / "node-build-icu4x/node-icu4x.h").read_bytes(),
                    (REPO_ROOT / "rust/icu4x/node-icu4x.h").read_bytes(),
                )
                os.utime(staged, ns=(1_000_000_000, 1_000_000_000))
                node.prepare_segmenter_archive(REPO_ROOT, source, triple, 2)
                self.assertEqual(staged.stat().st_mtime_ns, 1_000_000_000)
                archive.write_bytes(b"second archive")
                node.prepare_segmenter_archive(REPO_ROOT, source, triple, 2)
                self.assertEqual(staged.read_bytes(), b"second archive")

    def test_patches_apply_once_and_reject_duplicates(self):
        from buildsys import node as node_driver

        for triple in ("aarch64-apple-darwin", "x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl"):
            with self.subTest(triple=triple):
                probe = REPO_ROOT / ".work" / "tmp" / "patch-probe"
                patches = node_driver.HELP_PATCHES + (
                    node_driver.PRODUCT_PATCHES if triple == "aarch64-apple-darwin" else ()
                )
                for relative, old, _ in patches:
                    target = probe / relative
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text(old, encoding="utf-8")
                first = node_driver.apply_product_patches(probe, triple)
                self.assertEqual(len(first), len(patches))
                self.assertTrue(all("applied patch" in item for item in first))
                self.assertTrue(all("already applied" in item for item in node_driver.apply_product_patches(probe, triple)))
                help_text = (probe / "lib/internal/main/print_help.js").read_text(encoding="utf-8")
                self.assertEqual(help_text.count("Maintained by Joshua Li: https://github.com/laputa-systems/node-build"), 1)
                if triple == "aarch64-apple-darwin":
                    self.assertIn("'26.0'", (probe / "common.gypi").read_text(encoding="utf-8"))
                target = probe / patches[0][0]
                target.write_text("nothing relevant here\n", encoding="utf-8")
                with self.assertRaises(node_driver.BuildError):
                    node_driver.apply_product_patches(probe, triple)
                target.write_text(patches[0][1] * 2, encoding="utf-8")
                with self.assertRaises(node_driver.BuildError):
                    node_driver.apply_product_patches(probe, triple)
                import shutil
                shutil.rmtree(probe)


class ExtractedSourceTest(unittest.TestCase):
    def test_same_version_archive_change_rejects_the_existing_tree(self):
        with tempfile.TemporaryDirectory(dir=REPO_ROOT / ".work" / "tmp") as scratch:
            root = Path(scratch)
            triple = "aarch64-apple-darwin"
            lock_path = root / "sources.lock.json"
            lock = json.loads((REPO_ROOT / lock_path.name).read_text())
            entry = lock["inputs"][0]
            archive = root / "build" / "cache" / f"node-{entry['version']}.tar.gz"
            archive.parent.mkdir(parents=True)
            source = node.source_dir(root)

            def pin_archive(payload: bytes) -> None:
                with tarfile.open(archive, "w:gz") as tar:
                    for relative, data in (
                        ("configure", payload),
                        *((name, old.encode()) for name, old, _ in node.HELP_PATCHES + node.PRODUCT_PATCHES),
                    ):
                        info = tarfile.TarInfo(f"{source.name}/{relative}")
                        info.size = len(data)
                        tar.addfile(info, io.BytesIO(data))
                entry.update(sha256=hashlib.sha256(archive.read_bytes()).hexdigest(), size=archive.stat().st_size)
                lock_path.write_text(json.dumps(lock))

            pin_archive(b"old configure")
            with (
                patch.object(node, "apply_segmenter_patches"),
                patch.object(node, "_apply_patch") as apply,
            ):
                self.assertEqual(node.ensure_extracted(root, triple), source)
                self.assertEqual(node.ensure_extracted(root, triple), source)
                self.assertEqual([call.args for call in apply.call_args_list], [
                    (source, node.NORMALIZATION_PATCH), (source, node.CASING_PATCH),
                    (source, node.PROPERTIES_PATCH),
                    (source, node.REGEXP_PATCH), (source, node.COLLATION_PATCH),
                    (source, node.LIST_PATCH), (source, node.PLURAL_PATCH),
                    (source, node.RELATIVE_PATCH),
                    (source, node.NUMBER_PATCH),
                    (source, node.DURATION_PATCH),
                    (source, node.DISPLAY_NAMES_PATCH),
                    (source, node.DISPLAY_REGION_CALENDAR_PATCH),
                    (source, node.DISPLAY_LANGUAGE_PATCH),
                    (source, node.TEMPORAL_ZONEINFO_PATCH), (source, node.TRACING_PATCH),
                    (source, node.COLLATION_KEYWORDS_PATCH), (source, node.TRANSCODE_PATCH),
                    (source, node.LEGACY_BREAK_PATCH),
                    (source, node.LOCALE_PATCH), (source, node.LOCALE_MATCH_PATCH),
                    (source, node.TEMPORAL_LEGACY_PATCH), (source, node.DEFAULT_TIMEZONE_PATCH),
                    (source, node.LOCALE_METADATA_PATCH),
                    (source, node.NUMBER_RENDERING_PATCH),
                    (source, node.DATETIME_RENDERING_PATCH),
                    (source, node.DATETIME_RANGE_PATCH),
                    (source, node.SERVICE_INVENTORIES_PATCH),
                    (source, node.DATE_ZONE_NAMES_PATCH),
                    (source, node.LOCALE_PREFERENCES_PATCH),
                    (source, node.LOCALE_CONSTRUCTION_PATCH),
                    (source, node.DEFAULT_LOCALE_PATCH),
                    (source, node.DISPLAY_NAMES_CLOSURE_PATCH),
                    (source, node.RESOLVED_LOCALE_PATCH),
                    (source, node.RELATIVE_CLOSURE_PATCH),
                    (source, node.PLURAL_CLOSURE_PATCH),
                    (source, node.NUMBER_CLOSURE_PATCH),
                    (source, node.DURATION_CLOSURE_PATCH),
                    (source, node.NODE_RUNTIME_PATCH),
                    (source, node.LOCALE_INVENTORY_CLOSURE_PATCH),
                    (source, node.INTL_CLEANUP_PATCH),
                    (source, node.DATETIME_CLOSURE_PATCH),
                    (source, node.ICU4C_REMOVAL_PATCH),
                ])
            pin_archive(b"new configure")
            with self.assertRaisesRegex(node.BuildError, "source archive.*clean build"):
                node.ensure_extracted(root, triple)
            self.assertEqual((source / "configure").read_bytes(), b"old configure")


class BuildReceiptTest(unittest.TestCase):
    def test_build_receipt_records_only_an_unchanged_clean_checkout(self):
        import shutil

        with tempfile.TemporaryDirectory(dir=REPO_ROOT / ".work" / "tmp") as scratch:
            root = Path(scratch)
            for name in ("sources.lock.json", "bootstrap.lock.json"):
                shutil.copyfile(REPO_ROOT / name, root / name)
            (root / ".gitignore").write_text("build/\n")
            for args in (["init", "-q"], ["add", "."], ["commit", "-qm", "fixture"]):
                subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args], cwd=root, check=True)
            revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
            nested_archive = root / "build" / "source-archive"
            nested_archive.mkdir(parents=True)
            self.assertIsNone(node.clean_build_revision(nested_archive))
            triple = "aarch64-apple-darwin"
            receipt = root / "build" / triple / "build-receipt.json"
            source = root / "build" / "source"
            source.mkdir(parents=True)
            (source / "node").write_bytes(b"node binary")
            stray = root / "stray.txt"
            with (
                patch.object(node, "ensure_extracted", return_value=source),
                patch.object(node, "prepare_segmenter_archive"),
                patch.object(node, "needs_configure", return_value=False),
                patch.object(node, "run_make") as make,
                patch.object(node, "built_node", return_value=source / "node"),
                patch.object(node, "audit_icu4c_links"),
                patch.object(node, "audit_icu4c_symbols", return_value={"node": hashlib.sha256(b"node binary").hexdigest()}),
                patch.object(node, "apply_product_patches", return_value=[]),
            ):
                node.build(root, triple, 1, node.CompilerCache.NONE)
                original = receipt.read_text()
                self.assertEqual(json.loads(original)["source_revision"], revision)
                make.side_effect = lambda *args: stray.write_text("edited during build")
                with self.assertRaisesRegex(node.BuildError, "checkout changed during build"):
                    node.build(root, triple, 1, node.CompilerCache.NONE)
                self.assertEqual(receipt.read_text(), original)
                make.side_effect = None
                node.build(root, triple, 1, node.CompilerCache.NONE)
                self.assertNotIn("source_revision", json.loads(receipt.read_text()))

    def test_build_binds_lock_and_rejects_changes_before_writing_receipt(self):
        import shutil

        with tempfile.TemporaryDirectory(dir=REPO_ROOT / ".work" / "tmp") as scratch:
            root = Path(scratch)
            for name in ("sources.lock.json", "bootstrap.lock.json"):
                shutil.copyfile(REPO_ROOT / name, root / name)
            triple = "aarch64-apple-darwin"
            lock = root / "sources.lock.json"
            receipt = root / "build" / triple / "build-receipt.json"
            source = root / "source"
            binary = source / "node"
            source.mkdir()
            binary.write_bytes(b"node binary")
            with (
                patch.object(node, "ensure_extracted", return_value=source),
                patch.object(node, "prepare_segmenter_archive"),
                patch.object(node, "needs_configure", return_value=False),
                patch.object(node, "run_make") as make,
                patch.object(node, "built_node", return_value=binary),
                patch.object(node, "audit_icu4c_links"),
                patch.object(node, "audit_icu4c_symbols", return_value={"node": hashlib.sha256(b"node binary").hexdigest()}),
                patch.object(node, "apply_product_patches", return_value=[]),
            ):
                node.build(root, triple, 1, node.CompilerCache.NONE)
                original = receipt.read_text(encoding="utf-8")
                self.assertNotIn("source_revision", json.loads(original))
                self.assertEqual(json.loads(original)["compiler_cache"], {"kind": "none"})
                self.assertEqual(json.loads(original)["built_node_sha256"], hashlib.sha256(b"node binary").hexdigest())
                self.assertEqual(
                    json.loads(original)["sources_lock_sha256"], hashlib.sha256(lock.read_bytes()).hexdigest()
                )
                make.side_effect = lambda *args: lock.write_text(lock.read_text() + "\n")
                with self.assertRaisesRegex(node.BuildError, "source lock changed during build"):
                    node.build(root, triple, 1, node.CompilerCache.NONE)
                self.assertEqual(receipt.read_text(encoding="utf-8"), original)


class ICU4CSymbolAuditTest(unittest.TestCase):
    def test_checks_link_records_for_all_three_executables(self):
        with tempfile.TemporaryDirectory(dir=REPO_ROOT / ".work" / "tmp") as scratch:
            out = Path(scratch)
            for name in ("node", "mksnapshot", "node_mksnapshot"):
                executable = out / name
                record = out / ".deps" / (str(executable).lstrip("/") + ".d")
                record.parent.mkdir(parents=True, exist_ok=True)
                command = f"cmd_{executable} := c++ -o {executable} libnode_icu4x.a"
                record.write_text(command + "\n", encoding="utf-8")
            with redirect_stdout(io.StringIO()):
                node.audit_icu4c_links(out)
            record.write_text(command + " -Wl,-licuucx\n", encoding="utf-8")
            with self.assertRaisesRegex(node.BuildError, "node_mksnapshot: libicuucx.a"):
                node.audit_icu4c_links(out)

    def test_checks_all_unstripped_executables(self):
        directory = Path("out/Release")
        result = subprocess.CompletedProcess([], 0, "00000010 T main\n", "")
        with (
            patch.object(node.subprocess, "run", return_value=result) as run,
            patch.object(node.hashing, "sha256_file", return_value="digest"),
            redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(node.audit_icu4c_symbols(directory), {
                "node": "digest", "mksnapshot": "digest", "node_mksnapshot": "digest",
            })
        self.assertEqual([call.args[0] for call in run.call_args_list], [
            ["nm", "-an", str(directory / name)]
            for name in ("node", "mksnapshot", "node_mksnapshot")
        ])

    def test_rejects_missing_tables_and_legacy_symbols(self):
        for output, error in (
            ("", "no unstripped symbol table"),
            ("00000010 T main\n00000020 T ucal_getNow_78\n", "ucal_getNow_78"),
        ):
            result = subprocess.CompletedProcess([], 0, output, "")
            with (
                self.subTest(output=output),
                patch.object(node.subprocess, "run", return_value=result),
                self.assertRaisesRegex(node.BuildError, error),
            ):
                node.audit_icu4c_symbols(Path("out/Release"))


class ConfigureMarkerTest(unittest.TestCase):
    def test_reconfigures_when_marker_is_not_an_object(self):
        with tempfile.TemporaryDirectory(dir=REPO_ROOT / ".work" / "tmp") as scratch:
            root = Path(scratch)
            triple = "aarch64-apple-darwin"
            recipe = {"configure": ["--prefix=/usr"]}
            source = root / "source"
            source.mkdir()
            (source / "config.mk").touch()
            marker = node.configured_marker(root, triple)
            marker.parent.mkdir(parents=True)
            marker.write_text(json.dumps({"recipe_sha256": node.recipe_fingerprint(recipe)}))
            self.assertFalse(node.needs_configure(source, root, triple, recipe))

            marker.write_text("[]")
            self.assertTrue(node.needs_configure(source, root, triple, recipe))


    def test_matching_marker_requires_a_generated_config_file(self):
        with tempfile.TemporaryDirectory(dir=REPO_ROOT / ".work" / "tmp") as scratch:
            root = Path(scratch)
            triple = "aarch64-apple-darwin"
            source = root / "source"
            source.mkdir()
            config = source / "config.mk"
            config.mkdir()
            recipe = recipes.recipe_for_triple(triple)
            marker = node.configured_marker(root, triple)
            marker.parent.mkdir(parents=True)
            marker.write_text(json.dumps({"recipe_sha256": node.recipe_fingerprint(recipe)}))
            self.assertTrue(node.needs_configure(source, root, triple, recipe))
            config.rmdir()
            config.touch()
            self.assertFalse(node.needs_configure(source, root, triple, recipe))

    def test_recipe_fingerprint_binds_order_independent_recipe_and_patch_level(self):
        recipe = {"configure": ["--prefix=/usr"], "cflags": ["-g", "-O2"]}
        serialized = json.dumps({
            "grapheme_patch_sha256": hashlib.sha256(node.GRAPHEME_PATCH.read_bytes()).hexdigest(),
            "segmenter_patch_sha256": hashlib.sha256(node.SEGMENTER_PATCH.read_bytes()).hexdigest(),
            "legacy_break_patch_sha256": hashlib.sha256(node.LEGACY_BREAK_PATCH.read_bytes()).hexdigest(),
            "normalization_patch_sha256": hashlib.sha256(node.NORMALIZATION_PATCH.read_bytes()).hexdigest(),
            "casing_patch_sha256": hashlib.sha256(node.CASING_PATCH.read_bytes()).hexdigest(),
            "properties_patch_sha256": hashlib.sha256(node.PROPERTIES_PATCH.read_bytes()).hexdigest(),
            "regexp_patch_sha256": hashlib.sha256(node.REGEXP_PATCH.read_bytes()).hexdigest(),
            "collation_patch_sha256": hashlib.sha256(node.COLLATION_PATCH.read_bytes()).hexdigest(),
            "list_patch_sha256": hashlib.sha256(node.LIST_PATCH.read_bytes()).hexdigest(),
            "plural_patch_sha256": hashlib.sha256(node.PLURAL_PATCH.read_bytes()).hexdigest(),
            "relative_patch_sha256": hashlib.sha256(node.RELATIVE_PATCH.read_bytes()).hexdigest(),
            "number_patch_sha256": hashlib.sha256(node.NUMBER_PATCH.read_bytes()).hexdigest(),
            "duration_patch_sha256": hashlib.sha256(node.DURATION_PATCH.read_bytes()).hexdigest(),
            "display_names_patch_sha256": hashlib.sha256(node.DISPLAY_NAMES_PATCH.read_bytes()).hexdigest(),
            "display_region_calendar_patch_sha256": hashlib.sha256(node.DISPLAY_REGION_CALENDAR_PATCH.read_bytes()).hexdigest(),
            "display_language_patch_sha256": hashlib.sha256(node.DISPLAY_LANGUAGE_PATCH.read_bytes()).hexdigest(),
            "temporal_zoneinfo_patch_sha256": hashlib.sha256(node.TEMPORAL_ZONEINFO_PATCH.read_bytes()).hexdigest(),
            "temporal_legacy_patch_sha256": hashlib.sha256(node.TEMPORAL_LEGACY_PATCH.read_bytes()).hexdigest(),
            "default_timezone_patch_sha256": hashlib.sha256(node.DEFAULT_TIMEZONE_PATCH.read_bytes()).hexdigest(),
            "tracing_patch_sha256": hashlib.sha256(node.TRACING_PATCH.read_bytes()).hexdigest(),
            "collation_keywords_patch_sha256": hashlib.sha256(node.COLLATION_KEYWORDS_PATCH.read_bytes()).hexdigest(),
            "transcode_patch_sha256": hashlib.sha256(node.TRANSCODE_PATCH.read_bytes()).hexdigest(),
            "locale_patch_sha256": hashlib.sha256(node.LOCALE_PATCH.read_bytes()).hexdigest(),
            "locale_match_patch_sha256": hashlib.sha256(node.LOCALE_MATCH_PATCH.read_bytes()).hexdigest(),
            "locale_metadata_patch_sha256": hashlib.sha256(node.LOCALE_METADATA_PATCH.read_bytes()).hexdigest(),
            "number_rendering_patch_sha256": hashlib.sha256(node.NUMBER_RENDERING_PATCH.read_bytes()).hexdigest(),
            "datetime_rendering_patch_sha256": hashlib.sha256(node.DATETIME_RENDERING_PATCH.read_bytes()).hexdigest(),
            "datetime_range_patch_sha256": hashlib.sha256(node.DATETIME_RANGE_PATCH.read_bytes()).hexdigest(),
            "service_inventories_patch_sha256": hashlib.sha256(
                node.SERVICE_INVENTORIES_PATCH.read_bytes()
            ).hexdigest(),
            "date_zone_names_patch_sha256": hashlib.sha256(
                node.DATE_ZONE_NAMES_PATCH.read_bytes()
            ).hexdigest(),
            "locale_preferences_patch_sha256": hashlib.sha256(
                node.LOCALE_PREFERENCES_PATCH.read_bytes()
            ).hexdigest(),
            "locale_construction_patch_sha256": hashlib.sha256(
                node.LOCALE_CONSTRUCTION_PATCH.read_bytes()
            ).hexdigest(),
            "default_locale_patch_sha256": hashlib.sha256(
                node.DEFAULT_LOCALE_PATCH.read_bytes()
            ).hexdigest(),
            "display_names_closure_patch_sha256": hashlib.sha256(
                node.DISPLAY_NAMES_CLOSURE_PATCH.read_bytes()
            ).hexdigest(),
            "resolved_locale_patch_sha256": hashlib.sha256(
                node.RESOLVED_LOCALE_PATCH.read_bytes()
            ).hexdigest(),
            "relative_closure_patch_sha256": hashlib.sha256(
                node.RELATIVE_CLOSURE_PATCH.read_bytes()
            ).hexdigest(),
            "plural_closure_patch_sha256": hashlib.sha256(
                node.PLURAL_CLOSURE_PATCH.read_bytes()
            ).hexdigest(),
            "number_closure_patch_sha256": hashlib.sha256(
                node.NUMBER_CLOSURE_PATCH.read_bytes()
            ).hexdigest(),
            "duration_closure_patch_sha256": hashlib.sha256(
                node.DURATION_CLOSURE_PATCH.read_bytes()
            ).hexdigest(),
            "node_runtime_patch_sha256": hashlib.sha256(
                node.NODE_RUNTIME_PATCH.read_bytes()
            ).hexdigest(),
            "locale_inventory_closure_patch_sha256": hashlib.sha256(
                node.LOCALE_INVENTORY_CLOSURE_PATCH.read_bytes()
            ).hexdigest(),
            "intl_cleanup_patch_sha256": hashlib.sha256(node.INTL_CLEANUP_PATCH.read_bytes()).hexdigest(),
            "datetime_closure_patch_sha256": hashlib.sha256(node.DATETIME_CLOSURE_PATCH.read_bytes()).hexdigest(),
            "icu4c_removal_patch_sha256": hashlib.sha256(node.ICU4C_REMOVAL_PATCH.read_bytes()).hexdigest(),
            "patch_level": 5,
            "recipe": recipe,
        }, sort_keys=True).encode()
        fingerprint = hashlib.sha256(serialized).hexdigest()
        self.assertEqual(node.recipe_fingerprint(recipe), fingerprint)
        self.assertEqual(node.recipe_fingerprint(dict(reversed(list(recipe.items())))), fingerprint)
        self.assertNotEqual(node.recipe_fingerprint({**recipe, "cflags": ["-g"]}), fingerprint)
        with patch.object(node, "PATCH_LEVEL", 6):
            self.assertNotEqual(node.recipe_fingerprint(recipe), fingerprint)

    def test_configure_receipt_follows_only_a_successful_command(self):
        with tempfile.TemporaryDirectory(dir=REPO_ROOT / ".work" / "tmp") as scratch:
            root = Path(scratch)
            triple = "aarch64-apple-darwin"
            source = root / "source with spaces"
            source.mkdir()
            configure = source / "configure"
            configure.write_text(
                '#!/bin/sh\nprintf "fixture stdout\\n"\nprintf "fixture stderr\\n" >&2\nexit 7\n',
                encoding="utf-8",
            )
            configure.chmod(0o755)
            recipe = {**recipes.recipe_for_triple(triple), "cflags": ["-g", "-O2"]}
            configured = root / "build" / triple / "configured.json"
            with (
                patch.object(node.subprocess, "run", wraps=subprocess.run) as run,
                self.assertRaises(node.BuildError) as raised,
            ):
                node.run_configure(source, root, triple, recipe, node.CompilerCache.NONE)
            self.assertEqual(str(raised.exception), "configure failed:\nfixture stdout\n\nfixture stderr\n")
            self.assertEqual(run.call_args.kwargs["timeout"], 600)
            self.assertFalse(configured.exists())
            self.assertTrue(node.needs_configure(source, root, triple, recipe))

            configure.write_text(
                '#!/bin/sh\n'
                'printf "%s\\n" "$MACOSX_DEPLOYMENT_TARGET" "$CFLAGS" "$CXXFLAGS" "$@" > config.mk\n',
                encoding="utf-8",
            )
            node.run_configure(source, root, triple, recipe, node.CompilerCache.NONE)
            flags = " ".join(recipe["cflags"])
            self.assertEqual((source / "config.mk").read_text().splitlines(), [
                recipe["deployment_target"], flags, flags, *recipe["configure"],
            ])
            self.assertEqual(json.loads(configured.read_text()), {
                "recipe_sha256": node.recipe_fingerprint(recipe),
                "command": ["./configure", *recipe["configure"]],
            })
            self.assertFalse(node.needs_configure(source, root, triple, recipe))
            for content in (b"[]", b"{", b"\xff", b'{"recipe_sha256":"different"}'):
                with self.subTest(marker=content):
                    configured.write_bytes(content)
                    self.assertTrue(node.needs_configure(source, root, triple, recipe))


class BootstrapTest(unittest.TestCase):
    def test_doctor_rejects_malformed_lock_sections_before_inspecting_host(self):
        base = json.loads((REPO_ROOT / "bootstrap.lock.json").read_text())
        cases = (
            ("toolchain", None, "bootstrap lock section must be an object: toolchain"),
            ("cpu_baseline", ["cflag", "deployment_target"], "bootstrap lock section must be an object: cpu_baseline"),
            ("linux_toolchain", "gcc clang musl host_machine", "bootstrap lock section must be an object: linux_toolchain"),
            ("linux_baseline", {**base["linux_baseline"], "x86_64": {**base["linux_baseline"]["x86_64"], "cflag": 7}},
             "bootstrap lock linux_baseline x86_64 cflag must be a nonempty string"),
        )
        with tempfile.TemporaryDirectory(dir=REPO_ROOT / ".work" / "tmp") as scratch:
            lock = Path(scratch) / "bootstrap.lock.json"
            with (
                patch.object(build, "BOOTSTRAP_LOCK", lock),
                patch.object(bootstrap, "current_identity", side_effect=AssertionError("inspected macOS")),
                patch.object(bootstrap, "linux_current_identity", side_effect=AssertionError("inspected Linux")),
            ):
                documents = [
                    (section, {**base, section: replacement}, message)
                    for section, replacement, message in cases
                ]
                documents.extend((
                    ("missing section", {name: value for name, value in base.items() if name != "linux_baseline"},
                     "bootstrap lock missing section: linux_baseline"),
                    ("missing arch", {**base, "linux_baseline": {"x86_64": base["linux_baseline"]["x86_64"]}},
                     "bootstrap lock linux_baseline missing: aarch64"),
                    ("missing field", {**base, "linux_baseline": {
                        "aarch64": base["linux_baseline"]["aarch64"],
                        "x86_64": {"cflag": "-march=x86-64-v3 -madx -maes -mpclmul"},
                    }}, "bootstrap lock linux_baseline x86_64 missing: deployment_target"),
                    ("unsupported schema", {**base, "schema_version": 9}, f"{lock}: schema_version must be 1, found 9"),
                ))
                for name, document, message in documents:
                    with self.subTest(case=name):
                        lock.write_text(json.dumps(document))
                        with redirect_stderr(io.StringIO()) as stderr, redirect_stdout(io.StringIO()) as stdout:
                            status = build.main(["doctor", "--target", "x86_64-unknown-linux-musl"])
                        self.assertEqual(status, 2)
                        self.assertEqual(stdout.getvalue(), "")
                        self.assertEqual(stderr.getvalue(), f"error: {message}\n")

    def test_toolchain_probes_parse_native_command_output(self):
        toolchain = {
            ("xcodebuild", "-version"): (0, "Xcode 27.1\nBuild version fixture\n", ""),
            ("xcrun", "--show-sdk-version"): (0, "27.0\n", ""),
            ("xcrun", "--show-sdk-path"): (0, "/sdk/MacOSX.sdk\n", ""),
            ("clang", "--version"): (0, "Apple clang version 21.0.0 (fixture)\n", ""),
            ("gcc", "-dumpversion"): (0, "15.2.0 extra\n", ""),
            ("ldd", "--version"): (1, "", "musl libc (x86_64)\nVersion 1.2.6\n"),
        }
        def probe(argv, **options):
            self.assertEqual(options, {"capture_output": True, "text": True, "timeout": 60, "check": False})
            return subprocess.CompletedProcess(argv, *toolchain[tuple(argv)])

        python = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
        with (
            patch.object(bootstrap.subprocess, "run", side_effect=probe),
            patch.object(bootstrap.platform, "machine", return_value="arm64") as machine,
            patch.object(bootstrap.platform, "system", return_value="Darwin") as system,
            patch.object(bootstrap.platform, "release", return_value="6.18-fixture"),
        ):
            self.assertEqual(
                bootstrap.current_identity(),
                bootstrap.ToolchainIdentity("27.1", "27.0", "/sdk/MacOSX.sdk", "21.0.0", "arm64", "Darwin", python),
            )
            toolchain[("clang", "--version")] = (0, "", "clang version 22.1.3 (fixture)\n")
            machine.return_value = "x86_64"
            system.return_value = "Linux"
            self.assertEqual(
                bootstrap.linux_current_identity(),
                bootstrap.LinuxToolchainIdentity("15.2.0", "22.1.3", "1.2.6", "6.18-fixture", "x86_64", "Linux", python),
            )
            toolchain[("xcodebuild", "-version")] = (2, "Xcode 27.1\n", " unavailable \n")
            with self.assertRaisesRegex(RuntimeError, r"^xcodebuild -version failed: unavailable$"):
                bootstrap.xcode_version()
            toolchain[("ldd", "--version")] = (1, "", "missing version")
            with self.assertRaisesRegex(RuntimeError, r"^could not parse musl ldd output: 'missing version'$"):
                bootstrap.musl_version()
            for command, parse, label in (
                (("xcodebuild", "-version"), bootstrap.xcode_version, "xcodebuild"),
                (("clang", "--version"), bootstrap.clang_version, "clang"),
                (("clang", "--version"), bootstrap.linux_clang_version, "clang"),
            ):
                with self.subTest(parser=parse.__name__):
                    toolchain[command] = (0, "", "probe result unavailable")
                    with self.assertRaisesRegex(RuntimeError, f"^could not parse {label} output: 'probe result unavailable'$"):
                        parse()
            toolchain[("ldd", "--version")] = (1, "musl libc\nVersion 1.2.6", "")
            self.assertEqual(bootstrap.musl_version(), "1.2.6")

    def test_checks_report_both_matching_and_changed_toolchain_fields(self):
        lock = json.loads((REPO_ROOT / "bootstrap.lock.json").read_text(encoding="utf-8"))
        apple, linux = lock["toolchain"], lock["linux_toolchain"]["x86_64"]
        matches_macos = bootstrap.ToolchainIdentity(
            apple["xcode"], apple["sdk"], "/sdk", apple["clang"], apple["host_machine"], "Darwin", "3.15.2",
        )
        changed_macos = bootstrap.ToolchainIdentity("0", "0", "/sdk", "0", "unknown", "Unknown", "3.15.2")
        matches_linux = bootstrap.LinuxToolchainIdentity(
            linux["gcc"], linux["clang"], linux["musl"], "6.1", linux["host_machine"], "Linux", "3.15.2",
        )
        changed_linux = bootstrap.LinuxToolchainIdentity("0", "0", "0", "6.1", "unknown", "Unknown", "3.15.2")
        checks = (
            ("macos", bootstrap.check_locked_toolchain(lock, matches_macos),
             bootstrap.check_locked_toolchain(lock, changed_macos),
             [("xcode", apple["xcode"]), ("sdk", apple["sdk"]), ("clang", apple["clang"]), ("machine", apple["host_machine"])]),
            ("linux", bootstrap.check_linux_toolchain(lock, matches_linux, "x86_64"),
             bootstrap.check_linux_toolchain(lock, changed_linux, "x86_64"),
             [("gcc", linux["gcc"]), ("clang", linux["clang"]), ("musl", linux["musl"]), ("machine", linux["host_machine"])]),
        )
        for host, matching, changed, expected in checks:
            with self.subTest(host=host):
                self.assertEqual(
                    [(finding.name, finding.ok) for finding in matching],
                    [(name, True) for name, _ in expected] + [("system", True)],
                )
                self.assertEqual(
                    changed,
                    [bootstrap.DoctorFinding(name, False, f"host {'unknown' if name == 'machine' else '0'} vs locked {pinned}")
                     for name, pinned in expected] + [bootstrap.DoctorFinding("system", False, "host Unknown")],
                )

        wanted = targets.target_for_triple("x86_64-unknown-linux-musl")
        self.assertEqual(
            bootstrap.check_linux_baseline(lock, wanted),
            [bootstrap.DoctorFinding("cpu-baseline", True, "locked -march=x86-64-v3 -madx -maes -mpclmul"),
             bootstrap.DoctorFinding("deployment-target", True, "locked 1.2.6")],
        )
        arm64 = targets.target_for_triple("aarch64-unknown-linux-musl")
        self.assertEqual(
            bootstrap.check_linux_baseline(lock, arm64),
            [bootstrap.DoctorFinding("cpu-baseline", True, "locked -march=armv8-a+crypto"),
             bootstrap.DoctorFinding("deployment-target", True, "locked 1.2.6")],
        )
        per_arch = {arch: dict(section) for arch, section in lock["linux_baseline"].items()}
        per_arch["x86_64"] = {"cflag": "-march=native", "deployment_target": "0"}
        changed = lock | {"linux_baseline": per_arch}
        self.assertEqual(bootstrap.check_linux_baseline(changed, wanted), [
            bootstrap.DoctorFinding("cpu-baseline", False, "locked -march=native"),
            bootstrap.DoctorFinding("deployment-target", False, "locked 0"),
        ])
        for check, key in ((bootstrap.check_locked_baseline, "cpu_baseline"),):
            with self.subTest(baseline=key):
                self.assertEqual(
                    check(lock),
                    [bootstrap.DoctorFinding(name, True, f"locked {lock[key][field]}")
                     for name, field in (("cpu-baseline", "cflag"), ("deployment-target", "deployment_target"))],
                )
                changed = lock | {key: {"cflag": "-march=native", "deployment_target": "0"}}
                self.assertEqual(check(changed), [
                    bootstrap.DoctorFinding("cpu-baseline", False, "locked -march=native"),
                    bootstrap.DoctorFinding("deployment-target", False, "locked 0"),
                ])

    def test_lock_matches_host(self):
        import platform
        import subprocess

        lock = bootstrap.load_bootstrap_lock(REPO_ROOT / "bootstrap.lock.json")
        if platform.system() == "Linux":
            completed = subprocess.run(
                ["ldd", "--version"], capture_output=True, text=True, timeout=60, check=False
            )
            probe = (completed.stdout or "") + (completed.stderr or "")
            if "musl" not in probe:
                self.skipTest("linux lock check needs a musl host")
            identity = bootstrap.linux_current_identity()
            wanted = targets.native_target()
            mismatches = [
                finding for finding in bootstrap.check_linux_toolchain(lock, identity, wanted.machine)
                if not finding.ok
            ]
            self.assertEqual(mismatches, [])
            baseline_bad = [
                finding for finding in bootstrap.check_linux_baseline(lock, wanted) if not finding.ok
            ]
            self.assertEqual(baseline_bad, [])
            return
        identity = bootstrap.current_identity()
        mismatches = [
            finding for finding in bootstrap.check_locked_toolchain(lock, identity)
            if not finding.ok
        ]
        self.assertEqual(mismatches, [])
        baseline_bad = [
            finding for finding in bootstrap.check_locked_baseline(lock) if not finding.ok
        ]
        self.assertEqual(baseline_bad, [])


if __name__ == "__main__":
    unittest.main()


class CompilerCacheEnvTest(unittest.TestCase):
    def setUp(self):
        (REPO_ROOT / ".work" / "tmp").mkdir(parents=True, exist_ok=True)
        self.scratch = tempfile.TemporaryDirectory(dir=REPO_ROOT / ".work" / "tmp")
        root = Path(self.scratch.name)
        self.shims = root / "kache-shims"
        self.other_shims = root / "other-shims"
        self.tools = root / "tools"
        for directory in (self.shims, self.other_shims, self.tools):
            directory.mkdir()
        for directory in (self.shims, self.other_shims):
            (directory / node.KACHE_SHIM_MARKER).write_text("kache\n", encoding="utf-8")
        self.source = root / "node-src"
        self.env = {"PATH": os.pathsep.join([str(self.other_shims), str(self.tools)]), "KACHE_BASE_DIR": "/stale"}

    def tearDown(self):
        self.scratch.cleanup()

    def test_uncached_builds_drop_every_kache_shim_directory(self):
        result = node.compiler_cache_env(self.env, node.CompilerCache.NONE, self.source)
        self.assertEqual(result["PATH"], str(self.tools))
        self.assertNotIn("KACHE_BASE_DIR", result)

    def test_kache_builds_put_the_shims_first_and_key_paths_on_the_source_root(self):
        with patch.object(node, "kache_shim_dir", return_value=self.shims):
            result = node.compiler_cache_env(self.env, node.CompilerCache.KACHE, self.source)
        self.assertEqual(result["PATH"], os.pathsep.join([str(self.shims), str(self.tools)]))
        self.assertEqual(result["KACHE_BASE_DIR"], str(self.source))

    def test_kache_without_installed_shims_fails(self):
        (self.shims / node.KACHE_SHIM_MARKER).unlink()
        with (
            patch.object(node, "kache_shim_dir", return_value=self.shims),
            self.assertRaisesRegex(node.BuildError, "kache init --shims"),
        ):
            node.compiler_cache_env(self.env, node.CompilerCache.KACHE, self.source)

    def test_uncached_build_rejects_absolute_compiler_shims(self):
        custom = self.tools / "wrappers"
        custom.mkdir()
        (custom / node.KACHE_SHIM_MARKER).touch()
        with self.assertRaisesRegex(node.BuildError, "CC"):
            node.compiler_cache_env(
                {**self.env, "CC": str(custom / "clang")}, node.CompilerCache.NONE, self.source
            )

    def test_compiler_variables_naming_kache_are_rejected(self):
        for cache in node.CompilerCache:
            with self.subTest(cache=cache), self.assertRaisesRegex(node.BuildError, "CXX"):
                node.compiler_cache_env({**self.env, "CXX": "kache c++"}, cache, self.source)


class RunMakeTest(unittest.TestCase):
    def test_inherited_make_variables_do_not_reach_node_make(self):
        from buildsys import node

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            seen = root / "seen"
            make = bin_dir / "make"
            make.write_text(
                f'#!/bin/sh\necho "$* TARGET=${{TARGET-unset}} MAKEFLAGS=${{MAKEFLAGS-unset}}" > "{seen}"\n',
                encoding="utf-8",
            )
            make.chmod(0o755)
            recipe = {"configure": [], "cflags": []}
            saved = {name: os.environ.get(name) for name in ("PATH", "TARGET", "MAKEFLAGS")}
            os.environ["PATH"] = f"{bin_dir}:{saved['PATH']}"
            os.environ["TARGET"] = "x86_64-unknown-linux-musl"
            os.environ["MAKEFLAGS"] = " -- TARGET=x86_64-unknown-linux-musl"
            try:
                node.run_make(root, recipe, 4, root / "make.log", node.CompilerCache.NONE)
            finally:
                for name, value in saved.items():
                    if value is None:
                        os.environ.pop(name, None)
                    else:
                        os.environ[name] = value

            self.assertEqual(seen.read_text(encoding="utf-8").strip(), "-j4 TARGET=unset MAKEFLAGS=unset")
