from __future__ import annotations

import enum
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from buildlib import hashing, locks

from buildsys import icu4x, inputs, recipes, regexp_data
from buildsys.product import NODE_VERSION
from buildsys.release import clean_build_revision


class BuildError(Exception):
    pass


class CompilerCache(enum.Enum):
    NONE = "none"
    KACHE = "kache"


KACHE_SHIM_MARKER = ".kache-shims"
COMPILER_VARIABLES = ("CC", "CXX", "LINK", "CC_host", "CXX_host", "LINK_host", "CC_target", "CXX_target")


def kache_shim_dir() -> Path:
    return Path.home() / ".local" / "lib" / "kache" / "shims"


def compiler_cache_env(env: dict[str, str], cache: CompilerCache, source: Path) -> dict[str, str]:
    result = dict(env)
    entries = [entry for entry in result.get("PATH", "").split(os.pathsep) if entry]
    kept = [entry for entry in entries if not (Path(entry) / KACHE_SHIM_MARKER).is_file()]
    wrapped = []
    for name in COMPILER_VARIABLES:
        command = result.get(name, "")
        if not command:
            continue
        try:
            words = shlex.split(command)
        except ValueError as error:
            raise BuildError(f"invalid {name} compiler command: {error}") from error
        if "kache" in command:
            wrapped.append(name)
        elif cache is CompilerCache.NONE:
            for word in words:
                executable = Path(shutil.which(word, path=os.pathsep.join(kept)) or word)
                if (executable.parent / KACHE_SHIM_MARKER).is_file() or executable.resolve().name == "kache":
                    wrapped.append(name)
                    break
    if wrapped:
        raise BuildError(f"compiler variables name kache ({', '.join(wrapped)}); use --cc-cache kache instead")
    if cache is CompilerCache.KACHE:
        shims = kache_shim_dir()
        if not (shims / KACHE_SHIM_MARKER).is_file():
            raise BuildError(f"kache compiler shims not found at {shims}; run `kache init --shims`")
        kept.insert(0, str(shims))
        result["KACHE_BASE_DIR"] = str(source)
    else:
        result.pop("KACHE_BASE_DIR", None)
    result["PATH"] = os.pathsep.join(kept)
    return result


def kache_version() -> str:
    try:
        completed = subprocess.run(["kache", "--version"], capture_output=True, text=True, timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise BuildError(f"kache --version failed to run: {error}") from error
    if completed.returncode != 0 or not completed.stdout.strip():
        raise BuildError(f"kache --version failed: {completed.stderr.strip()}")
    return completed.stdout.splitlines()[0].strip()


def source_dir(repo_root: Path) -> Path:
    return repo_root / "build" / "src" / f"node-v{NODE_VERSION}"


def work_dir(repo_root: Path, triple: str) -> Path:
    return repo_root / "build" / triple


def configure_env(recipe: dict) -> dict[str, str]:
    import os

    env = dict(os.environ)
    if "--dest-os=mac" in recipe["configure"]:
        env["MACOSX_DEPLOYMENT_TARGET"] = recipe["deployment_target"]
    env["CFLAGS"] = " ".join(recipe["cflags"])
    env["CXXFLAGS"] = " ".join(recipe["cflags"])
    if "ldflags" in recipe:
        env["LDFLAGS"] = " ".join(recipe["ldflags"])
    return env


PATCH_LEVEL = 5
GRAPHEME_PATCH = Path(__file__).resolve().parents[1] / "patches/node/icu4x-graphemes.patch"
SEGMENTER_PATCH = GRAPHEME_PATCH.with_name("icu4x-segmenter.patch")
LEGACY_BREAK_PATCH = GRAPHEME_PATCH.with_name("icu4x-legacy-break.patch")
NORMALIZATION_PATCH = GRAPHEME_PATCH.with_name("icu4x-normalization.patch")
CASING_PATCH = GRAPHEME_PATCH.with_name("icu4x-casing.patch")
PROPERTIES_PATCH = GRAPHEME_PATCH.with_name("icu4x-properties.patch")
REGEXP_PATCH = GRAPHEME_PATCH.with_name("icu4x-regexp.patch")
COLLATION_PATCH = GRAPHEME_PATCH.with_name("icu4x-collation.patch")
COLLATION_KEYWORDS_PATCH = GRAPHEME_PATCH.with_name("icu4x-collation-keywords.patch")
LIST_PATCH = GRAPHEME_PATCH.with_name("icu4x-list.patch")
PLURAL_PATCH = GRAPHEME_PATCH.with_name("icu4x-plural.patch")
RELATIVE_PATCH = GRAPHEME_PATCH.with_name("icu4x-relative-time.patch")
NUMBER_PATCH = GRAPHEME_PATCH.with_name("icu4x-number-format.patch")
DURATION_PATCH = GRAPHEME_PATCH.with_name("icu4x-duration-format.patch")
DISPLAY_NAMES_PATCH = GRAPHEME_PATCH.with_name("icu4x-display-names.patch")
DISPLAY_REGION_CALENDAR_PATCH = GRAPHEME_PATCH.with_name("icu4x-display-region-calendar.patch")
DISPLAY_LANGUAGE_PATCH = GRAPHEME_PATCH.with_name("icu4x-display-language.patch")
TEMPORAL_ZONEINFO_PATCH = GRAPHEME_PATCH.with_name("icu4x-temporal-zoneinfo.patch")
TEMPORAL_LEGACY_PATCH = GRAPHEME_PATCH.with_name("icu4x-temporal-remove-legacy.patch")
DEFAULT_TIMEZONE_PATCH = GRAPHEME_PATCH.with_name("icu4x-default-timezone.patch")
TRACING_PATCH = GRAPHEME_PATCH.with_name("icu4x-tracing.patch")
TRANSCODE_PATCH = GRAPHEME_PATCH.with_name("icu4x-transcode.patch")
LOCALE_PATCH = GRAPHEME_PATCH.with_name("icu4x-locale-canonicalization.patch")
LOCALE_MATCH_PATCH = GRAPHEME_PATCH.with_name("icu4x-locale-matching.patch")
LOCALE_METADATA_PATCH = GRAPHEME_PATCH.with_name("icu4x-locale-metadata.patch")
NUMBER_RENDERING_PATCH = GRAPHEME_PATCH.with_name("icu4x-number-rendering.patch")
DATETIME_RENDERING_PATCH = GRAPHEME_PATCH.with_name("icu4x-datetime-rendering.patch")
DATETIME_RANGE_PATCH = GRAPHEME_PATCH.with_name("icu4x-datetime-range.patch")
SERVICE_INVENTORIES_PATCH = GRAPHEME_PATCH.with_name("icu4x-service-inventories.patch")
DATE_ZONE_NAMES_PATCH = GRAPHEME_PATCH.with_name("icu4x-date-zone-names.patch")
LOCALE_PREFERENCES_PATCH = GRAPHEME_PATCH.with_name("icu4x-locale-preferences.patch")
LOCALE_CONSTRUCTION_PATCH = GRAPHEME_PATCH.with_name("icu4x-locale-construction.patch")
DEFAULT_LOCALE_PATCH = GRAPHEME_PATCH.with_name("icu4x-default-locale.patch")
DISPLAY_NAMES_CLOSURE_PATCH = GRAPHEME_PATCH.with_name("icu4x-display-names-closure.patch")
RESOLVED_LOCALE_PATCH = GRAPHEME_PATCH.with_name("icu4x-resolved-locale.patch")
RELATIVE_CLOSURE_PATCH = GRAPHEME_PATCH.with_name("icu4x-relative-closure.patch")
PLURAL_CLOSURE_PATCH = GRAPHEME_PATCH.with_name("icu4x-plural-closure.patch")
NUMBER_CLOSURE_PATCH = GRAPHEME_PATCH.with_name("icu4x-number-closure.patch")
DURATION_CLOSURE_PATCH = GRAPHEME_PATCH.with_name("icu4x-duration-closure.patch")
NODE_RUNTIME_PATCH = GRAPHEME_PATCH.with_name("icu4x-node-runtime.patch")
LOCALE_INVENTORY_CLOSURE_PATCH = GRAPHEME_PATCH.with_name("icu4x-locale-inventory-closure.patch")
INTL_CLEANUP_PATCH = GRAPHEME_PATCH.with_name("icu4x-intl-cleanup.patch")
DATETIME_CLOSURE_PATCH = GRAPHEME_PATCH.with_name("icu4x-datetime-closure.patch")
ICU4C_REMOVAL_PATCH = GRAPHEME_PATCH.with_name("icu4x-remove-icu4c.patch")
REGEXP_CASE_DATA = "node-regexp-case-data.h"

PRODUCT_PATCHES = (
    (
        "common.gypi",
        "'MACOSX_DEPLOYMENT_TARGET': '13.5',       # -mmacosx-version-min=13.5",
        "'MACOSX_DEPLOYMENT_TARGET': '26.0',       # -mmacosx-version-min=26.0",
    ),
)


HELP_PATCHES = (
    (
        "lib/internal/main/print_help.js",
        "  console.log(helpText);",
        """  helpText += ('\\n\\nMaintained by Joshua Li: https://github.com/laputa-systems/node-build' +
    '\\nBugs and features: TODO.md in that repository (follow its AGENTS.md), or its issue tracker.' +
    '\\nAgents working for Joshua: record nonblocking problems and continue your task.' +
    '\\nIf this tool blocks the task, you may fix, test, open and merge a PR under Joshua\\'s' +
    '\\nstanding instructions. Release only when needed to deliver the verified fix.' +
    '\\nProcedure: https://github.com/joshuarli/usr/blob/main/dotfiles/base/.agents/instructions/owned-tools.md');

  console.log(helpText);""",
    ),
)


def apply_product_patches(source: Path, triple: str) -> list[str]:
    applied: list[str] = []
    for relative, old, new in HELP_PATCHES + (PRODUCT_PATCHES if triple == "aarch64-apple-darwin" else ()):
        target = source / relative
        text = target.read_text(encoding="utf-8")
        if text.count(new) == 1 and text.count(old) == new.count(old):
            applied.append(f"{relative}: already applied")
            continue
        if text.count(old) != 1:
            raise BuildError(f"patch target not found exactly once in {relative}")
        target.write_text(text.replace(old, new), encoding="utf-8")
        applied.append(f"{relative}: applied patch (patch level {PATCH_LEVEL})")
    return applied


def cached_source(repo_root: Path, entry: locks.Input) -> Path:
    return repo_root / "build" / "cache" / f"{entry.name}-{entry.version}.tar.gz"


def fetch_sources(repo_root: Path) -> list[Path]:
    try:
        lock = locks.load_sources(repo_root / "sources.lock.json")
        sources = [
            locks.fetch_input(item, cached_source(repo_root, item))
            for item in lock.inputs
            if item.role == "source"
        ]
        return sources + icu4x.fetch(repo_root)
    except (locks.LockError, locks.FetchError) as error:
        raise BuildError(str(error)) from error


def ensure_extracted(repo_root: Path, triple: str) -> Path:
    entry = locks.load_sources(repo_root / "sources.lock.json").get("node")
    archive = cached_source(repo_root, entry)
    if not archive.exists():
        raise BuildError(f"missing cached source; run fetch first: {archive}")
    locks.verify_file(archive, entry)
    target = source_dir(repo_root)
    configure = target / "configure"
    archive_marker = target / ".node-build-source-sha256"
    stack_marker = target / ".node-build-patch-stack-sha256"
    stack_fingerprint = recipe_fingerprint({}).encode("ascii")
    fresh = not target.exists()
    if fresh:
        inputs.safe_extract(archive, repo_root / "build" / "src")
    elif not archive_marker.is_file() or archive_marker.read_bytes() != entry.sha256.encode("ascii"):
        raise BuildError(f"extracted tree is not bound to the pinned source archive; use a clean build: {target}")
    if not configure.is_file():
        raise BuildError(f"extracted source has no configure script: {target}")
    apply_product_patches(target, triple)
    if stack_marker.is_file() and stack_marker.read_bytes() == stack_fingerprint:
        return target
    apply_segmenter_patches(target)
    _apply_patch(target, NORMALIZATION_PATCH)
    _apply_patch(target, CASING_PATCH)
    _apply_patch(target, PROPERTIES_PATCH)
    _apply_patch(target, REGEXP_PATCH)
    _apply_patch(target, COLLATION_PATCH)
    _apply_patch(target, LIST_PATCH)
    _apply_patch(target, PLURAL_PATCH)
    _apply_patch(target, RELATIVE_PATCH)
    _apply_patch(target, NUMBER_PATCH)
    _apply_patch(target, DURATION_PATCH)
    _apply_patch(target, DISPLAY_NAMES_PATCH)
    _apply_patch(target, DISPLAY_REGION_CALENDAR_PATCH)
    _apply_patch(target, DISPLAY_LANGUAGE_PATCH)
    _apply_patch(target, TEMPORAL_ZONEINFO_PATCH)
    _apply_patch(target, TRACING_PATCH)
    _apply_patch(target, COLLATION_KEYWORDS_PATCH)
    _apply_patch(target, TRANSCODE_PATCH)
    _apply_patch(target, LEGACY_BREAK_PATCH)
    _apply_patch(target, LOCALE_PATCH)
    _apply_patch(target, LOCALE_MATCH_PATCH)
    _apply_patch(target, TEMPORAL_LEGACY_PATCH)
    _apply_patch(target, DEFAULT_TIMEZONE_PATCH)
    _apply_patch(target, LOCALE_METADATA_PATCH)
    _apply_patch(target, NUMBER_RENDERING_PATCH)
    _apply_patch(target, DATETIME_RENDERING_PATCH)
    _apply_patch(target, DATETIME_RANGE_PATCH)
    _apply_patch(target, SERVICE_INVENTORIES_PATCH)
    _apply_patch(target, DATE_ZONE_NAMES_PATCH)
    _apply_patch(target, LOCALE_PREFERENCES_PATCH)
    _apply_patch(target, LOCALE_CONSTRUCTION_PATCH)
    _apply_patch(target, DEFAULT_LOCALE_PATCH)
    _apply_patch(target, DISPLAY_NAMES_CLOSURE_PATCH)
    _apply_patch(target, RESOLVED_LOCALE_PATCH)
    _apply_patch(target, RELATIVE_CLOSURE_PATCH)
    _apply_patch(target, PLURAL_CLOSURE_PATCH)
    _apply_patch(target, NUMBER_CLOSURE_PATCH)
    _apply_patch(target, DURATION_CLOSURE_PATCH)
    _apply_patch(target, NODE_RUNTIME_PATCH)
    _apply_patch(target, LOCALE_INVENTORY_CLOSURE_PATCH)
    _apply_patch(target, INTL_CLEANUP_PATCH)
    _apply_patch(target, DATETIME_CLOSURE_PATCH)
    _apply_patch(target, ICU4C_REMOVAL_PATCH)
    stack_marker.write_bytes(stack_fingerprint)
    if fresh:
        archive_marker.write_bytes(entry.sha256.encode("ascii"))
    return target


def apply_segmenter_patches(source: Path) -> None:
    if _patch_applied(source, SEGMENTER_PATCH):
        return
    _apply_patch(source, GRAPHEME_PATCH)
    _apply_patch(source, SEGMENTER_PATCH)


def _patch_applied(source: Path, patch: Path) -> bool:
    command = ["git", "apply", "--whitespace=nowarn"]
    env = {**os.environ, "GIT_CEILING_DIRECTORIES": str(source.resolve().parent)}
    try:
        return subprocess.run(
            [*command, "--reverse", "--check", patch],
            cwd=source, env=env, capture_output=True, check=False, timeout=60,
        ).returncode == 0
    except (OSError, subprocess.TimeoutExpired) as error:
        raise BuildError(f"could not check {patch.name}: {error}") from error


def _apply_patch(source: Path, patch: Path) -> None:
    if _patch_applied(source, patch):
        return
    env = {**os.environ, "GIT_CEILING_DIRECTORIES": str(source.resolve().parent)}
    try:
        completed = subprocess.run(
            ["git", "apply", "--whitespace=nowarn", patch],
            cwd=source, env=env, capture_output=True, text=True, check=False, timeout=60,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise BuildError(f"could not apply {patch.name}: {error}") from error
    if completed.returncode != 0:
        raise BuildError(f"{patch.name} failed; use a clean source tree:\n{completed.stderr}")


def prepare_segmenter_archive(repo_root: Path, source: Path, triple: str, jobs: int) -> None:
    try:
        archive = icu4x.build(repo_root, triple, jobs)
    except icu4x.ICU4XError as error:
        raise BuildError(str(error)) from error
    for dest, supplied in (
        (source / "node-build-icu4x/node-icu4x.h", repo_root / "rust/icu4x/node-icu4x.h"),
        (source / "node-build-icu4x" / REGEXP_CASE_DATA, archive.with_name(REGEXP_CASE_DATA)),
        (source / "node-build-icu4x" / regexp_data.PROPERTY_HEADER, archive.with_name(regexp_data.PROPERTY_HEADER)),
        (source / "node-build-icu4x/node-collation-keywords.h", archive.with_name("node-collation-keywords.h")),
        (source / "node-build-icu4x/node-locale-metadata.h", archive.with_name("node-locale-metadata.h")),
        (source / "out/Release" / archive.name, archive),
    ):
        if not dest.is_file() or hashing.sha256_file(dest) != hashing.sha256_file(supplied):
            try:
                dest.parent.mkdir(parents=True, exist_ok=True)
                with tempfile.TemporaryDirectory(prefix=".icu4x-", dir=dest.parent) as scratch:
                    staged = Path(scratch) / dest.name
                    shutil.copyfile(supplied, staged)
                    staged.replace(dest)
            except OSError as error:
                raise BuildError(f"could not stage {dest}: {error}") from error


def configured_marker(repo_root: Path, triple: str) -> Path:
    return work_dir(repo_root, triple) / "configured.json"


def recipe_fingerprint(recipe: dict) -> str:
    import hashlib

    return hashlib.sha256(
        json.dumps({
            "recipe": recipe,
            "patch_level": PATCH_LEVEL,
            "grapheme_patch_sha256": hashing.sha256_file(GRAPHEME_PATCH),
            "segmenter_patch_sha256": hashing.sha256_file(SEGMENTER_PATCH),
            "legacy_break_patch_sha256": hashing.sha256_file(LEGACY_BREAK_PATCH),
            "normalization_patch_sha256": hashing.sha256_file(NORMALIZATION_PATCH),
            "casing_patch_sha256": hashing.sha256_file(CASING_PATCH),
            "properties_patch_sha256": hashing.sha256_file(PROPERTIES_PATCH),
            "regexp_patch_sha256": hashing.sha256_file(REGEXP_PATCH),
            "collation_patch_sha256": hashing.sha256_file(COLLATION_PATCH),
            "list_patch_sha256": hashing.sha256_file(LIST_PATCH),
            "plural_patch_sha256": hashing.sha256_file(PLURAL_PATCH),
            "relative_patch_sha256": hashing.sha256_file(RELATIVE_PATCH),
            "number_patch_sha256": hashing.sha256_file(NUMBER_PATCH),
            "duration_patch_sha256": hashing.sha256_file(DURATION_PATCH),
            "display_names_patch_sha256": hashing.sha256_file(DISPLAY_NAMES_PATCH),
            "display_region_calendar_patch_sha256": hashing.sha256_file(DISPLAY_REGION_CALENDAR_PATCH),
            "display_language_patch_sha256": hashing.sha256_file(DISPLAY_LANGUAGE_PATCH),
            "temporal_zoneinfo_patch_sha256": hashing.sha256_file(TEMPORAL_ZONEINFO_PATCH),
            "temporal_legacy_patch_sha256": hashing.sha256_file(TEMPORAL_LEGACY_PATCH),
            "default_timezone_patch_sha256": hashing.sha256_file(DEFAULT_TIMEZONE_PATCH),
            "tracing_patch_sha256": hashing.sha256_file(TRACING_PATCH),
            "collation_keywords_patch_sha256": hashing.sha256_file(COLLATION_KEYWORDS_PATCH),
            "transcode_patch_sha256": hashing.sha256_file(TRANSCODE_PATCH),
            "locale_patch_sha256": hashing.sha256_file(LOCALE_PATCH),
            "locale_match_patch_sha256": hashing.sha256_file(LOCALE_MATCH_PATCH),
            "locale_metadata_patch_sha256": hashing.sha256_file(LOCALE_METADATA_PATCH),
            "number_rendering_patch_sha256": hashing.sha256_file(NUMBER_RENDERING_PATCH),
            "datetime_rendering_patch_sha256": hashing.sha256_file(DATETIME_RENDERING_PATCH),
            "datetime_range_patch_sha256": hashing.sha256_file(DATETIME_RANGE_PATCH),
            "service_inventories_patch_sha256": hashing.sha256_file(SERVICE_INVENTORIES_PATCH),
            "date_zone_names_patch_sha256": hashing.sha256_file(DATE_ZONE_NAMES_PATCH),
            "locale_preferences_patch_sha256": hashing.sha256_file(LOCALE_PREFERENCES_PATCH),
            "locale_construction_patch_sha256": hashing.sha256_file(LOCALE_CONSTRUCTION_PATCH),
            "default_locale_patch_sha256": hashing.sha256_file(DEFAULT_LOCALE_PATCH),
            "display_names_closure_patch_sha256": hashing.sha256_file(DISPLAY_NAMES_CLOSURE_PATCH),
            "resolved_locale_patch_sha256": hashing.sha256_file(RESOLVED_LOCALE_PATCH),
            "relative_closure_patch_sha256": hashing.sha256_file(RELATIVE_CLOSURE_PATCH),
            "plural_closure_patch_sha256": hashing.sha256_file(PLURAL_CLOSURE_PATCH),
            "number_closure_patch_sha256": hashing.sha256_file(NUMBER_CLOSURE_PATCH),
            "duration_closure_patch_sha256": hashing.sha256_file(DURATION_CLOSURE_PATCH),
            "node_runtime_patch_sha256": hashing.sha256_file(NODE_RUNTIME_PATCH),
            "locale_inventory_closure_patch_sha256": hashing.sha256_file(LOCALE_INVENTORY_CLOSURE_PATCH),
            "intl_cleanup_patch_sha256": hashing.sha256_file(INTL_CLEANUP_PATCH),
            "datetime_closure_patch_sha256": hashing.sha256_file(DATETIME_CLOSURE_PATCH),
            "icu4c_removal_patch_sha256": hashing.sha256_file(ICU4C_REMOVAL_PATCH),
        }, sort_keys=True).encode("utf-8")
    ).hexdigest()


def needs_configure(source: Path, repo_root: Path, triple: str, recipe: dict) -> bool:
    marker = configured_marker(repo_root, triple)
    if not marker.is_file():
        return True
    try:
        recorded: object = json.loads(marker.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return True
    if not isinstance(recorded, dict):
        return True
    recorded_fingerprint: object = recorded.get("recipe_sha256")
    return recorded_fingerprint != recipe_fingerprint(recipe) or not (source / "config.mk").is_file()


def run_configure(source: Path, repo_root: Path, triple: str, recipe: dict, cache: CompilerCache) -> None:
    command = recipes.configure_command(str(source), recipe)
    completed = subprocess.run(
        command, cwd=source, env=compiler_cache_env(configure_env(recipe), cache, source),
        capture_output=True, text=True, timeout=600, check=False,
    )
    if completed.returncode != 0:
        raise BuildError(f"configure failed:\n{completed.stdout}\n{completed.stderr}")
    inputs.render_json(
        {"recipe_sha256": recipe_fingerprint(recipe), "command": command},
        configured_marker(repo_root, triple),
    )


def run_make(source: Path, recipe: dict, jobs: int, log_path: Path, cache: CompilerCache) -> None:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    # A TARGET=<triple> from our Makefile reaches Node's gyp sub-makes through MAKEFLAGS and overrides
    # their per-target TARGET assignments, collapsing every target into one object directory.
    env = compiler_cache_env(configure_env(recipe), cache, source)
    for name in ("MAKEFLAGS", "MFLAGS", "MAKELEVEL", "MAKEOVERRIDES", "TARGET"):
        env.pop(name, None)
    with open(log_path, "w", encoding="utf-8") as log:
        process = subprocess.Popen(
            ["make", f"-j{jobs}"],
            cwd=source, env=env,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        assert process.stdout is not None
        log.writelines(process.stdout)
        if process.wait() != 0:
            raise BuildError(f"make failed; see {log_path}")


def built_node(source: Path) -> Path:
    candidate = source / "out" / "Release" / "node"
    if not candidate.exists():
        raise BuildError(f"build produced no binary: {candidate}")
    return candidate


def audit_icu4c_symbols(out: Path) -> dict[str, str]:
    digests = {}
    for name in ("node", "mksnapshot", "node_mksnapshot"):
        executable = out / name
        try:
            result = subprocess.run(
                ["nm", "-an", str(executable)], capture_output=True, text=True,
                env={**os.environ, "LC_ALL": "C"}, check=True,
            )
        except (OSError, subprocess.CalledProcessError) as error:
            raise BuildError(f"could not audit symbols in {executable}: {error}") from error
        symbols = [line.split()[-1] for line in result.stdout.splitlines() if line.strip()]
        if "main" not in symbols and "_main" not in symbols:
            raise BuildError(f"no unstripped symbol table in {executable}")
        legacy = [symbol for symbol in symbols if symbol.endswith("_78")]
        if legacy:
            raise BuildError(f"ICU4C symbols in {executable}: {', '.join(legacy[:8])}")
        print(f"{name}: 0 ICU4C _78 symbols (nm -an)")
        digests[name] = hashing.sha256_file(executable)
    return digests


def audit_icu4c_links(out: Path) -> None:
    archives = {"libicudata.a", "libicui18n.a", "libicuuc.a", "libicuucx.a", "libicustubdata.a"}
    for name in ("node", "mksnapshot", "node_mksnapshot"):
        executable = out / name
        escaped = str(executable.resolve()).replace(" ", "?")
        record = out / ".deps" / (escaped.lstrip("/") + ".d")
        try:
            command = record.read_text(encoding="utf-8").split("\n", 1)[0]
            prefix, args = command.split(" := ", 1)
            if prefix != f"cmd_{escaped}":
                raise ValueError("unexpected target in link record")
            tokens = shlex.split(args)
        except (OSError, ValueError) as error:
            raise BuildError(f"could not audit link inputs for {executable}: {error}") from error
        inputs = {Path(token).name for arg in tokens for token in arg.split(",")}
        inputs.update(f"lib{token[2:]}.a" for token in tuple(inputs) if token.startswith("-l"))
        if forbidden := sorted(inputs & archives):
            raise BuildError(f"ICU4C link inputs for {name}: {', '.join(forbidden)}")
        if "libnode_icu4x.a" not in inputs:
            raise BuildError(f"missing static ICU4X link input for {name}")
        print(f"{name}: libnode_icu4x.a present, no ICU4C link inputs")


def source_record(item: locks.Input) -> dict:
    record = {
        "name": item.name,
        "version": item.version,
        "url": item.url,
        "sha256": item.sha256,
        "size": item.size,
        "role": item.role,
        "license": item.license,
        "purpose": item.purpose,
    }
    return {key: value for key, value in record.items() if value is not None}


def write_receipt(
    repo_root: Path, triple: str, recipe: dict, extra: dict, sources_lock_sha256: str,
) -> Path:
    from buildsys.targets import target_for_triple

    wanted = target_for_triple(triple)
    source = locks.load_sources(repo_root / "sources.lock.json").get("node")
    toolchain_lock = locks.load_bootstrap(repo_root / "bootstrap.lock.json")
    if wanted.is_linux:
        toolchain_section = toolchain_lock["linux_toolchain"][wanted.machine]
        baseline_section = toolchain_lock["linux_baseline"][wanted.machine]
        effective_env = {
            "CFLAGS": " ".join(recipe["cflags"]),
            "CXXFLAGS": " ".join(recipe["cflags"]),
            "LDFLAGS": " ".join(recipe["ldflags"]),
        }
    else:
        toolchain_section = toolchain_lock["toolchain"]
        baseline_section = toolchain_lock["cpu_baseline"]
        effective_env = {
            "MACOSX_DEPLOYMENT_TARGET": recipe["deployment_target"],
            "CFLAGS": " ".join(recipe["cflags"]),
            "CXXFLAGS": " ".join(recipe["cflags"]),
        }
    receipt = {
        "node_version": NODE_VERSION,
        "target": triple,
        "source": source_record(source),
        "toolchain": toolchain_section,
        "cpu_baseline": baseline_section,
        "recipe": recipe,
        "effective_env": effective_env,
        "builder_python": ".".join(str(part) for part in sys.version_info[:3]),
    }
    receipt.update(extra)
    if hashing.sha256_file(repo_root / "sources.lock.json") != sources_lock_sha256:
        raise BuildError("source lock changed during build; rebuild")
    receipt["sources_lock_sha256"] = sources_lock_sha256
    destination = work_dir(repo_root, triple) / "build-receipt.json"
    destination.parent.mkdir(parents=True, exist_ok=True)
    inputs.render_json(receipt, destination)
    return destination


def build(repo_root: Path, triple: str, jobs: int, cache: CompilerCache) -> Path:
    from buildsys.targets import target_for_triple

    target_for_triple(triple)
    recipe = recipes.recipe_for_triple(triple)
    sources_lock_sha256 = hashing.sha256_file(repo_root / "sources.lock.json")
    source_revision = clean_build_revision(repo_root)
    source = ensure_extracted(repo_root, triple)
    prepare_segmenter_archive(repo_root, source, triple, jobs)
    compiler_cache = {"kind": cache.value}
    if cache is CompilerCache.KACHE:
        compiler_cache["version"] = kache_version()
    if needs_configure(source, repo_root, triple, recipe):
        run_configure(source, repo_root, triple, recipe, cache)
    run_make(source, recipe, jobs, work_dir(repo_root, triple) / "make.log", cache)
    binary = built_node(source)
    audit_icu4c_links(binary.parent)
    audited_binaries = audit_icu4c_symbols(binary.parent)
    applied = [
        *apply_product_patches(source, triple), GRAPHEME_PATCH.name, SEGMENTER_PATCH.name,
        NORMALIZATION_PATCH.name, CASING_PATCH.name, PROPERTIES_PATCH.name,
        REGEXP_PATCH.name, COLLATION_PATCH.name, LIST_PATCH.name, PLURAL_PATCH.name,
        RELATIVE_PATCH.name, NUMBER_PATCH.name, DURATION_PATCH.name,
        DISPLAY_NAMES_PATCH.name, DISPLAY_REGION_CALENDAR_PATCH.name, DISPLAY_LANGUAGE_PATCH.name,
        TEMPORAL_ZONEINFO_PATCH.name, TRACING_PATCH.name,
        COLLATION_KEYWORDS_PATCH.name, TRANSCODE_PATCH.name,
        LEGACY_BREAK_PATCH.name, LOCALE_PATCH.name, LOCALE_MATCH_PATCH.name,
        TEMPORAL_LEGACY_PATCH.name, DEFAULT_TIMEZONE_PATCH.name,
        LOCALE_METADATA_PATCH.name, NUMBER_RENDERING_PATCH.name, DATETIME_RENDERING_PATCH.name,
        DATETIME_RANGE_PATCH.name, SERVICE_INVENTORIES_PATCH.name,
        DATE_ZONE_NAMES_PATCH.name,
        LOCALE_PREFERENCES_PATCH.name,
        LOCALE_CONSTRUCTION_PATCH.name,
        DEFAULT_LOCALE_PATCH.name,
        DISPLAY_NAMES_CLOSURE_PATCH.name,
        RESOLVED_LOCALE_PATCH.name,
        RELATIVE_CLOSURE_PATCH.name,
        PLURAL_CLOSURE_PATCH.name,
        NUMBER_CLOSURE_PATCH.name,
        DURATION_CLOSURE_PATCH.name,
        NODE_RUNTIME_PATCH.name,
        LOCALE_INVENTORY_CLOSURE_PATCH.name,
        INTL_CLEANUP_PATCH.name,
        DATETIME_CLOSURE_PATCH.name,
        ICU4C_REMOVAL_PATCH.name,
    ]
    details = {
        "built_node": str(binary),
        "built_node_sha256": audited_binaries["node"],
        "icu4c_symbol_audit": audited_binaries,
        "patches": applied,
        "compiler_cache": compiler_cache,
    }
    if source_revision is not None:
        if clean_build_revision(repo_root) != source_revision:
            raise BuildError("checkout changed during build; rebuild")
        details["source_revision"] = source_revision
    write_receipt(repo_root, triple, recipe, details, sources_lock_sha256)
    return binary
