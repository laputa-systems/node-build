from __future__ import annotations

import enum
import json
import os
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

from buildlib import hashing, locks

from buildsys import bootstrap, icu4x, inputs, recipes, regexp_data, temporal_data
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
ROUNDING_PATCH = GRAPHEME_PATCH.with_name("icu4x-decimal-rounding.patch")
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


ICU_PATCHES = (
    (
        "tools/icu/icu_small.json",
        """    "brkitr": "locales",
    "coll": "locales",
    "curr": "locales",
    "lang": "none",
    "rbnf": "none",
    "region": "none",
    "zone": "locales",
    "converters": "none",
    "stringprep": "locales",
    "translit": "locales",
    "brkfiles": "leavealone",
    "brkdict": "leavealone",
    "confusables": "none",
    "unit": "locales"
  },
  "remove": [
    "cnvalias.icu",
    "postalCodeData.res",
    "genderList.res",""",
        """    "brkitr": "none",
    "coll": "locales",
    "curr": "locales",
    "lang": "none",
    "rbnf": "none",
    "region": "none",
    "zone": "locales",
    "converters": "none",
    "stringprep": "locales",
    "translit": "locales",
    "brkfiles": "none",
    "brkdict": "none",
    "confusables": "none",
    "unit": "locales"
  },
  "remove": [
    "cnvalias.icu",
    "postalCodeData.res",
    "genderList.res",
    "brkitr/root.res",""",
    ),
)


def apply_product_patches(source: Path, triple: str) -> list[str]:
    applied: list[str] = []
    for relative, old, new in HELP_PATCHES + ICU_PATCHES + (PRODUCT_PATCHES if triple == "aarch64-apple-darwin" else ()):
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


def _segmenter_patches() -> tuple[Path, ...]:
    return (GRAPHEME_PATCH, SEGMENTER_PATCH)


def _post_segmenter_patches() -> tuple[Path, ...]:
    return (
        NORMALIZATION_PATCH, CASING_PATCH, PROPERTIES_PATCH, REGEXP_PATCH,
        COLLATION_PATCH, LIST_PATCH, PLURAL_PATCH, RELATIVE_PATCH, NUMBER_PATCH,
        ROUNDING_PATCH, DURATION_PATCH, DISPLAY_NAMES_PATCH,
        DISPLAY_REGION_CALENDAR_PATCH, DISPLAY_LANGUAGE_PATCH,
        TEMPORAL_ZONEINFO_PATCH, TRACING_PATCH, COLLATION_KEYWORDS_PATCH,
        TRANSCODE_PATCH, LEGACY_BREAK_PATCH, LOCALE_PATCH, LOCALE_MATCH_PATCH,
        TEMPORAL_LEGACY_PATCH, DEFAULT_TIMEZONE_PATCH, LOCALE_METADATA_PATCH,
        NUMBER_RENDERING_PATCH, DATETIME_RENDERING_PATCH, DATETIME_RANGE_PATCH,
        SERVICE_INVENTORIES_PATCH,
    )


def _patch_series() -> tuple[Path, ...]:
    return (*_segmenter_patches(), *_post_segmenter_patches())


def _patch_controlled_files(source: Path, patches: tuple[Path, ...]) -> set[str]:
    env = {**os.environ, "GIT_CEILING_DIRECTORIES": str(source.resolve().parent)}
    files = set()
    for patch in patches:
        try:
            completed = subprocess.run(
                ["git", "apply", "--numstat", patch],
                cwd=source, env=env, capture_output=True, text=True, check=False, timeout=60,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise BuildError(f"could not inspect {patch.name}: {error}") from error
        if completed.returncode != 0:
            raise BuildError(f"could not inspect {patch.name}: {completed.stderr}")
        for line in completed.stdout.splitlines():
            fields = line.split("\t")
            if len(fields) < 3:
                continue
            path = fields[-1]
            if " => " in path:
                raise BuildError(f"rename in {patch.name} is unsupported: {path}")
            files.add(path)
    return files


def _extract_archive_files(archive: Path, version: str, files: set[str], output: Path) -> None:
    remaining = set(files)
    prefix = f"node-v{version}/"
    try:
        with tarfile.open(archive, "r:gz") as package:
            for member in package:
                if not member.isreg() or not member.name.startswith(prefix):
                    continue
                relative = member.name[len(prefix):]
                if relative not in remaining:
                    continue
                source = package.extractfile(member)
                if source is None:
                    raise BuildError(f"unreadable source archive member: {member.name}")
                destination = output / relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                with source, destination.open("wb") as target:
                    shutil.copyfileobj(source, target)
                remaining.remove(relative)
                if not remaining:
                    break
    except (OSError, tarfile.TarError) as error:
        raise BuildError(f"could not inspect source archive {archive}: {error}") from error


def _patch_stack_current(
    repo_root: Path, source: Path, triple: str, archive: Path, version: str,
    patches: tuple[Path, ...],
) -> bool:
    product_patches = HELP_PATCHES + ICU_PATCHES + (
        PRODUCT_PATCHES if triple == "aarch64-apple-darwin" else ()
    )
    files = _patch_controlled_files(source, patches)
    files.update(relative for relative, _, _ in product_patches)
    scratch_parent = repo_root / ".work" / "tmp"
    try:
        scratch_parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="patch-stack-", dir=scratch_parent) as scratch_name:
            scratch = Path(scratch_name)
            for relative in files:
                (scratch / relative).parent.mkdir(parents=True, exist_ok=True)
            _extract_archive_files(archive, version, files, scratch)
            apply_product_patches(scratch, triple)
            for patch in patches:
                _apply_patch(scratch, patch)
            for relative in files:
                expected = scratch / relative
                actual = source / relative
                if expected.is_file() != actual.is_file():
                    return False
                if expected.is_file() and expected.read_bytes() != actual.read_bytes():
                    return False
            return True
    except OSError as error:
        raise BuildError(f"could not validate the patch stack: {error}") from error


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
    if not fresh and _patch_stack_current(
        repo_root, target, triple, archive, entry.version, _patch_series(),
    ):
        stack_marker.write_bytes(stack_fingerprint)
        return target
    apply_segmenter_patches(target)
    for patch in _post_segmenter_patches():
        _apply_patch(target, patch)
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
            "rounding_patch_sha256": hashing.sha256_file(ROUNDING_PATCH),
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


def run_make(
    source: Path, recipe: dict, jobs: int, log_path: Path, cache: CompilerCache,
    rust_channel: str | None = None,
) -> None:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    # A TARGET=<triple> from our Makefile reaches Node's gyp sub-makes through MAKEFLAGS and overrides
    # their per-target TARGET assignments, collapsing every target into one object directory.
    env = compiler_cache_env(configure_env(recipe), cache, source)
    if rust_channel is not None:
        env["RUSTUP_TOOLCHAIN"] = rust_channel
    for name in ("MAKEFLAGS", "MFLAGS", "MAKELEVEL", "MAKEOVERRIDES", "TARGET"):
        env.pop(name, None)
    with open(log_path, "w", encoding="utf-8") as log:
        process = subprocess.Popen(
            ["make", f"-j{jobs}"],
            cwd=source, env=env,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        assert process.stdout is not None
        try:
            log.writelines(process.stdout)
        finally:
            process.stdout.close()
        if process.wait() != 0:
            raise BuildError(f"make failed; see {log_path}")


def built_node(source: Path) -> Path:
    candidate = source / "out" / "Release" / "node"
    if not candidate.exists():
        raise BuildError(f"build produced no binary: {candidate}")
    return candidate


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
    try:
        temporal_data.stage(source)
    except (OSError, ValueError) as error:
        raise BuildError(f"could not stage Temporal time-zone data: {error}") from error
    compiler_cache = {"kind": cache.value}
    if cache is CompilerCache.KACHE:
        compiler_cache["version"] = kache_version()
    if needs_configure(source, repo_root, triple, recipe):
        run_configure(source, repo_root, triple, recipe, cache)
    rust_channel = bootstrap.rust_channel(bootstrap.load_bootstrap_lock(repo_root / "bootstrap.lock.json"))
    run_make(
        source, recipe, jobs, work_dir(repo_root, triple) / "make.log", cache,
        rust_channel=rust_channel,
    )
    binary = built_node(source)
    applied = [
        *apply_product_patches(source, triple),
        *(patch.name for patch in _patch_series()),
    ]
    details = {
        "built_node": str(binary),
        "built_node_sha256": hashing.sha256_file(binary),
        "patches": applied,
        "compiler_cache": compiler_cache,
    }
    if source_revision is not None:
        if clean_build_revision(repo_root) != source_revision:
            raise BuildError("checkout changed during build; rebuild")
        details["source_revision"] = source_revision
    write_receipt(repo_root, triple, recipe, details, sources_lock_sha256)
    return binary
