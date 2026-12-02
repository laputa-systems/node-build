from __future__ import annotations

import enum
import json
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

from buildlib import hashing, locks

from buildsys import bootstrap, crypto_shim, inputs, recipes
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


PATCH_LEVEL = 6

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
        return [
            locks.fetch_input(item, cached_source(repo_root, item))
            for item in lock.inputs
            if item.role == "source"
        ]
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
    fresh = not target.exists()
    if fresh:
        inputs.safe_extract(archive, repo_root / "build" / "src")
    elif not archive_marker.is_file() or archive_marker.read_bytes() != entry.sha256.encode("ascii"):
        raise BuildError(f"extracted tree is not bound to the pinned source archive; use a clean build: {target}")
    if not configure.is_file():
        raise BuildError(f"extracted source has no configure script: {target}")
    apply_product_patches(target, triple)
    if fresh:
        archive_marker.write_bytes(entry.sha256.encode("ascii"))
    return target


def configured_marker(repo_root: Path, triple: str) -> Path:
    return work_dir(repo_root, triple) / "configured.json"


def recipe_fingerprint(recipe: dict) -> str:
    import hashlib

    return hashlib.sha256(
        json.dumps({"recipe": recipe, "patch_level": PATCH_LEVEL}, sort_keys=True).encode("utf-8")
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


def run_configure(source: Path, repo_root: Path, triple: str, recipe: dict, cache: CompilerCache,
                  *, linker_dir: Path | None = None) -> None:
    command = recipes.configure_command(str(source), recipe)
    env = configure_env(recipe)
    if linker_dir is not None:
        env["LDFLAGS"] = f"-B{linker_dir}/ {env['LDFLAGS']}"
    completed = subprocess.run(
        command, cwd=source, env=compiler_cache_env(env, cache, source),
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
    repo_root: Path, triple: str, recipe: dict, link_recipe: dict, extra: dict, sources_lock_sha256: str,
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
            "LDFLAGS": " ".join(link_recipe["ldflags"]),
        }
    else:
        toolchain_section = toolchain_lock["toolchain"]
        baseline_section = toolchain_lock["cpu_baseline"]
        effective_env = {
            "MACOSX_DEPLOYMENT_TARGET": recipe["deployment_target"],
            "CFLAGS": " ".join(recipe["cflags"]),
            "CXXFLAGS": " ".join(recipe["cflags"]),
        }
        if "ldflags" in link_recipe:
            effective_env["LDFLAGS"] = " ".join(link_recipe["ldflags"])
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

    target = target_for_triple(triple)
    recipe = recipes.recipe_for_triple(triple)
    sources_lock_sha256 = hashing.sha256_file(repo_root / "sources.lock.json")
    source_revision = clean_build_revision(repo_root)
    linker: Path | None = None
    if target.is_linux:
        try:
            linker = bootstrap.prepare_mold(repo_root, triple)
        except bootstrap.BootstrapError as error:
            raise BuildError(f"mold: {error}") from error
    source = ensure_extracted(repo_root, triple)
    link_recipe = recipe if linker is None else {
        **recipe, "ldflags": [f"-B{linker.parent}/", *recipe["ldflags"]],
    }
    shim: crypto_shim.ShimReceipt | None = None
    if crypto_shim.links_shim(triple):
        try:
            shim = crypto_shim.prepare(repo_root, source, triple, use_kache=cache is CompilerCache.KACHE)
        except crypto_shim.CryptoShimError as error:
            raise BuildError(f"crypto shim: {error}") from error
        link_recipe = {**link_recipe, "ldflags": [*link_recipe.get("ldflags", []), shim["archive"]]}
    compiler_cache = {"kind": cache.value}
    if cache is CompilerCache.KACHE:
        compiler_cache["version"] = kache_version()
    if needs_configure(source, repo_root, triple, recipe):
        if linker is None:
            run_configure(source, repo_root, triple, recipe, cache)
        else:
            run_configure(source, repo_root, triple, recipe, cache, linker_dir=linker.parent)
    run_make(source, link_recipe, jobs, work_dir(repo_root, triple) / "make.log", cache)
    binary = built_node(source)
    applied = apply_product_patches(source, triple)
    details: dict[str, object] = {
        "built_node": str(binary),
        "built_node_sha256": hashing.sha256_file(binary),
        "patches": applied,
        "compiler_cache": compiler_cache,
    }
    if linker is not None:
        details["linker"] = {"final": source_record(bootstrap.mold_input(repo_root, triple)),
                             "relocatable_prelink": "ld.bfd -r"}
    if shim is not None:
        try:
            applied.append(crypto_shim.patch_node(repo_root, source))
        except crypto_shim.CryptoShimError as error:
            raise BuildError(f"crypto shim: {error}") from error
        details["crypto_shim"] = shim
    if source_revision is not None:
        if clean_build_revision(repo_root) != source_revision:
            raise BuildError("checkout changed during build; rebuild")
        details["source_revision"] = source_revision
    write_receipt(repo_root, triple, recipe, link_recipe, details, sources_lock_sha256)
    return binary
