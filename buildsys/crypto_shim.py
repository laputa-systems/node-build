from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tomllib
from dataclasses import dataclass
from pathlib import Path

from buildlib import hashing, locks

from buildsys import recipes, rustls
from buildsys.bootstrap import DoctorFinding
from buildsys.rustls import TOOLCHAIN


class CryptoShimError(Exception):
    pass


LIBRARY = "graviola_node_shim"
CRATE_ROLE = "crate"
CRATE_DIR = Path("rust")
HEADER = CRATE_DIR / "include" / "graviola_shim.h"
NODE_HEADER = Path("deps/ncrypto/graviola_shim.h")
NODE_PATCH = Path("patches/node/0001-graviola-crypto-divert.patch")
LINK_STAMP = ".graviola-shim.sha256"
LOCKED_CRATES = frozenset({"graviola", "hkdf", "pbkdf2", "scrypt", "sha2"})
REQUIRED_CRATES = LOCKED_CRATES | {"rustls-ffi", "rustls-graviola"}
ALLOWED_LICENSES = frozenset({
    "MIT OR Apache-2.0", "Apache-2.0 OR MIT", "MIT", "Apache-2.0 OR ISC OR MIT-0",
    "Apache-2.0 OR MIT OR Zlib", "Unlicense OR MIT", "Apache-2.0 OR ISC OR MIT",
    "ISC", "Unlicense/MIT", "MIT OR Apache-2.0 OR LGPL-2.1-or-later",
    "Apache-2.0 AND ISC", "BSD-3-Clause", "(MIT OR Apache-2.0) AND Unicode-3.0",
    "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT", "CDLA-Permissive-2.0",
})
FORBIDDEN_CRATES = frozenset({
    "aws-lc-rs",
    "aws-lc-sys",
    "boring",
    "boring-sys",
    "native-tls",
    "openssl",
    "openssl-sys",
    "ring",
})
FORBIDDEN_SYMBOL_PREFIXES = ("SSL_", "OPENSSL_", "EVP_", "CRYPTO_", "RAND_", "ERR_")
EXPORT_PREFIX = "gshim_"
UNDEFINED_SYMBOL_KINDS = frozenset("Uwv")
MACH_O_ARCHS = {"aarch64-apple-darwin": "arm64"}
TOOL_TIMEOUT = 1200


def links_shim(triple: str) -> bool:
    return recipes.recipe_for_triple(triple).get("crypto_shim") is True


def work_dir(repo_root: Path) -> Path:
    return repo_root / "build" / "crypto-shim"


def vendor_dir(repo_root: Path) -> Path:
    return work_dir(repo_root) / "vendor"


def leak_prefixes(repo_root: Path) -> list[bytes]:
    return [str(work_dir(repo_root)).encode(), str(repo_root / CRATE_DIR).encode(),
            str(rustls.work_dir(repo_root)).encode()]


def _run(command: list[str], cwd: Path, env: dict[str, str], label: str) -> str:
    try:
        completed = subprocess.run(
            command, cwd=cwd, env=env, capture_output=True, text=True,
            timeout=TOOL_TIMEOUT, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise CryptoShimError(f"{label} failed to run: {error}") from error
    if completed.returncode != 0:
        raise CryptoShimError(f"{label} failed:\n{completed.stdout}\n{completed.stderr}")
    return completed.stdout


def _cargo_env(repo_root: Path) -> dict[str, str]:
    work = work_dir(repo_root)
    cargo_home = work / "cargo-home"
    cargo_home.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    for name in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_RUSTFLAGS", "RUSTC_WRAPPER",
                 "CARGO_BUILD_RUSTC_WRAPPER", "CARGO_BUILD_TARGET"):
        env.pop(name, None)
    env["RUSTUP_TOOLCHAIN"] = TOOLCHAIN
    env["CARGO_HOME"] = str(cargo_home)
    env["CARGO_TARGET_DIR"] = str(work / "target")
    return env


def cargo_lock_packages(text: str) -> list[dict]:
    try:
        packages = tomllib.loads(text).get("package")
    except tomllib.TOMLDecodeError as error:
        raise CryptoShimError(f"unreadable Cargo.lock: {error}") from error
    if not isinstance(packages, list):
        raise CryptoShimError("Cargo.lock has no packages")
    return packages


def registry_checksums(packages: list[dict]) -> dict[str, str]:
    checksums = {}
    for package in packages:
        name, version = package.get("name"), package.get("version")
        if not isinstance(name, str) or not isinstance(version, str):
            raise CryptoShimError("Cargo.lock package without a name and version")
        if "source" not in package:
            continue
        if package.get("source") != "registry+https://github.com/rust-lang/crates.io-index":
            raise CryptoShimError(f"crate {name} is not from crates.io")
        checksum = package.get("checksum")
        if not isinstance(checksum, str) or not re.fullmatch(r"[0-9a-f]{64}", checksum):
            raise CryptoShimError(f"crate {name} has no checksum")
        checksums[f"{name}-{version}"] = checksum
    return checksums


def check_locks(sources: locks.SourcesLock, cargo_lock_text: str) -> list[locks.Input]:
    entries = [item for item in sources.inputs if item.role == CRATE_ROLE]
    checksums = registry_checksums(cargo_lock_packages(cargo_lock_text))
    names = {item.name.removeprefix("crate-") for item in entries}
    if names != set(checksums):
        raise CryptoShimError("sources.lock.json crate entries differ from Cargo.lock")
    for item in entries:
        key = item.name.removeprefix("crate-")
        name = key.removesuffix(f"-{item.version}")
        if checksums.get(key) != item.sha256:
            raise CryptoShimError(f"Cargo.lock does not pin {key} at sources.lock.json sha256")
        if item.url != f"https://static.crates.io/crates/{name}/{key}.crate":
            raise CryptoShimError(f"sources.lock.json {item.name} url is not its crates.io archive")
        if item.license not in ALLOWED_LICENSES:
            raise CryptoShimError(f"crate {key} has an unapproved license: {item.license}")
    return entries


def check_vendor(vendor: Path, cargo_lock_text: str) -> None:
    expected = registry_checksums(cargo_lock_packages(cargo_lock_text))
    present = sorted(path.name for path in vendor.iterdir() if path.is_dir()) if vendor.is_dir() else []
    if present != sorted(expected):
        raise CryptoShimError(f"vendored crates {present} != Cargo.lock {sorted(expected)}; run fetch")
    for name, checksum in expected.items():
        record_path = vendor / name / ".cargo-checksum.json"
        try:
            record = json.loads(record_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            raise CryptoShimError(f"vendored {name} has no checksum record: {error}") from error
        if record.get("package") != checksum:
            raise CryptoShimError(f"vendored {name} does not match its Cargo.lock checksum")


def check_licenses(vendor: Path, entries: list[locks.Input]) -> None:
    for item in entries:
        key = item.name.removeprefix("crate-")
        try:
            manifest = tomllib.loads((vendor / key / "Cargo.toml").read_text(encoding="utf-8"))
            license_text = manifest["package"]["license"]
        except (OSError, KeyError, tomllib.TOMLDecodeError) as error:
            raise CryptoShimError(f"cannot read license for {key}: {error}") from error
        if license_text != item.license:
            raise CryptoShimError(f"license for {key} differs from sources.lock.json")


def check_closure_text(tree_output: str) -> None:
    packages = set()
    for line in tree_output.splitlines():
        tokens = line.split()
        for index, token in enumerate(tokens):
            if len(token) > 1 and token[0] == "v" and token[1].isdigit() and index > 0:
                packages.add(tokens[index - 1].rstrip(","))
    missing = REQUIRED_CRATES - packages
    present = FORBIDDEN_CRATES & packages
    if missing or present:
        raise CryptoShimError(
            f"dependency closure violated: missing {sorted(missing)}, forbidden {sorted(present)}"
        )


def header_functions(header_text: str) -> set[str]:
    header_text = re.sub(r"/\*.*?\*/", "", header_text, flags=re.DOTALL)
    return set(re.findall(r"\b((?:gshim|rustls)_[a-z0-9_]+)\s*\(", header_text))


def check_mach_o_symbols_text(nm_output: str, header_text: str) -> None:
    exported: set[str] = set()
    forbidden: set[str] = set()
    for line in nm_output.splitlines():
        parts = line.split()
        if len(parts) < 2 or len(parts[-2]) != 1:
            continue
        kind, name = parts[-2], parts[-1].removeprefix("_")
        if name.startswith(FORBIDDEN_SYMBOL_PREFIXES):
            forbidden.add(name)
        if kind not in UNDEFINED_SYMBOL_KINDS:
            exported.add(name if kind == "T" else f"{name} ({kind})")
    if forbidden:
        raise CryptoShimError(f"shim archive references OpenSSL symbols: {sorted(forbidden)[:8]}")
    declared = header_functions(header_text)
    if exported != declared:
        raise CryptoShimError(
            f"shim global definitions differ from {HEADER}: "
            f"undeclared {sorted(exported - declared)[:8]}, missing {sorted(declared - exported)}"
        )


def _llvm_tool(env: dict[str, str], name: str) -> Path:
    sysroot = _run(["rustc", "--print", "sysroot"], Path.cwd(), env, "rustc --print sysroot").strip()
    version = _run(["rustc", "-vV"], Path.cwd(), env, "rustc -vV")
    host = next((line.split(":", 1)[1].strip() for line in version.splitlines() if line.startswith("host:")), None)
    if host is None:
        raise CryptoShimError("rustc -vV reported no host triple")
    tool = Path(sysroot) / "lib" / "rustlib" / host / "bin" / name
    if not tool.is_file():
        raise CryptoShimError(f"pinned toolchain has no {name} (install llvm-tools for {TOOLCHAIN}): {tool}")
    return tool


def toolchain_finding(toolchain: str = TOOLCHAIN) -> DoctorFinding:
    env = dict(os.environ)
    env["RUSTUP_TOOLCHAIN"] = toolchain
    try:
        tools = [_llvm_tool(env, name) for name in ("llvm-nm", "llvm-ar")]
    except CryptoShimError as error:
        detail = " ".join(str(error).split())
        return DoctorFinding("rust", False, f"pinned {toolchain} unusable: {detail[:300]}")
    return DoctorFinding("rust", True, f"{toolchain} with {', '.join(tool.name for tool in tools)}")


def _source_replacement(vendor: Path) -> list[str]:
    return [
        "--config", 'source.crates-io.replace-with="vendored-sources"',
        "--config", f'source.vendored-sources.directory="{vendor}"',
    ]


def fetch(repo_root: Path) -> Path:
    crate = repo_root / CRATE_DIR
    try:
        rustls.prepare_source(repo_root, rustls.fetch_source(repo_root))
    except rustls.RustlsError as error:
        raise CryptoShimError(str(error)) from error
    cargo_lock_text = (crate / "Cargo.lock").read_text(encoding="utf-8")
    try:
        entries = check_locks(locks.load_sources(repo_root / "sources.lock.json"), cargo_lock_text)
    except locks.LockError as error:
        raise CryptoShimError(str(error)) from error
    vendor = vendor_dir(repo_root)
    staging = vendor.with_name("vendor.partial")
    if staging.exists():
        shutil.rmtree(staging)
    env = _cargo_env(repo_root)
    try:
        _run(["cargo", "vendor", "--locked", "--versioned-dirs", "--manifest-path", str(crate / "Cargo.toml"),
              str(staging)], crate, env, "cargo vendor")
        check_vendor(staging, cargo_lock_text)
        check_licenses(staging, entries)
    except CryptoShimError:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    if vendor.exists():
        shutil.rmtree(vendor)
    staging.rename(vendor)
    return vendor


def build_archive(repo_root: Path, triple: str) -> Path:
    crate = repo_root / CRATE_DIR
    try:
        entry = locks.load_sources(repo_root / "sources.lock.json").get("rustls-ffi-source")
        source = rustls.cached_source(repo_root, entry)
        locks.verify_file(source, entry)
        rustls.prepare_source(repo_root, source)
    except (rustls.RustlsError, locks.LockError, locks.FetchError, OSError) as error:
        raise CryptoShimError(f"rustls source unavailable; run fetch: {error}") from error
    cargo_lock_text = (crate / "Cargo.lock").read_text(encoding="utf-8")
    try:
        entries = check_locks(locks.load_sources(repo_root / "sources.lock.json"), cargo_lock_text)
    except locks.LockError as error:
        raise CryptoShimError(str(error)) from error
    vendor = vendor_dir(repo_root)
    check_vendor(vendor, cargo_lock_text)
    check_licenses(vendor, entries)
    arch = MACH_O_ARCHS.get(triple)
    if arch is None:
        raise CryptoShimError(f"the shim archive is only built for {sorted(MACH_O_ARCHS)}, not {triple}")
    recipe = recipes.recipe_for_triple(triple)
    env = _cargo_env(repo_root)
    env["CARGO_NET_OFFLINE"] = "true"
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join((
        f"--remap-path-prefix={vendor}=/vendor",
        f"--remap-path-prefix={crate}=/rust",
        f"--remap-path-prefix={rustls.work_dir(repo_root)}=/rustls",
    ))
    env["MACOSX_DEPLOYMENT_TARGET"] = recipe["deployment_target"]
    manifest = ["--manifest-path", str(crate / "Cargo.toml")]
    offline = ["--offline", "--frozen", *_source_replacement(vendor)]
    tree = _run(["cargo", "tree", *manifest, *offline, "--target", triple, "--edges", "normal,build"],
                crate, env, "cargo tree")
    check_closure_text(tree)
    _run(["cargo", "build", *manifest, *offline, "--release", "--target", triple],
         crate, env, "cargo build")
    release = work_dir(repo_root) / "target" / triple / "release"
    built = release / f"lib{LIBRARY}.a"
    if not built.is_file():
        raise CryptoShimError(f"cargo build produced no archive: {built}")
    rustls_header = rustls.work_dir(repo_root) / "source" / "rustls-ffi-0.15.7" / "src" / "rustls.h"
    header_text = (repo_root / HEADER).read_text(encoding="utf-8") + rustls_header.read_text(encoding="utf-8")
    raw_symbols = _run([str(_llvm_tool(env, "llvm-nm")), "-g", str(built)], crate, env, "llvm-nm")
    rustls_symbols = {
        parts[-1].removeprefix("_") for line in raw_symbols.splitlines()
        if len(parts := line.split()) >= 2 and parts[-2] == "T"
        and parts[-1].removeprefix("_").startswith("rustls_")
    }
    declared = header_functions(header_text)
    if not rustls_symbols or rustls_symbols - declared:
        raise CryptoShimError(f"rustls exports not declared in rustls.h: {sorted(rustls_symbols - declared)}")
    exports_set = header_functions((repo_root / HEADER).read_text(encoding="utf-8")) | rustls_symbols
    exports = release / f"{LIBRARY}.exports"
    exports.write_text("".join(f"_{name}\n" for name in sorted(exports_set)), encoding="utf-8")
    prelinked = release / f"{LIBRARY}.o"
    # Node's libnode_crates.a links its own Rust std; only the header's functions may stay global.
    # -S drops the debug map, whose N_OSO entries would carry the cargo target path into node.
    _run(["clang", "-r", "-nostdlib", "-arch", arch, "-Wl,-S", f"-Wl,-exported_symbols_list,{exports}",
          str(built), "-o", str(prelinked)], crate, env, "prelink")
    symbols = _run([str(_llvm_tool(env, "llvm-nm")), "-g", str(prelinked)], crate, env, "llvm-nm")
    check_mach_o_symbols_text(symbols, " ".join(f"{name}(" for name in sorted(exports_set)))
    archive = release / f"lib{LIBRARY}-prelinked.a"
    archive.unlink(missing_ok=True)
    _run([str(_llvm_tool(env, "llvm-ar")), "rcsD", "--format=darwin", str(archive), str(prelinked)],
         crate, env, "llvm-ar")
    digest = hashing.sha256_file(archive)
    staged = work_dir(repo_root) / triple / f"lib{LIBRARY}.a"
    staged.parent.mkdir(parents=True, exist_ok=True)
    if not staged.is_file() or hashing.sha256_file(staged) != digest:
        partial = staged.with_name(f"{staged.name}.partial")
        shutil.copyfile(archive, partial)
        os.replace(partial, staged)
    return staged


def invalidate_stale_links(release: Path, archive_sha256: str, symbols: set[str]) -> list[str]:
    stamp = release / LINK_STAMP
    if stamp.is_file() and stamp.read_text(encoding="utf-8").strip() == archive_sha256:
        return []
    needles = [name.encode() for name in sorted(symbols)]
    removed: list[str] = []
    if release.is_dir():
        for path in sorted(release.iterdir()):
            if path.is_symlink() or not path.is_file() or not os.access(path, os.X_OK):
                continue
            data = path.read_bytes()
            if any(needle in data for needle in needles):
                path.unlink()
                removed.append(path.name)
    release.mkdir(parents=True, exist_ok=True)
    stamp.write_text(f"{archive_sha256}\n", encoding="utf-8")
    return removed


@dataclass(frozen=True)
class Hunk:
    old_start: int
    new_start: int
    old_lines: tuple[str, ...]
    new_lines: tuple[str, ...]


@dataclass(frozen=True)
class FilePatch:
    path: str
    hunks: tuple[Hunk, ...]


HUNK_HEADER = re.compile(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def split_lines(text: str) -> list[str]:
    parts = text.split("\n")
    lines = [part + "\n" for part in parts[:-1]]
    if parts[-1]:
        lines.append(parts[-1])
    return lines


def parse_patch(text: str) -> list[FilePatch]:
    lines = split_lines(text)
    files: list[FilePatch] = []
    index = 0
    while index < len(lines):
        if not (lines[index].startswith("--- a/") and index + 1 < len(lines)
                and lines[index + 1].startswith("+++ b/")):
            raise CryptoShimError(f"unexpected patch line {index + 1}: {lines[index].rstrip()}")
        path = lines[index + 1][len("+++ b/"):].rstrip("\n")
        index += 2
        hunks: list[Hunk] = []
        while index < len(lines) and lines[index].startswith("@@"):
            match = HUNK_HEADER.match(lines[index])
            if match is None:
                raise CryptoShimError(f"malformed hunk header at line {index + 1}")
            old_count = int(match.group(2) or 1)
            new_count = int(match.group(4) or 1)
            if old_count == 0 or new_count == 0:
                raise CryptoShimError(f"empty-side hunk at line {index + 1} is unsupported")
            index += 1
            old: list[str] = []
            new: list[str] = []
            while len(old) < old_count or len(new) < new_count:
                if index >= len(lines):
                    raise CryptoShimError(f"truncated hunk in {path}")
                body = lines[index]
                index += 1
                tag, content = body[:1], body[1:]
                if tag == " ":
                    old.append(content)
                    new.append(content)
                elif tag == "-":
                    old.append(content)
                elif tag == "+":
                    new.append(content)
                else:
                    raise CryptoShimError(f"unsupported hunk line {index} in {path}: {body.rstrip()}")
            if len(old) != old_count or len(new) != new_count:
                raise CryptoShimError(f"hunk line counts disagree with header in {path}")
            hunks.append(Hunk(int(match.group(1)), int(match.group(3)), tuple(old), tuple(new)))
        if not hunks:
            raise CryptoShimError(f"patch for {path} has no hunks")
        files.append(FilePatch(path, tuple(hunks)))
    return files


def apply_hunks(lines: list[str], hunks: tuple[Hunk, ...], *, reverse: bool) -> list[str] | None:
    result = list(lines)
    offset = 0
    for hunk in hunks:
        start, before, after = (
            (hunk.new_start, hunk.new_lines, hunk.old_lines) if reverse
            else (hunk.old_start, hunk.old_lines, hunk.new_lines)
        )
        position = start - 1 + offset
        if position < 0 or tuple(result[position:position + len(before)]) != before:
            return None
        result[position:position + len(before)] = after
        offset += len(after) - len(before)
    return result


def apply_patch(source: Path, patch_path: Path) -> str:
    files = parse_patch(patch_path.read_text(encoding="utf-8"))
    pending: dict[Path, str] = {}
    already: list[str] = []
    for file_patch in files:
        target = source / file_patch.path
        if not target.is_file():
            raise CryptoShimError(f"patch target missing: {target}")
        lines = split_lines(target.read_bytes().decode("utf-8"))
        forward = apply_hunks(lines, file_patch.hunks, reverse=False)
        if forward is not None:
            pending[target] = "".join(forward)
        elif apply_hunks(lines, file_patch.hunks, reverse=True) is not None:
            already.append(file_patch.path)
        else:
            raise CryptoShimError(
                f"{patch_path.name} does not apply exactly to {file_patch.path}; use a clean build"
            )
    if pending and already:
        raise CryptoShimError(f"{patch_path.name} is partially applied ({sorted(already)}); use a clean build")
    for target, text in pending.items():
        target.write_bytes(text.encode("utf-8"))
    return f"{NODE_PATCH}: {'applied' if pending else 'already applied'}"


def patch_node(repo_root: Path, source: Path) -> str:
    status = apply_patch(source, repo_root / NODE_PATCH)
    header = (repo_root / HEADER).read_bytes()
    destination = source / NODE_HEADER
    if not destination.is_file() or destination.read_bytes() != header:
        destination.write_bytes(header)
    return status


def prepare(repo_root: Path, source: Path, triple: str) -> dict[str, str]:
    archive = build_archive(repo_root, triple)
    status = patch_node(repo_root, source)
    archive_sha256 = hashing.sha256_file(archive)
    invalidate_stale_links(
        source / "out" / "Release", archive_sha256,
        header_functions((repo_root / HEADER).read_text(encoding="utf-8") +
                         (rustls.work_dir(repo_root) / "source" / "rustls-ffi-0.15.7" / "src" / "rustls.h")
                         .read_text(encoding="utf-8")),
    )
    return {
        "archive": str(archive),
        "archive_sha256": archive_sha256,
        "toolchain": TOOLCHAIN,
        "node_patch": str(NODE_PATCH),
        "node_patch_sha256": hashing.sha256_file(repo_root / NODE_PATCH),
        "node_patch_status": status,
    }
