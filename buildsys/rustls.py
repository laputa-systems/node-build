"""rustls-ffi static library for the TLS port (Graviola provider).

Phase 1 of rust-shim/TLS-SCOPE.md: vendor the pinned source, apply the
patches in patches/rustls-ffi in order (Graviola provider, recorded server
certificate verdict), build offline with the pinned toolchain, and enforce
the dependency-closure and symbol gates. The produced archive is consumed by
the Node TLS port; nothing links it yet.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import subprocess
import tarfile
from pathlib import Path

from buildlib import hashing, locks


class RustlsError(Exception):
    pass


TOOLCHAIN = "nightly-2026-11-09"
FEATURES = ("graviola",)
REQUIRED_CRATES = {"rustls-ffi", "rustls-graviola", "graviola"}
FORBIDDEN_CRATES = {
    "ring",
    "aws-lc-rs",
    "aws-lc-sys",
    "openssl",
    "openssl-sys",
    "native-tls",
}
FORBIDDEN_SYMBOL_PREFIXES = ("SSL_", "OPENSSL_")


def work_dir(repo_root: Path) -> Path:
    return repo_root / "build" / "rustls"


def archive_path(repo_root: Path) -> Path:
    return work_dir(repo_root) / "librustls_ffi.a"


def record_path(repo_root: Path) -> Path:
    return work_dir(repo_root) / "record.json"


def patch_dir(repo_root: Path) -> Path:
    return repo_root / "patches" / "rustls-ffi"


def patch_paths(repo_root: Path) -> list[Path]:
    """Patches in application order (numbered file names)."""
    patches = sorted(patch_dir(repo_root).glob("*.patch"))
    if not patches:
        raise RustlsError(f"no rustls-ffi patches in {patch_dir(repo_root)}")
    return patches


def fingerprint(repo_root: Path, entry: locks.Input) -> str:
    digest = hashing.sha256_file
    material = "|".join((
        entry.sha256,
        *(f"{patch.name}:{digest(patch)}" for patch in patch_paths(repo_root)),
        TOOLCHAIN,
        ",".join(FEATURES),
        "1",
    ))
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def cached_source(repo_root: Path, entry: locks.Input) -> Path:
    from buildsys import node as node_driver

    return node_driver.cached_source(repo_root, entry)


def _run(command: list[str], cwd: Path, env: dict[str, str], log_name: str) -> None:
    try:
        completed = subprocess.run(
            command, cwd=cwd, env=env, capture_output=True, text=True, timeout=1200, check=False
        )
    except OSError as error:
        raise RustlsError(f"{log_name} failed to start: {error}") from error
    if completed.returncode != 0:
        raise RustlsError(f"{log_name} failed:\n{completed.stdout}\n{completed.stderr}")


def _cargo_base(work: Path) -> tuple[list[str], dict[str, str]]:
    import os

    cargo_home = work / "cargo-home"
    cargo_home.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["RUSTUP_TOOLCHAIN"] = TOOLCHAIN
    env["CARGO_HOME"] = str(cargo_home)
    env["CARGO_TARGET_DIR"] = str(work / "target")
    return (["cargo"], env)


def fetch_source(repo_root: Path) -> Path:
    entry = locks.load_sources(repo_root / "sources.lock.json").get("rustls-ffi-source")
    if entry is None:
        raise RustlsError("sources.lock.json has no rustls-ffi-source entry")
    try:
        return locks.fetch_input(entry, cached_source(repo_root, entry))
    except locks.FetchError as error:
        raise RustlsError(str(error)) from error


def prepare_source(repo_root: Path, archive: Path) -> Path:
    work = work_dir(repo_root)
    source = work / "source"
    if source.exists():
        shutil.rmtree(source)
    source.mkdir(parents=True)
    try:
        with tarfile.open(archive, "r:gz") as tar:
            tar.extractall(source, filter="data")
    except (OSError, tarfile.TarError) as error:
        raise RustlsError(f"extract failed: {error}") from error
    entries = [path for path in source.iterdir() if path.is_dir()]
    if len(entries) != 1:
        raise RustlsError(f"expected one source directory, found {len(entries)}")
    project = entries[0]
    for patch in patch_paths(repo_root):
        _run(["patch", "--batch", "-p1", "-i", str(patch)],
             project, dict(os.environ), f"patch {patch.name}")
    return project


def vendor(repo_root: Path, project: Path) -> Path:
    work = work_dir(repo_root)
    vendor_dir = work / "vendor"
    if vendor_dir.exists():
        shutil.rmtree(vendor_dir)
    cargo, env = _cargo_base(work)
    _run([*cargo, "vendor", "--locked", str(vendor_dir)], project, env, "cargo vendor")
    config = work / "cargo-config.toml"
    config.write_text(
        'source.crates-io\nreplace-with = "vendored-sources"\n'
        'source.vendored-sources\ndirectory = "vendor"\n',
        encoding="utf-8",
    )
    return vendor_dir


def check_closure(project: Path, env: dict[str, str]) -> None:
    completed = subprocess.run(
        ["cargo", "tree", "--offline", "--frozen", "--no-default-features",
         "--features", ",".join(FEATURES), "--edges", "normal"],
        cwd=project, env=env, capture_output=True, text=True, check=False,
    )
    if completed.returncode != 0:
        raise RustlsError(f"cargo tree failed:\n{completed.stdout}\n{completed.stderr}")
    check_closure_text(completed.stdout)


def tree_packages(tree_output: str) -> set[str]:
    """Package names from `cargo tree` output (tree glyphs are not tokens)."""
    packages = set()
    for line in tree_output.splitlines():
        tokens = line.split()
        for index, token in enumerate(tokens):
            if len(token) > 1 and token[0] == "v" and token[1].isdigit() and index > 0:
                packages.add(tokens[index - 1].rstrip(","))
    return packages


def check_closure_text(tree_output: str) -> None:
    packages = tree_packages(tree_output)
    missing = REQUIRED_CRATES - packages
    present = FORBIDDEN_CRATES & packages
    if missing or present:
        raise RustlsError(
            f"dependency closure violated: missing {sorted(missing)}, "
            f"forbidden {sorted(present)}"
        )


def _nm_tool(env: dict[str, str]) -> str | None:
    """llvm-nm matching the pinned toolchain first: the system nm cannot
    read objects emitted by the toolchain's newer LLVM. Resolved from the
    rustup layout so it works without rustup on PATH (a cargo shim has no
    usable rustc sibling)."""
    rustup_home = env.get("RUSTUP_HOME") or str(Path.home() / ".rustup")
    machine = platform.machine()
    if platform.system() == "Darwin":
        arch = "aarch64" if machine == "arm64" else machine
        triple = f"{arch}-apple-darwin"
    else:
        triple = f"{machine}-unknown-linux-gnu"
    candidate = (Path(rustup_home) / "toolchains" / f"{TOOLCHAIN}-{triple}"
                 / "lib" / "rustlib" / triple / "bin" / "llvm-nm")
    if candidate.is_file():
        return str(candidate)
    for name in ("llvm-nm", "nm"):
        found = shutil.which(name)
        if found is not None:
            return found
    return None


def check_symbols_nm(nm_output: str) -> None:
    """Fail on OpenSSL linkage. Mach-O symbols carry a leading underscore."""
    bad = sorted({
        line.split()[-1]
        for line in nm_output.splitlines()
        if line.split() and line.split()[-1].lstrip("_").startswith(FORBIDDEN_SYMBOL_PREFIXES)
    })
    if bad:
        raise RustlsError(f"archive contains OpenSSL symbols: {bad[:8]}")


def build_archive(repo_root: Path, project: Path) -> Path:
    work = work_dir(repo_root)
    cargo, env = _cargo_base(work)
    env["CARGO_NET_OFFLINE"] = "true"
    env["RUSTFLAGS"] = "--remap-path-prefix=/proc/self/cwd=/workspace"
    check_closure(project, env)
    _run([*cargo, "build", "--release", "--offline", "--frozen",
          "--no-default-features", "--features", ",".join(FEATURES)],
         project, env, "cargo build")
    built = work / "target" / "release" / "librustls_ffi.a"
    if not built.is_file():
        raise RustlsError("cargo build produced no librustls_ffi.a")
    nm = _nm_tool(env)
    if nm is None:
        raise RustlsError("no nm found for the symbol gate")
    completed = subprocess.run([nm, "-g", str(built)], capture_output=True,
                               text=True, check=False)
    if completed.returncode != 0:
        raise RustlsError(f"nm failed:\n{completed.stderr}")
    check_symbols_nm(completed.stdout)
    target = archive_path(repo_root)
    shutil.copyfile(built, target)
    return target


def record_fingerprint(repo_root: Path, entry: locks.Input) -> dict[str, str]:
    return {
        "fingerprint": fingerprint(repo_root, entry),
        "source_sha256": entry.sha256,
        "toolchain": TOOLCHAIN,
        "features": ",".join(FEATURES),
    }


def build(repo_root: Path) -> Path:
    repo_root = Path(repo_root)
    entry = locks.load_sources(repo_root / "sources.lock.json").get("rustls-ffi-source")
    if entry is None:
        raise RustlsError("sources.lock.json has no rustls-ffi-source entry")
    archive = archive_path(repo_root)
    record_file = record_path(repo_root)
    try:
        record = json.loads(record_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        record = None
    if (record is not None and record == record_fingerprint(repo_root, entry)
            and archive.is_file()):
        return archive
    source = fetch_source(repo_root)
    project = prepare_source(repo_root, source)
    vendor(repo_root, project)
    built = build_archive(repo_root, project)
    record_file.write_text(json.dumps(record_fingerprint(repo_root, entry)) + "\n",
                           encoding="utf-8")
    return built
