from __future__ import annotations

import os
import shutil
import subprocess
import tarfile
from pathlib import Path

from buildlib import locks


class RustlsError(Exception):
    pass


TOOLCHAIN = (Path(__file__).resolve().parent.parent / "bootstrap" / "rust-toolchain").read_text(encoding="utf-8").strip()
def work_dir(repo_root: Path) -> Path:
    return repo_root / "build" / "rustls"


def patch_dir(repo_root: Path) -> Path:
    return repo_root / "patches" / "rustls-ffi"


def patch_paths(repo_root: Path) -> list[Path]:
    """Patches in application order (numbered file names)."""
    patches = sorted(patch_dir(repo_root).glob("*.patch"))
    if not patches:
        raise RustlsError(f"no rustls-ffi patches in {patch_dir(repo_root)}")
    return patches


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
    for name in ("crl_directory.rs", "crl_name.rs", "owned_crl_lookup.rs"):
        shutil.copyfile(repo_root / "rust" / "src" / name, project / "src" / name)
    return project
