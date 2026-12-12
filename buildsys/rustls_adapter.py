"""Loopback check for the rustls client adapter in tls/.

Compiles tls/rustls_client.cc with the tests/tls/loopback.cc driver against
the vendored librustls_ffi.a, then runs the driver: an in-process rustls-ffi
server on 127.0.0.1 and the adapter as client over one or more sequential
connections sharing a client context, reporting key=value lines (keys for
connection N > 1 carry an N suffix on their client/server prefix).
"""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
from pathlib import Path
from typing import Literal

from buildsys import crypto_shim, rustls, targets


class AdapterError(Exception):
    pass


ADAPTER_SOURCES = ("tls/rustls_client.cc", "tls/rustls_identity.cc", "tls/trust_store.cc")
DRIVER_SOURCE = "tests/tls/loopback.cc"
FIXTURES = Path("tests") / "fixtures" / "tls"
RUN_TIMEOUT = 60

# `rustc --print native-static-libs` for the pinned native targets. Its musl
# `-lunwind` names the toolchain's self-contained libunwind.a, which
# host_libraries() links by path because the Alpine build image has no libunwind.
SYSTEM_LIBRARIES = {
    "aarch64-apple-darwin": ("-framework", "Security", "-framework", "CoreFoundation", "-liconv"),
    "aarch64-unknown-linux-musl": ("-lc",),
    "x86_64-unknown-linux-musl": ("-lc",),
}


def output_path(repo_root: Path) -> Path:
    return repo_root / "build" / "rustls-adapter" / "loopback"


def fixtures_dir(repo_root: Path) -> Path:
    return repo_root / FIXTURES


def header_dir(repo_root: Path) -> Path | None:
    headers = sorted((rustls.work_dir(repo_root) / "source").glob("*/src/rustls.h"))
    return headers[0].parent if len(headers) == 1 else None


def host_target() -> str | None:
    try:
        target = targets.native_target().triple
    except targets.UnsupportedTargetError:
        return None
    if target.endswith("-linux-musl") and platform.libc_ver()[0] != "musl":
        return None
    return target if target in SYSTEM_LIBRARIES else None


def host_libraries() -> tuple[str, ...] | None:
    target = host_target()
    if target is None:
        return None
    if target.endswith("-linux-musl"):
        try:
            unwind = crypto_shim.self_contained_unwind(target)
        except crypto_shim.CryptoShimError as error:
            raise AdapterError(str(error)) from error
        return (str(unwind), *SYSTEM_LIBRARIES[target])
    return SYSTEM_LIBRARIES[target]


def unavailable_reason(repo_root: Path) -> str | None:
    if host_target() is None:
        return (f"rustls adapter requires a supported native Darwin or musl target, "
                f"not {platform.system()} {platform.machine()} ({platform.libc_ver()[0] or 'unknown libc'})")
    if shutil.which("clang++") is None:
        return "clang++ is not on PATH"
    if not archive_path(repo_root).is_file():
        return "unified Rust archive is not built; run `python3 build.py rustls-ffi`"
    if header_dir(repo_root) is None:
        return "rustls.h is missing from build/rustls/source; rerun `python3 build.py rustls-ffi`"
    return None


def archive_path(repo_root: Path) -> Path:
    target = host_target()
    if target is None:
        raise AdapterError("rustls adapter host is unsupported")
    return crypto_shim.work_dir(repo_root) / target / f"lib{crypto_shim.LIBRARY}.a"


def build_loopback(repo_root: Path) -> Path:
    repo_root = Path(repo_root)
    reason = unavailable_reason(repo_root)
    if reason is not None:
        raise AdapterError(reason)
    headers = header_dir(repo_root)
    libraries = host_libraries()
    assert headers is not None and libraries is not None
    output = output_path(repo_root)
    output.parent.mkdir(parents=True, exist_ok=True)
    command = [
        "clang++", "-std=c++20", "-O1", "-Wall", "-Wextra", "-Werror",
        "-fno-exceptions", "-fno-rtti", "-pthread",
        "-I", str(repo_root / "tls"), "-I", str(headers),
        *(str(repo_root / source) for source in (*ADAPTER_SOURCES, DRIVER_SOURCE)),
        str(archive_path(repo_root)), *libraries,
        "-o", str(output),
    ]
    try:
        completed = subprocess.run(command, capture_output=True, text=True,
                                   timeout=300, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise AdapterError(f"loopback compile failed to run: {error}") from error
    if completed.returncode != 0:
        raise AdapterError(f"loopback compile failed:\n{completed.stdout}\n{completed.stderr}")
    return output


def parse_report(text: str) -> dict[str, str]:
    report: dict[str, str] = {}
    for line in text.splitlines():
        key, separator, value = line.partition("=")
        if not separator or key in report:
            raise AdapterError(f"malformed loopback report line: {line!r}")
        report[key] = value
    return report


def run_loopback(binary: Path, *, ca: Path, cert: Path, key: Path, server_name: str,
                 alpn: str | None = None,
                 server_close: Literal["notify", "abrupt"] = "notify",
                 verify: Literal["enforce", "record"] = "enforce",
                 connections: int = 1, marker: Path | None = None,
                 sni: Literal["send", "omit"] = "send",
                 versions: Literal["both", "12", "13"] = "both",
                 cipher: str | None = None) -> dict[str, str]:
    command = [str(binary), "--ca", str(ca), "--cert", str(cert), "--key", str(key),
               "--server-name", server_name, "--server-close", server_close,
               "--verify", verify, "--connections", str(connections), "--sni", sni, "--versions", versions]
    if alpn is not None:
        command += ["--alpn", alpn]
    if cipher is not None:
        command += ["--cipher", cipher]
    env = os.environ.copy()
    if marker is not None:
        env["GRAVIOLA_SHIM_MARKER"] = str(marker)
    try:
        completed = subprocess.run(command, capture_output=True, text=True,
                                   timeout=RUN_TIMEOUT, check=False, env=env)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise AdapterError(f"loopback failed to run: {error}") from error
    if completed.returncode != 0:
        raise AdapterError(
            f"loopback exited {completed.returncode}:\n{completed.stdout}\n{completed.stderr}"
        )
    return parse_report(completed.stdout)
