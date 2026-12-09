#!/usr/bin/env python3

import hashlib
import json
import os
import shutil
import subprocess
import tarfile
import urllib.request
from pathlib import Path

RELEASE = "https://github.com/joshuarli/kache/releases/download/release-1757c99e3ca8a3b1c0adda7d9cf1d9df11f9fb67"
RUSTUP = "https://static.rust-lang.org/rustup/archive/1.29.3"
PINS = {
    "aarch64-apple-darwin": (
        "63752a1919a3a4793173ec70f8f212621a7ce38ba6a246095984482f4de20f9f",
        "cabc67be98ef7a5fdfd513f5e5bc3ce196f5e8cc4e3ce6856cde9d75a8897210",
        "e750a3d7871b78cb2a813727cde3aeb5b78d8634a6907d883c699d4f12262cca",
    ),
    "aarch64-unknown-linux-musl": (
        "956deacdc27ab82ae7ac821d5d3e9e95e4795d476d17efe99743bb8531ca1031",
        "3e655b332805f53604336c125d37c05e61d79087013e358e4bc444afec1cbce7",
        "80b86bbb379681a53c2dcc1de80097126d3a0069f0629f72690eea097ac2e333",
    ),
    "x86_64-unknown-linux-musl": (
        "1552169aba2836777136ccff7a381e95c17233b5d8250cd5e10ae3cb971bfcfc",
        "08ac844c30fff2020ba483fc8b745c4d820bb556c89219d282111f3947db7813",
        "4105db5d74d581f8035a3318d8576219fb0186c2c413a59479aa59e448658e80",
    ),
}
MIRROR = "https://mirror.17166969.xyz/current/alpine"
APK_KEY = "stuff-078fd572.rsa.pub"
APK_PACKAGES = (
    "curl=8.23.0-r0", "python3=3.14.11-r0", "build-base=0.5-r4", "clang22=22.1.3-r2",
    "linux-headers=7.0.0-r1", "perl=5.42.3-r0", "pkgconf=2.5.1-r0",
)
MOLD_RELEASE = "https://github.com/joshuarli/mold/releases/download/mold-musl-3.0.0-967cac2"
MOLD_PINS = {
    "aarch64-unknown-linux-musl": "aa5f79f53724025e158e500f01bdabe08b7ecbf61672a7fb34aa8d43f42c80b9",
    "x86_64-unknown-linux-musl": "906086a5a1ee4243685a06d8f3a74eeda870e05eb5e4b0b527e4accd58dfaf57",
}


def build_in_container(target: str) -> None:
    platform = "amd64" if target == "x86_64-unknown-linux-musl" else "arm64"
    image = os.environ["ALPINE_AMD64" if platform == "amd64" else "ALPINE_AARCH64"]
    tools = Path(os.environ["TOOLS_DIR"])
    owned_path = os.pathsep.join(
        path for path in os.environ["PATH"].split(os.pathsep) if Path(path).is_relative_to(tools)
    )
    subprocess.run(
        [
            "docker", "run", "--rm", "--platform", f"linux/{platform}", "--workdir", "/work",
            "--volume", f"{Path.cwd()}:/work", "--volume", f"{tools}:{tools}:ro",
            "--env", "TMPDIR=/work/.work/tmp", "--env", f"TARGET={target}",
            "--env", f"OWNED_TOOLS_PATH={owned_path}", "--env", "NODE_BUILD_IN_ALPINE=1",
            image, "sh", "-ec",
            (
                'wget -q -O "$1" "$2"; printf "%s  %s\\n" "$3" "$1" | sha256sum -c -; '
                'shift 3; apk add --no-cache "$@"; exec python3 -I .github/workflows/scripts/build_native.py'
            ),
            "bootstrap", f"/etc/apk/keys/{APK_KEY}", f"{MIRROR}/keys/{APK_KEY}",
            "720a05ea4b6dbac75d19bb8fd9540e5083a429f0023aeb2bb08f19f97a1eb8dd",
            f"--repository={MIRROR}/v3.24/main", f"--repository={MIRROR}/v3.24/community", *APK_PACKAGES,
        ],
        check=True,
    )


def fetch(url: str, dest: Path, digest: str) -> None:
    with urllib.request.urlopen(url, timeout=60) as source, dest.open("wb") as output:
        shutil.copyfileobj(source, output)
    with dest.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
            raise ValueError(f"SHA-256 mismatch: {dest}")
    print(f"{dest}: OK", flush=True)


def setup_icu4x(target: str, dest: Path, env: dict[str, str]) -> None:
    rustup_sha, kache_sha, engine_sha = PINS[target]
    dest.mkdir(parents=True, exist_ok=True)
    rustup = dest / "rustup-init"
    fetch(f"{RUSTUP}/{target}/rustup-init", rustup, rustup_sha)
    rustup.chmod(0o755)
    channel = json.loads(Path("bootstrap.lock.json").read_text(encoding="utf-8"))["rust_toolchain"]["channel"]
    env["RUSTUP_HOME"] = str(dest / "rustup")
    cargo = dest / "cargo"
    subprocess.run(
        [rustup, "-y", "--no-modify-path", "--profile", "minimal", "--default-toolchain", channel],
        env={**env, "CARGO_HOME": str(cargo)}, check=True,
    )
    suffix = f"{target}-static" if target.endswith("-musl") else target
    for tool, digest in (("kache", kache_sha), ("kache-engine", engine_sha)):
        member = f"{tool}-{suffix}"
        asset = f"{member}.tar.xz"
        fetch(f"{RELEASE}/{asset}", dest / asset, digest)
        binary = dest / tool
        with tarfile.open(dest / asset) as archive, binary.open("wb") as output:
            source = archive.extractfile(member)
            if source is None:
                raise ValueError(f"{asset}: {member} is not a regular file")
            with source:
                shutil.copyfileobj(source, output)
        binary.chmod(0o755)
    if target in MOLD_PINS:
        directory = f"mold-3.0.0-{target.replace('-unknown', '')}"
        asset = f"{directory}.tar.xz"
        fetch(f"{MOLD_RELEASE}/{asset}", dest / asset, MOLD_PINS[target])
        with tarfile.open(dest / asset) as archive:
            archive.extractall(dest, filter="data")
        env["PATH"] = os.pathsep.join((str(dest / directory / "bin"), env["PATH"]))
    env["PATH"] = os.pathsep.join((str(dest), str(cargo / "bin"), env["PATH"]))


def build(target: str) -> None:
    if target not in PINS:
        raise ValueError(f"unsupported target: {target}")
    env = dict(os.environ)
    if target.endswith("-musl"):
        if env.get("NODE_BUILD_IN_ALPINE") != "1":
            build_in_container(target)
            return
        env["GIT_CONFIG_COUNT"] = "1"
        env["GIT_CONFIG_KEY_0"] = "safe.directory"
        env["GIT_CONFIG_VALUE_0"] = str(Path.cwd())
        env["PATH"] = os.pathsep.join((env["OWNED_TOOLS_PATH"], env["PATH"]))
    setup_icu4x(target, Path(env["TMPDIR"]) / "icu4x-tools", env)
    subprocess.run(
        ["make", "doctor", "build", "verify", f"TARGET={target}", f"JOBS={os.process_cpu_count() or 1}"],
        env=env, check=True,
    )


if __name__ == "__main__":
    try:
        build(os.environ["TARGET"])
    except subprocess.CalledProcessError as error:
        raise SystemExit(error.returncode) from error
    except (KeyError, OSError, ValueError, tarfile.TarError) as error:
        raise SystemExit(str(error)) from error
