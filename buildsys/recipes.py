from __future__ import annotations

import os

from buildsys import targets


class BannedFlagError(Exception):
    pass


BANNED_SUBSTRINGS = (
    "-march=native",
    "-ffast-math",
    "--fully-static",
    "--enable-thin-lto",
)

REQUIRED_CONFIGURE_ARGS = (
    "--without-npm",
    "--with-intl=small-icu",
)


def macos_recipe() -> dict:
    return {
        "configure": [
            "--dest-os=mac",
            "--dest-cpu=arm64",
            "--without-npm",
            "--with-intl=small-icu",
        ],
        "cflags": ["-mcpu=apple-m1"],
        "optimization": "-O3",
        "deployment_target": "26.0",
    }


def _linux_recipe(dest_cpu: str, target: targets.Target) -> dict:
    linkage = (
        ["-static-pie", "-Wl,--trace"] if static_musl_spike(target.machine)
        else ["-static-libstdc++", "-static-libgcc"]
    )
    return {
        "configure": [
            "--dest-os=linux",
            f"--dest-cpu={dest_cpu}",
            "--without-npm",
            "--with-intl=small-icu",
        ],
        "cflags": target.cpu_baseline_cflag.split(),
        "ldflags": [*linkage, "-fuse-ld=mold", "-Wl,--strip-all"],
        "optimization": "-O3",
        "deployment_target": "1.2.6",
    }


def static_musl_spike(machine: str) -> bool:
    value = os.environ.get("STATIC_MUSL_SPIKE", "0")
    if value not in ("0", "1"):
        raise BannedFlagError(f"expected STATIC_MUSL_SPIKE=0 or 1, got {value!r}")
    return machine == targets.LINUX_X64_MUSL.machine and value == "1"


def linux_recipe() -> dict:
    return _linux_recipe("x64", targets.LINUX_X64_MUSL)


def linux_arm64_recipe() -> dict:
    return _linux_recipe("arm64", targets.LINUX_ARM64_MUSL)


def recipe_for_triple(triple: str) -> dict:
    if triple == "aarch64-apple-darwin":
        return macos_recipe()
    if triple == "x86_64-unknown-linux-musl":
        return linux_recipe()
    if triple == "aarch64-unknown-linux-musl":
        return linux_arm64_recipe()
    raise BannedFlagError(f"no recipe for target: {triple}")


def validate_recipe(recipe: dict) -> None:
    for key in ("configure", "cflags", "optimization", "deployment_target"):
        if key not in recipe:
            raise BannedFlagError(f"recipe missing required key: {key}")
    for required in REQUIRED_CONFIGURE_ARGS:
        if required not in recipe["configure"]:
            raise BannedFlagError(f"recipe missing required configure argument: {required}")
    for token in list(recipe["configure"]) + list(recipe["cflags"]) + list(recipe.get("ldflags", [])) + [recipe["optimization"]]:
        for banned in BANNED_SUBSTRINGS:
            if banned in token:
                raise BannedFlagError(f"recipe contains banned flag: {banned}")


def configure_command(source_dir: str, recipe: dict) -> list[str]:
    validate_recipe(recipe)
    return ["./configure", *recipe["configure"]]
