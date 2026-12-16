from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from buildlib import elf, macho
from buildlib import targets as shared_targets

from buildsys import elf_policy, macho_paths, recipes


@dataclass(frozen=True)
class ProductFinding:
    name: str
    ok: bool
    detail: str


class GateError(Exception):
    pass


REQUIRED_FILES = (
    "bin/node",
    "LICENSE",
)

REQUIRED_HEADERS = (
    "node_api.h",
    "node.h",
)

ABSENT_PATHS = (
    "bin/npm",
    "bin/npx",
    "lib/node_modules",
)


def validate_layout(install_root: Path) -> list[ProductFinding]:
    findings: list[ProductFinding] = []
    for relative in REQUIRED_FILES:
        present = (install_root / relative).is_file()
        findings.append(ProductFinding(f"layout-{relative}", present, "present" if present else "missing"))
    include = install_root / "include" / "node"
    for header in REQUIRED_HEADERS:
        present = (include / header).is_file()
        findings.append(ProductFinding(f"header-{header}", present, "present" if present else "missing"))
    for relative in ABSENT_PATHS:
        absent = not (install_root / relative).exists(follow_symlinks=False)
        findings.append(ProductFinding(f"absent-{relative}", absent, "absent" if absent else "must not ship"))
    return findings


def macho_tree_checks(
    install: Path, machine: str, deployment_target: str
) -> list[ProductFinding]:
    install = install.resolve()
    images = macho.find_machos(install)
    universal = [path for path in install.rglob("*") if path.is_file() and not path.is_symlink()
                 and _is_fat(path)]
    findings: list[ProductFinding] = [
        ProductFinding("macho-image-count", bool(images), f"{len(images)} images"),
        ProductFinding(
            "macho-no-universal",
            not universal,
            f"universal: {[str(p.relative_to(install)) for p in universal]}" if universal else "no fat images",
        ),
    ]
    try:
        executables = [image for image in images if macho.read_header(image).kind == "execute"]
    except macho.MachOError as error:
        return findings + [ProductFinding("macho-parse", False, str(error)[:200])]
    present = install / "bin" / "node" in executables
    findings.append(
        ProductFinding("macho-required-images", present, "bin/node present" if present else "missing executable: bin/node")
    )
    buckets: dict[str, list[str]] = {
        "macho-arch": [], "macho-platform": [], "macho-minos": [],
        "macho-deps": [], "macho-unresolved-deps": [],
        "macho-rpaths": [], "macho-unresolved-rpaths": [],
        "macho-signatures": [], "macho-non-pie": [], "macho-version": [],
    }
    for image in images:
        name = str(image.relative_to(install))
        try:
            header = macho.read_header(image)
            deps = macho.dependencies(image)
            rpaths = macho.rpaths(image)
        except macho.MachOError as error:
            buckets["macho-version"].append(f"{name}: {error}")
            continue
        if header.arch != machine or not header.is_64:
            buckets["macho-arch"].append(f"{name}: {header.arch}")
        if header.kind == "execute" and not header.pie:
            buckets["macho-non-pie"].append(name)
        version_commands = [
            command for command in macho.load_commands(image)
            if command.cmd in (macho.LC_BUILD_VERSION, macho.LC_VERSION_MIN_MACOSX)
        ]
        if len(version_commands) != 1:
            buckets["macho-version"].append(f"{name}: {len(version_commands)} version commands")
            version = None
        else:
            version = macho.build_version(image)
        if version is not None:
            if version.platform != macho.PLATFORM_MACOS:
                buckets["macho-platform"].append(f"{name}: {version.platform_name}")
            if version.minos != deployment_target:
                buckets["macho-minos"].append(
                    f"{name}: expected {deployment_target}, got {version.minos}"
                )
        for rpath in rpaths:
            if rpath.startswith(("@loader_path", "@executable_path")):
                directories = macho_paths.rpath_directories(rpath, image, install, executables)
                if not directories or any(directory is None for directory in directories):
                    buckets["macho-rpaths"].append(f"{name}: {rpath}")
                elif not all(directory.is_dir() for directory in directories if directory):
                    buckets["macho-unresolved-rpaths"].append(f"{name}: {rpath}")
            elif macho_paths.system_load_path(rpath):
                if not Path(rpath).is_dir():
                    buckets["macho-unresolved-rpaths"].append(f"{name}: {rpath}")
            else:
                buckets["macho-rpaths"].append(f"{name}: {rpath}")
        for dependency in deps:
            if dependency.startswith("@rpath/"):
                suffix = dependency.removeprefix("@rpath/")
                if not suffix or Path(suffix).is_absolute() or ".." in Path(suffix).parts:
                    buckets["macho-deps"].append(f"{name} -> {dependency}")
                    continue
                directories = [
                    directory
                    for rpath in rpaths
                    for directory in macho_paths.rpath_directories(rpath, image, install, executables)
                ]
                candidates = [
                    (directory / suffix).resolve()
                    for directory in directories
                    if directory is not None and directory.is_dir()
                ]
                if not any(macho_paths.path_inside_root(candidate, install) and candidate.is_file() for candidate in candidates):
                    buckets["macho-unresolved-deps"].append(f"{name} -> {dependency}")
            elif dependency.startswith(("@loader_path/", "@executable_path/")) or dependency in ("@loader_path", "@executable_path"):
                resolved = macho_paths.resolve_image_path(dependency, image, install)
                if resolved is None:
                    buckets["macho-deps"].append(f"{name} -> {dependency}")
                elif not resolved.is_file():
                    buckets["macho-unresolved-deps"].append(f"{name} -> {dependency}")
            elif macho_paths.system_load_path(dependency):
                continue
            else:
                buckets["macho-deps"].append(f"{name} -> {dependency}")
        valid, detail = macho.signature_status(image)
        if not valid:
            buckets["macho-signatures"].append(f"{name}: {detail[:120]}")
    for bucket, entries in buckets.items():
        findings.append(
            ProductFinding(bucket, not entries, "; ".join(entries[:5]) if entries else "ok")
        )
    return findings


def elf_tree_checks(install: Path, machine: str) -> list[ProductFinding]:
    install = install.resolve()
    required = (install / "bin" / "node",)
    images = elf.find_elfs(install)
    static = recipes.static_musl_spike(machine)
    expected = None if static else elf_policy.expected_interpreter(machine)
    findings: list[ProductFinding] = [
        ProductFinding("elf-image-count", bool(images), f"{len(images)} images"),
    ]
    missing = [str(image.relative_to(install)) for image in required if image not in images]
    findings.append(
        ProductFinding(
            "elf-required-images", not missing, f"missing: {missing}" if missing else "bin/node present"
        )
    )
    buckets: dict[str, list[str]] = {
        "elf-arch": [], "elf-interp": [], "elf-deps": [], "elf-node-deps": [], "elf-rpaths": [], "elf-hardening": [],
    }
    for image in images:
        name = str(image.relative_to(install))
        try:
            header = elf.read_header(image)
            deps = elf.dependencies(image)
            rpaths = elf.rpaths(image)
            interp = elf.interpreter(image)
            hardening = elf.hardening_violations(image)
        except elf.ELFError as error:
            buckets["elf-arch"].append(f"{name}: {error}")
            continue
        if header.arch != machine:
            buckets["elf-arch"].append(f"{name}: {header.arch}")
        if (static or image in required or name == "bin/node") and interp != expected:
            buckets["elf-interp"].append(f"{name}: {interp}")
        for dependency in deps:
            if static or not elf_policy.allowed_dependency(dependency):
                buckets["elf-deps"].append(f"{name} -> {dependency}")
            if image in required and dependency != elf_policy.musl_libc(machine):
                buckets["elf-node-deps"].append(f"{name} -> {dependency}")
        if rpaths:
            buckets["elf-rpaths"].append(f"{name}: {rpaths}")
        for problem in hardening:
            buckets["elf-hardening"].append(f"{name}: {problem}")
    for bucket, entries in buckets.items():
        findings.append(
            ProductFinding(bucket, not entries, "; ".join(entries[:5]) if entries else "ok")
        )
    return findings


def _is_fat(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            return handle.read(4) in (
                b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca",
                b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca",
            )
    except OSError:
        return False


def validate_install_tree(
    install_root: Path,
    machine: str,
    deployment_target: str,
    stage_prefixes: list[bytes],
    source_prefixes: list[bytes],
    *,
    family: str,
) -> list[ProductFinding]:
    from buildsys import relocate

    findings = validate_layout(install_root)
    if family == shared_targets.LINUX_MUSL:
        findings += elf_tree_checks(install_root, machine)
    elif family == shared_targets.MACOS:
        findings += macho_tree_checks(install_root, machine, deployment_target)
    else:
        raise GateError(f"unknown product family: {family}")
    node = install_root / "bin" / "node"
    stage_hits = relocate.scan_forbidden_refs(node, stage_prefixes)
    findings.append(
        ProductFinding(
            "no-stage-refs",
            not stage_hits,
            f"stage prefixes: {stage_hits}" if stage_hits else "no stage path leaks",
        )
    )
    source_hits = relocate.scan_forbidden_refs(node, source_prefixes)
    findings.append(
        ProductFinding(
            "info-source-refs",
            True,
            f"{len(source_hits)} upstream-inert config strings" if source_hits else "none",
        )
    )
    return findings


def gate(findings: list[ProductFinding]) -> None:
    failed = [finding for finding in findings if not finding.ok]
    if failed:
        names = ", ".join(finding.name for finding in failed)
        raise GateError(f"product gate failed: {names}")
