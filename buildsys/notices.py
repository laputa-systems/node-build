from __future__ import annotations

import hashlib
import json
import re
import tarfile
from pathlib import Path, PurePosixPath

from buildlib import locks

from buildsys import crypto_shim, node, rustls


class NoticeError(Exception):
    pass


FALLBACKS = {
    "asn1-rs-impl-0.2.0": (
        ("asn1-rs-impl-0.2.0/LICENSE-APACHE", "a60eea817514531668d7e00765731449fe14d059d3249e0bc93b36de45f759f2"),
        ("asn1-rs-impl-0.2.0/LICENSE-MIT", "a5c61b93b6ee1d104af9920cf020ff3c7efe818e31fe562c72261847a728f513"),
    ),
    "graviola-0.4.4": (("graviola/LICENSE", "06231033f6ac19abff5a52bb2a89d1b6405ecd47bea1b69a6f9761215aaf8f40"),),
    "rustls-graviola-0.4.0": (("graviola/LICENSE", "06231033f6ac19abff5a52bb2a89d1b6405ecd47bea1b69a6f9761215aaf8f40"),),
}


FALLBACK_VCS = {
    "asn1-rs-impl-0.2.0": "a20e5f7319c896737ad0f2557037817b91ad854f",
    "graviola-0.4.4": "1b8653c28fafd6deb413e9dfd44ca0917f7fa34a",
    "rustls-graviola-0.4.0": "a942c25845c7d7aba75e6f21e33cac8abee83eb4",
}


def is_notice(path: PurePosixPath) -> bool:
    return bool(re.match(r"(?i)^(license|copying|notice)(?:[._-].*)?$", path.name)) or any(
        part.upper() == "LICENSES" for part in path.parts[:-1]
    )


def archive_notices(archive: Path, prefix: str, *, graviola: bool = False,
                    expected_vcs: str | None = None) -> dict[str, bytes]:
    found: dict[str, bytes] = {}
    source_notices = []
    vcs = None
    try:
        with tarfile.open(archive, "r:gz") as tar:
            for member in tar:
                if not member.isfile():
                    continue
                path = PurePosixPath(member.name)
                if not path.parts or path.parts[0] != prefix or ".." in path.parts:
                    raise NoticeError(f"unexpected archive path: {member.name}")
                relative = PurePosixPath(*path.parts[1:])
                if (not is_notice(relative) and str(relative) != ".cargo_vcs_info.json"
                        and not (graviola and relative.parts[:1] == ("src",) and relative.suffix == ".rs")):
                    continue
                stream = tar.extractfile(member)
                if stream is None:
                    raise NoticeError(f"cannot read {member.name}")
                data = stream.read()
                if str(relative) == ".cargo_vcs_info.json" and expected_vcs is not None:
                    metadata = json.loads(data)
                    vcs = metadata.get("git", {}).get("sha1") if isinstance(metadata, dict) else None
                elif is_notice(relative):
                    if not data or str(relative) in found:
                        raise NoticeError(f"empty or duplicate notice: {member.name}")
                    found[str(relative)] = data
                elif graviola:
                    lines = [line for line in data.decode("utf-8").splitlines()
                             if re.search(r"(?i)copyright|SPDX-License-Identifier", line)]
                    if lines:
                        source_notices.append(f"{relative}:\n" + "\n".join(lines) + "\n")
    except (OSError, ValueError, AttributeError, tarfile.TarError, UnicodeError) as error:
        raise NoticeError(f"cannot read notices from {archive}: {error}") from error
    if expected_vcs is not None and vcs != expected_vcs:
        raise NoticeError(f"source revision does not match the upstream notice for {prefix}")
    if graviola:
        if not source_notices:
            raise NoticeError("Graviola source attribution is missing")
        found["SOURCE-ATTRIBUTIONS.txt"] = "\n".join(sorted(source_notices)).encode()
    return found


def verified(repo_root: Path, entry: locks.Input, archive: Path) -> Path:
    try:
        locks.verify_file(archive, entry)
    except (OSError, locks.LockError, locks.FetchError) as error:
        raise NoticeError(f"notice source for {entry.name} is unavailable or altered: {error}") from error
    return archive


def collect(repo_root: Path, triple: str, selected: set[str]) -> dict[str, bytes]:
    try:
        sources = locks.load_sources(repo_root / "sources.lock.json")
        entries = crypto_shim.check_locks(sources, (repo_root / "rust/Cargo.lock").read_text(encoding="utf-8"))
        rustls_entry = sources.get("rustls-ffi-source")
        node_entry = sources.get("node")
    except (OSError, locks.LockError, crypto_shim.CryptoShimError) as error:
        raise NoticeError(f"invalid notice inputs: {error}") from error
    registry = {item.name.removeprefix("crate-"): item for item in entries}
    local = f"rustls-ffi-{rustls_entry.version}"
    unknown = selected - registry.keys() - {local}
    if unknown or local not in selected:
        raise NoticeError(f"unlocked crypto closure: {sorted(unknown)}; rustls-ffi present: {local in selected}")
    files: dict[str, bytes] = {}
    record = [f"Crypto dependency closure for {triple}", "Cargo edges: normal and build; includes build-time dependencies.", ""]
    modified = {
        local, crypto_shim.GRAVIOLA_CRATE, crypto_shim.RUSTLS_GRAVIOLA_CRATE, crypto_shim.SLH_DSA_CRATE,
        crypto_shim.RUSTLS_CRATE, crypto_shim.WEBPKI_CRATE, crypto_shim.ARGON2_CRATE,
        crypto_shim.PKCS5_CRATE, *(item[0] for item in crypto_shim.PBE_SECRET_PATCHES),
    }
    for key in sorted(selected):
        if key == local:
            entry = rustls_entry
            archive = rustls.cached_source(repo_root, entry)
        else:
            entry = registry[key]
            paths = sorted((crypto_shim.work_dir(repo_root) / "cargo-home/registry/cache").glob(f"*/{key}.crate"))
            if len(paths) != 1:
                raise NoticeError(f"expected one cached archive for {key}, found {len(paths)}")
            archive = paths[0]
        verified(repo_root, entry, archive)
        notices = archive_notices(archive, key, graviola=key == crypto_shim.GRAVIOLA_CRATE,
                                  expected_vcs=FALLBACK_VCS.get(key))
        if not any(is_notice(PurePosixPath(name)) for name in notices):
            for relative, expected in FALLBACKS.get(key, ()):
                path = repo_root / "notices/upstream" / relative
                try:
                    data = path.read_bytes()
                except OSError as error:
                    raise NoticeError(f"missing upstream notice for {key}: {path}") from error
                if hashlib.sha256(data).hexdigest() != expected:
                    raise NoticeError(f"altered upstream notice for {key}: {path}")
                notices[PurePosixPath(relative).name] = data
        if not any(is_notice(PurePosixPath(name)) for name in notices):
            raise NoticeError(f"no license file for {key}")
        for relative, data in sorted(notices.items()):
            files[f"{key}/{relative}"] = data
        record.append(f"{key}: {entry.license}")
        if key in modified:
            record.append("  modified locally")
        record.extend((f"  source: {entry.url}", f"  sha256: {entry.sha256}",
                       *(f"  notice: {key}/{relative}" for relative in sorted(notices)), ""))
    archive = verified(repo_root, node_entry, node.cached_source(repo_root, node_entry))
    node_notices = archive_notices(archive, f"node-v{node_entry.version}")
    required = ("deps/LIEF/LICENSE", "deps/LIEF/third-party/mbedtls/LICENSE",
                "deps/LIEF/third-party/mbedtls/tf-psa-crypto/LICENSE", "deps/openssl/openssl/LICENSE.txt")
    for relative in required:
        if relative not in node_notices:
            raise NoticeError(f"missing Node source notice: {relative}")
    included_node = [relative for relative in sorted(node_notices)
                     if relative.startswith("deps/LIEF/") or relative == "deps/openssl/openssl/LICENSE.txt"]
    for relative in included_node:
        files[f"node/{relative}"] = node_notices[relative]
    record.extend((f"Node {node_entry.version}: {node_entry.url}", "  modified locally", f"  sha256: {node_entry.sha256}",
                   *(f"  notice: node/{relative}" for relative in included_node),
                   "LIEF and its vendored third-party licenses are under node/deps/LIEF/.",
                   "LIEF's bundled mbedTLS is a non-OpenSSL exception for single-executable tooling.",
                   "The generated X.509 object table derives from OpenSSL obj_dat.h,",
                   "Copyright 1995-2025 The OpenSSL Project Authors, Apache-2.0;",
                   "the source license is node/deps/openssl/openssl/LICENSE.txt.",
                   "Graviola and rustls-graviola license: https://github.com/laputa-systems/graviola",
                   "LICENSE at the crates' VCS commits",
                   "1b8653c28fafd6deb413e9dfd44ca0917f7fa34a and a942c25845c7d7aba75e6f21e33cac8abee83eb4.",
                   "asn1-rs-impl licenses: https://github.com/rusticata/asn1-rs at commit",
                   "a20e5f7319c896737ad0f2557037817b91ad854f.", ""))
    files["README.txt"] = "\n".join(record).encode()
    return files


def expected(repo_root: Path, triple: str, receipt: object) -> dict[str, bytes]:
    source_lock = repo_root / "sources.lock.json"
    try:
        digest = hashlib.sha256(source_lock.read_bytes()).hexdigest()
    except OSError as error:
        raise NoticeError(f"cannot read source lock: {error}") from error
    if not isinstance(receipt, dict) or receipt.get("sources_lock_sha256") != digest:
        raise NoticeError("build receipt source lock does not match; rebuild")
    shim = receipt.get("crypto_shim")
    recorded = shim.get("dependency_closure") if isinstance(shim, dict) else None
    if not isinstance(recorded, list) or not recorded or any(not isinstance(item, str) for item in recorded):
        raise NoticeError("build receipt has no crypto dependency closure; rebuild")
    if recorded != sorted(set(recorded)):
        raise NoticeError("build receipt has an invalid crypto dependency closure; rebuild")
    files = collect(repo_root, triple, set(recorded))
    try:
        if hashlib.sha256(source_lock.read_bytes()).hexdigest() != digest:
            raise NoticeError("source lock changed while collecting notices; rebuild")
    except OSError as error:
        raise NoticeError(f"cannot reread source lock: {error}") from error
    return files


def verify_packaged(repo_root: Path, triple: str, install_root: Path) -> None:
    receipt = repo_root / "build" / triple / "build-receipt.json"
    try:
        document: object = json.loads(receipt.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise NoticeError(f"cannot read build receipt: {error}") from error
    files = expected(repo_root, triple, document)
    root = install_root / "licenses/crypto"
    try:
        if not root.is_dir() or root.is_symlink() or (install_root / "licenses").is_symlink():
            raise NoticeError("packaged crypto notices are missing")
        actual = {}
        for path in root.rglob("*"):
            if path.is_symlink():
                raise NoticeError(f"packaged notice is a symlink: {path}")
            if path.is_file():
                actual[str(path.relative_to(root))] = path.read_bytes()
        if actual != files:
            raise NoticeError("packaged crypto notices differ from the build's verified source notices")
    except OSError as error:
        raise NoticeError(f"cannot inspect packaged crypto notices: {error}") from error
