from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path


class PatchError(Exception):
    pass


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
            raise PatchError(f"unexpected patch line {index + 1}: {lines[index].rstrip()}")
        path = lines[index + 1][len("+++ b/"):].rstrip("\n")
        old_path = lines[index][len("--- a/"):].rstrip("\n")
        relative = Path(path)
        if old_path != path or relative.is_absolute() or ".." in relative.parts:
            raise PatchError(f"invalid patch path: {path}")
        index += 2
        hunks: list[Hunk] = []
        while index < len(lines) and lines[index].startswith("@@"):
            match = HUNK_HEADER.match(lines[index])
            if match is None:
                raise PatchError(f"malformed hunk header at line {index + 1}")
            old_count = int(match.group(2) or 1)
            new_count = int(match.group(4) or 1)
            if old_count == 0 or new_count == 0:
                raise PatchError(f"empty-side hunk at line {index + 1} is unsupported")
            index += 1
            old: list[str] = []
            new: list[str] = []
            while len(old) < old_count or len(new) < new_count:
                if index >= len(lines):
                    raise PatchError(f"truncated hunk in {path}")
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
                    raise PatchError(f"unsupported hunk line {index} in {path}: {body.rstrip()}")
            if len(old) != old_count or len(new) != new_count:
                raise PatchError(f"hunk line counts disagree with header in {path}")
            hunks.append(Hunk(int(match.group(1)), int(match.group(3)), tuple(old), tuple(new)))
        if not hunks:
            raise PatchError(f"patch for {path} has no hunks")
        files.append(FilePatch(path, tuple(hunks)))
    return files


def apply_hunks(lines: list[str], hunks: tuple[Hunk, ...], *, reverse: bool) -> list[str] | None:
    result = list(lines)
    cursor = 0
    for hunk in hunks:
        before, after = (
            (hunk.new_lines, hunk.old_lines) if reverse
            else (hunk.old_lines, hunk.new_lines)
        )
        positions = [index for index in range(cursor, len(result) - len(before) + 1)
                     if tuple(result[index:index + len(before)]) == before]
        if len(positions) > 1:
            raise PatchError("ambiguous hunk context")
        if not positions:
            return None
        position = positions[0]
        result[position:position + len(before)] = after
        cursor = position + len(after)
    return result


def apply_patch(source: Path, patch_path: Path) -> str:
    files = parse_patch(patch_path.read_text(encoding="utf-8"))
    pending: dict[Path, str] = {}
    already: list[str] = []
    for file_patch in files:
        target = source / file_patch.path
        if not target.is_file():
            raise PatchError(f"patch target missing: {target}")
        lines = split_lines(target.read_bytes().decode("utf-8"))
        forward = apply_hunks(lines, file_patch.hunks, reverse=False)
        if forward is not None:
            pending[target] = "".join(forward)
        elif apply_hunks(lines, file_patch.hunks, reverse=True) is not None:
            already.append(file_patch.path)
        else:
            raise PatchError(
                f"{patch_path.name} does not apply exactly to {file_patch.path}; use a clean build"
            )
    if pending and already:
        raise PatchError(f"{patch_path.name} is partially applied ({sorted(already)}); use a clean build")
    for target, text in pending.items():
        target.write_bytes(text.encode("utf-8"))
    return f"{patch_path.name}: {'applied' if pending else 'already applied'}"



def apply_series(repo_root: Path, source: Path, error_type: type[Exception]) -> str:
    try:
        return _apply_series(repo_root, source)
    except (PatchError, OSError, ValueError) as error:
        raise error_type(str(error)) from error


def _apply_series(repo_root: Path, source: Path) -> str:
    patch_dir = repo_root / "patches" / "node"
    patches = sorted(patch_dir.glob("*.patch"))
    if not patches or any(not re.fullmatch(r"\d{4}-[a-z0-9-]+\.patch", p.name) for p in patches):
        raise PatchError("Node patch series must contain numbered patches")
    if len({p.name[:4] for p in patches}) != len(patches):
        raise PatchError("duplicate Node patch number")
    patch_paths = {item.path for patch in patches for item in parse_patch(patch.read_text(encoding="utf-8"))}
    manifest = repo_root / "overlays" / "node.json"
    overlays = json.loads(manifest.read_text(encoding="utf-8")) if manifest.exists() else {}
    if not isinstance(overlays, dict):
        raise PatchError("Node overlay manifest must be an object")
    if patch_paths & overlays.keys():
        raise PatchError(f"Node files cannot be both overlaid and patched: {sorted(patch_paths & overlays.keys())}")
    pending = []
    for relative, digest in overlays.items():
        path = Path(relative)
        if path.is_absolute() or ".." in path.parts or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise PatchError(f"invalid Node overlay entry: {relative}")
        target = source / path
        replacement = (repo_root / "overlays" / "node" / path).read_bytes()
        current = target.read_bytes()
        if current != replacement and hashlib.sha256(current).hexdigest() != digest:
            raise PatchError(f"Node overlay upstream hash mismatch: {relative}")
        if current != replacement:
            pending.append((target, replacement))
    series = [(patch, parse_patch(patch.read_text(encoding="utf-8"))) for patch in patches]
    originals: dict[Path, list[str]] = {}
    for _, files in series:
        for file_patch in files:
            target = source / file_patch.path
            if not target.is_file():
                raise PatchError(f"patch target missing: {target}")
            if target not in originals:
                originals[target] = split_lines(target.read_text(encoding="utf-8"))

    def simulate(reverse: bool) -> dict[Path, list[str]] | None:
        state = {path: list(lines) for path, lines in originals.items()}
        for _, files in reversed(series) if reverse else series:
            for file_patch in reversed(files) if reverse else files:
                target = source / file_patch.path
                patched = apply_hunks(state[target], file_patch.hunks, reverse=reverse)
                if patched is None:
                    return None
                state[target] = patched
        return state

    forward = simulate(False)
    if forward is None and simulate(True) is None:
        raise PatchError("Node patch series does not apply exactly; use a clean build")
    for target, replacement in pending:
        target.write_bytes(replacement)
    if forward is not None:
        for target, lines in forward.items():
            target.write_text("".join(lines), encoding="utf-8")
    return f"Node patch series: {'applied' if forward is not None else 'already applied'}"
