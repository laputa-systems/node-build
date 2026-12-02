import ast
import re
from pathlib import Path


def section(text: str, marker: str) -> str:
    return text.split(marker, 1)[1].split("};", 1)[0]


def rust_string(value: str | None) -> str:
    if value is None:
        return "None"
    return 'Some("' + value.replace("\\", "\\\\").replace('"', '\\"') + '")'


def generate(path: Path) -> str:
    text = path.read_text(encoding="utf-8")
    raw = section(text, "static const unsigned char so[9517] = {")
    raw = re.sub(r"/\*.*?\*/", "", raw, flags=re.DOTALL)
    serial = bytes(int(value, 16) for value in re.findall(r"0x([0-9A-Fa-f]{2})", raw))
    objects = section(text, "static const ASN1_OBJECT nid_objs[NUM_NID] = {")
    entries = re.findall(r"\{([^{}]*)\}", objects, flags=re.DOTALL)
    pattern = re.compile(r'^\s*("(?:\\.|[^"\\])*"|NULL)\s*,\s*("(?:\\.|[^"\\])*"|NULL)\s*,\s*\w+\s*,\s*(\d+)\s*,\s*&so\[(\d+)\]\s*$')
    indexed = {}
    for index, entry in enumerate(entries):
        if "&so[" not in entry:
            continue
        match = pattern.fullmatch(entry)
        if match is None:
            raise ValueError(f"unrecognized object {index}")
        short, long, length, offset = match.groups()
        data = serial[int(offset):int(offset) + int(length)]
        if len(data) != int(length):
            raise ValueError(f"truncated object {index}")
        indexed[index] = (data, None if short == "NULL" else ast.literal_eval(short),
                          None if long == "NULL" else ast.literal_eval(long))
    objects = section(text, "static const unsigned int obj_objs[NUM_OBJ] = {")
    objects = re.sub(r"/\*.*?\*/", "", objects, flags=re.DOTALL)
    order = [int(index) for index in re.findall(r"\d+", objects)]
    for index in order:
        if index not in indexed:
            indexed[index] = (b"", None, None)
    if [indexed[i][0] for i in order] != sorted((indexed[i][0] for i in order), key=lambda data: (len(data), data)):
        raise ValueError("object table is not ordered")
    selected = {}
    for index in order:
        data = indexed[index][0]
        if not data:
            continue
        low, high = 0, len(order)
        while low < high:
            middle = low + (high - low) // 2
            candidate = indexed[order[middle]][0]
            if (len(data), data) < (len(candidate), candidate):
                high = middle
            elif (len(data), data) > (len(candidate), candidate):
                low = middle + 1
            else:
                selected[data] = indexed[order[middle]][1:]
                break
        else:
            raise ValueError("object lookup failed")
    lines = [
        "/* Copyright 1995-2025 The OpenSSL Project Authors. All Rights Reserved.",
        " * Licensed under the Apache License 2.0: https://www.apache.org/licenses/LICENSE-2.0 */",
        'pub(crate) static OBJECT_NAMES: &[(&[u8], Option<&str>, Option<&str>)] = &[',
    ]
    for data, (short, long) in sorted(selected.items()):
        encoded = "".join(f"\\x{byte:02x}" for byte in data)
        lines.append(f'    (b"{encoded}", {rust_string(short)}, {rust_string(long)}),')
    lines.append("];\n")
    return "\n".join(lines)
