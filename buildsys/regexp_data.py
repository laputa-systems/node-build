"""Generate RegExp property tables from the locked ICU export and UCD."""

import tomllib
import zipfile
from collections import defaultdict
from collections.abc import Iterable
from pathlib import Path

PROPERTY_HEADER = "node-regexp-property-data.h"
_BINARY = (
    "Alpha", "AHex", "Bidi_C", "Bidi_M", "CI", "Cased", "CWCF", "CWCM", "CWL",
    "CWKCF", "CWT", "CWU", "Dash", "DI", "Dep", "Dia", "Emoji", "EComp", "EBase",
    "EMod", "EPres", "ExtPict", "Ext", "Gr_Base", "Gr_Ext", "Hex", "IDC", "IDS",
    "Ideo", "IDSB", "IDST", "Join_C", "LOE", "Lower", "Math", "NChar", "Pat_Syn",
    "Pat_WS", "QMark", "Radical", "RI", "STerm", "SD", "Term", "UIdeo", "Upper",
    "VS", "WSpace", "XIDC", "XIDS",
)
_STRING = (
    "Basic_Emoji", "Emoji_Keycap_Sequence", "RGI_Emoji_Modifier_Sequence",
    "RGI_Emoji_Flag_Sequence", "RGI_Emoji_Tag_Sequence", "RGI_Emoji_ZWJ_Sequence", "RGI_Emoji",
)

type Range = tuple[int, int]
type Ranges = tuple[Range, ...]


def _records(content: str) -> Iterable[tuple[str, ...]]:
    for line in content.splitlines():
        if record := line.partition("#")[0].strip():
            yield tuple(field.strip() for field in record.split(";"))


def _bounds(field: str) -> Range:
    first, sep, last = field.partition("..")
    return int(first, 16), int(last if sep else first, 16)


def _merge(ranges: Iterable[Range]) -> Ranges:
    merged: list[Range] = []
    for start, end in sorted(ranges):
        if merged and start <= merged[-1][1] + 1:
            merged[-1] = merged[-1][0], max(end, merged[-1][1])
        else:
            merged.append((start, end))
    return tuple(merged)


def _enum_ranges(prop: dict) -> dict[str, list[Range]]:
    ranges: dict[str, list[Range]] = defaultdict(list)
    for entry in prop["ranges"]:
        ranges[entry["name"]].append((entry["a"], entry["b"]))
    return ranges


def _script_extensions(
    scripts: dict[str, list[Range]], records: Iterable[tuple[str, ...]],
) -> dict[str, list[Range]]:
    extensions: dict[str, list[Range]] = defaultdict(list)
    override: list[Range] = []
    for field, values in records:
        bounds = _bounds(field)
        override.append(bounds)
        for script in values.split():
            extensions[script].append(bounds)
    override.sort()
    covered = iter(override)
    covering = next(covered, None)
    for start, end, script in sorted(
        (start, end, script) for script, ranges in scripts.items() for start, end in ranges
    ):
        while covering is not None and covering[0] <= end:
            lower, upper = covering
            if start < lower:
                extensions[script].append((start, lower - 1))
            start = max(start, upper + 1)
            if upper > end:
                break
            covering = next(covered, None)
        if start <= end:
            extensions[script].append((start, end))
    return extensions


class _Tables:
    def __init__(self) -> None:
        self.ranges: list[Range] = []
        self.range_offsets: dict[Ranges, int] = {}
        self.strings: list[int] = []
        self.string_offsets: dict[str, int] = {}
        self.string_indices: list[int] = []
        self.descriptors: dict[str, dict[str, tuple[int, int, int, int, bool]]] = {
            mode: {} for mode in ("Binary", "Category", "Script", "ScriptExtensions")
        }

    def add(
        self, mode: str, aliases: Iterable[str], ranges: Ranges, strings: Iterable[str] = (),
        *, strings_only_in_v: bool = False,
    ) -> None:
        range_start = self.range_offsets.setdefault(ranges, len(self.ranges))
        if range_start == len(self.ranges):
            self.ranges.extend(ranges)
        string_start = len(self.string_indices)
        for string in strings:
            offset = self.string_offsets.setdefault(string, len(self.strings))
            if offset == len(self.strings):
                self.strings.extend((len(string), *map(ord, string)))
            self.string_indices.append(offset)
        entry = range_start, len(ranges), string_start, len(self.string_indices) - string_start, strings_only_in_v
        for alias in aliases:
            assert alias and alias not in self.descriptors[mode], (mode, alias)
            self.descriptors[mode][alias] = entry

    def emit(self, dest: Path) -> None:
        lines = ["// Generated from the locked ICU property export and Unicode Character Database.",
                 "constexpr PropertyRange kPropertyRanges[] = {"]
        lines.extend(f"    {{0x{first:X}, 0x{last:X}}}," for first, last in self.ranges)
        lines.append("};")
        for name, values in (("PropertyStrings", self.strings), ("PropertyStringIndices", self.string_indices)):
            lines.append(f"constexpr uint32_t k{name}[] = {{")
            for i in range(0, len(values), 12):
                lines.append("    " + ", ".join(f"0x{n:X}" for n in values[i:i + 12]) + ",")
            lines.append("};")
        for mode, aliases in self.descriptors.items():
            lines.append(f"constexpr PropertyEntry k{mode}Properties[] = {{")
            for alias, (rs, rc, ss, sc, v) in sorted(aliases.items()):
                lines.append(f'    {{"{alias}", {rs}, {rc}, {ss}, {sc}, {str(v).lower()}}},')
            lines.append("};")
        dest.write_text("\n".join(lines) + "\n", encoding="ascii")


def _property(archive: zipfile.ZipFile, prop: str, kind: str) -> dict:
    data = tomllib.loads(archive.read(f"uprops/small/{prop}.toml").decode())
    return data[kind][0]


def generate(ucd: Path, export: Path, dest: Path) -> None:
    tables = _Tables()
    with zipfile.ZipFile(ucd) as unicode_data, zipfile.ZipFile(export) as icu_data:
        for prop in (*_BINARY, *_STRING):
            binary = _property(icu_data, prop, "binary_property")
            aliases = dict.fromkeys(
                (binary["long_name"], binary.get("short_name", binary["long_name"]), *binary.get("aliases", ()))
            )
            tables.add("Binary", aliases, _merge((a, b) for a, b in binary.get("ranges", ())),
                       binary.get("strings", ()), strings_only_in_v=prop in _STRING)

        category = _enum_ranges(_property(icu_data, "gc", "enum_property"))
        for prop, short, *aliases in _records(unicode_data.read("PropertyValueAliases.txt").decode()):
            if prop != "gc":
                continue
            keys = ("Lu", "Ll", "Lt") if short == "LC" else (
                (key for key in category if key.startswith(short)) if len(short) == 1 else (short,)
            )
            tables.add("Category", (short, *aliases), _merge(bounds for key in keys for bounds in category[key]))

        script = _property(icu_data, "sc", "enum_property")
        scripts = _enum_ranges(script)
        extensions = _script_extensions(scripts, _records(unicode_data.read("ScriptExtensions.txt").decode()))
        for value in script["values"]:
            name = value["short"]
            aliases = dict.fromkeys((name, value.get("long", name), *value.get("aliases", ())))
            for mode, ranges in (("Script", scripts), ("ScriptExtensions", extensions)):
                if name in ranges:
                    tables.add(mode, aliases, _merge(ranges[name]))
    tables.emit(dest)
