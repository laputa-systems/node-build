import json
from pathlib import Path
from zipfile import ZipFile

REGION_ALIASES = {
    "AN": "CW", "BU": "MM", "CS": "RS", "DD": "DE",
    "DY": "BJ", "FX": "FR", "HV": "BF", "NH": "VU",
    "RH": "ZW", "SU": "RU", "TP": "TL", "UK": "GB",
    "VD": "VN", "YD": "YE", "YU": "RS", "ZR": "CD",
}
LOCALE_ALIASES = {"ars": "ar-SA"}


def _tables(bundles: dict[str, dict[str, str]], parents: dict[str, str],
            likely: dict[str, str], defaults: set[str],
            aliases: dict[str, str]) -> tuple[list[str], dict[str, int], dict[tuple[int, ...], int], dict[str, tuple[int, int]]]:
    codes = sorted({key for bundle in bundles.values() for key in bundle if "-alt-" not in key} | aliases.keys())
    locales = set(bundles) | {locale for locale in likely if "-" in locale} | {"und"} | LOCALE_ALIASES.keys()
    for locale in bundles:
        parts = locale.split("-")
        if len(parts) == 3 and len(parts[1]) == 4:
            locales.add(f"{parts[0]}-{parts[2]}")
    labels = {"": 0}
    rows: dict[tuple[int, ...], int] = {}
    index: dict[str, tuple[int, int]] = {}
    for locale in sorted(locales):
        source = locale
        if locale not in bundles:
            expanded = likely.get(locale)
            parts = locale.split("-")
            if expanded is None and len(parts) == 2 and len(parts[1]) in (2, 3):
                base = likely.get(parts[0], "").split("-")
                if len(base) == 3:
                    expanded = f"{base[0]}-{base[1]}-{parts[1]}"
            if expanded is not None and expanded in bundles:
                source = expanded
            elif expanded is not None and expanded in defaults:
                source = expanded.rsplit("-", 1)[0]
        merged = {}
        while source != "root":
            for key, label in bundles.get(source, {}).items():
                merged.setdefault(key, label)
            source = parents.get(source, source.rpartition("-")[0] or ("root" if source == "und" else "und"))
        full = tuple(merged.get(code, merged.get(aliases.get(code, ""), "")) for code in codes)
        short = tuple(merged.get(code + "-alt-short", label) for code, label in zip(codes, full, strict=True))
        full_ids = tuple(labels.setdefault(label, len(labels)) for label in full)
        short_ids = tuple(labels.setdefault(label, len(labels)) for label in short)
        index[locale] = (rows.setdefault(full_ids, len(rows)), rows.setdefault(short_ids, len(rows)))
    for locale, replacement in LOCALE_ALIASES.items():
        if replacement in index:
            index[locale] = index[replacement]
    return codes, labels, rows, index


def generate(cldr: Path, output: Path) -> None:
    with ZipFile(cldr) as archive:
        def read(path: str):
            return json.loads(archive.read(path))

        parents: dict[str, str] = read("cldr-core/supplemental/parentLocales.json")[
            "supplemental"
        ]["parentLocales"]["parentLocale"]
        likely: dict[str, str] = read("cldr-core/supplemental/likelySubtags.json")["supplemental"]["likelySubtags"]
        defaults = set(read("cldr-core/defaultContent.json")["defaultContent"])
        regions: dict[str, dict[str, str]] = {}
        calendars: dict[str, dict[str, str]] = {}
        scripts: dict[str, dict[str, str]] = {}
        currencies: dict[str, dict[str, str]] = {}
        languages: dict[str, dict[str, str]] = {}
        variants: dict[str, dict[str, str]] = {}
        patterns: dict[str, dict[str, str]] = {}
        for path in archive.namelist():
            if path.startswith("cldr-numbers-full/main/") and path.endswith("/currencies.json"):
                locale = path.split("/")[2]
                entries = read(path)["main"][locale]["numbers"]["currencies"]
                currencies[locale] = {
                    code: entry["displayName"]
                    for code, entry in entries.items() if "displayName" in entry
                }
            if not path.startswith("cldr-localenames-full/main/"):
                continue
            locale = path.split("/")[2]
            if path.endswith("/territories.json"):
                regions[locale] = read(path)["main"][locale]["localeDisplayNames"]["territories"]
            elif path.endswith("/scripts.json"):
                scripts[locale] = read(path)["main"][locale]["localeDisplayNames"]["scripts"]
                stock_spelling = locale.split("-")[0] == "en" or locale == "hi-Latn"
                if stock_spelling and scripts[locale].get("Saur") == "Saurashtra":
                    scripts[locale]["Saur"] = "Sourashtra"
            elif path.endswith("/languages.json"):
                languages[locale] = read(path)["main"][locale]["localeDisplayNames"]["languages"]
            elif path.endswith("/variants.json"):
                variants[locale] = read(path)["main"][locale]["localeDisplayNames"]["variants"]
            elif path.endswith("/localeDisplayNames.json"):
                names = read(path)["main"][locale]["localeDisplayNames"]
                types = names.get("types", {})
                calendars[locale] = {key: name for key, name in types.get("calendar", {}).items() if key != "core"}
                patterns[locale] = names.get("localeDisplayPattern", {})

    with output.open("w", encoding="utf-8") as rust:
        for kind, bundles, aliases in (
            ("region", regions, REGION_ALIASES), ("calendar", calendars, {}),
            ("script", scripts, {}), ("currency", currencies, {}),
            ("language", languages, {}), ("variant", variants, {}), ("pattern", patterns, {}),
        ):
            codes, labels, rows, index = _tables(bundles, parents, likely, defaults, aliases)
            rust.write(f"mod {kind} {{\n")
            rust.write(f"pub const CODES: &[&str] = &{json.dumps(codes)};\n")
            rust.write("pub const LABELS: &str = concat!(\n")
            rust.writelines(f"    {json.dumps(label, ensure_ascii=False)},\n" for label in labels)
            offsets = [0]
            for label in labels:
                offsets.append(offsets[-1] + len(label.encode("utf-8")))
            rust.write(");\npub const LABEL_OFFSETS: &[u32] = &[\n")
            for start in range(0, len(offsets), 12):
                rust.write(f"    {', '.join(map(str, offsets[start:start + 12]))},\n")
            rust.write(f"];\npub const ROWS: &[[u16; {len(codes)}]] = &[\n")
            rust.writelines(f"    {list(row)},\n" for row in rows)
            rust.write("];\npub const LOCALES: &[(&str, (usize, usize))] = &[\n")
            rust.writelines(f'    ("{locale}", {ids}),\n' for locale, ids in index.items())
            rust.write("];\n}\n")
