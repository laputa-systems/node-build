import json
import zipfile
from pathlib import Path

FIELDS = (
    "era", "year", "quarter", "month", "week", "weekday",
    "day", "dayperiod", "hour", "minute", "second", "zone",
)
WIDTHS = ("", "-short", "-narrow")


def generate(cldr: Path, output: Path) -> None:
    with zipfile.ZipFile(cldr) as archive:
        def read(path: str):
            return json.loads(archive.read(path))

        parents: dict[str, str] = read("cldr-core/supplemental/parentLocales.json")[
            "supplemental"
        ]["parentLocales"]["parentLocale"]
        likely: dict[str, str] = read("cldr-core/supplemental/likelySubtags.json")["supplemental"]["likelySubtags"]
        defaults = set(read("cldr-core/defaultContent.json")["defaultContent"])
        fields: dict[str, dict[str, dict[str, str]]] = {}
        for path in archive.namelist():
            if path.startswith("cldr-dates-full/main/") and path.endswith("/dateFields.json"):
                locale = path.split("/")[2]
                fields[locale] = read(path)["main"][locale]["dates"]["fields"]

    candidates = set(fields) | {locale for locale in likely if "-" in locale}
    candidates.update(
        f"{language}-{region}" for locale in fields
        if len(parts := locale.split("-")) == 3 and len(parts[1]) == 4
        for language, _, region in (parts,)
    )

    def source(locale: str) -> str:
        if locale in fields:
            return locale
        expanded = likely.get(locale)
        parts = locale.split("-")
        if expanded is None and len(parts) == 2 and len(parts[1]) in (2, 3):
            base = likely.get(parts[0], "").split("-")
            if len(base) == 3:
                expanded = f"{base[0]}-{base[1]}-{parts[1]}"
        if expanded is not None and expanded in fields:
            return expanded
        if expanded is not None and expanded in defaults:
            return expanded.rsplit("-", 1)[0]
        return locale

    def names(locale: str) -> tuple[str, ...]:
        chain = [locale]
        while locale != "und":
            locale = parents.get(locale, locale.rpartition("-")[0] or "und")
            if locale == "root":
                locale = "und"
            chain.append(locale)
        merged: dict[str, str] = {}
        for locale in reversed(chain):
            for key, value in fields.get(locale, {}).items():
                if label := value.get("displayName"):
                    merged[key] = label
        return tuple(
            next(merged[field + suffix] for suffix in WIDTHS[:width + 1][::-1] if field + suffix in merged)
            for width in range(len(WIDTHS)) for field in FIELDS
        )

    labels: dict[str, int] = {}
    rows: dict[tuple[int, ...], int] = {}
    locales: list[str] = []
    for locale in sorted(candidates):
        row = tuple(labels.setdefault(label, len(labels)) for label in names(source(locale)))
        row_id = rows.setdefault(row, len(rows))
        locales.append(f'    ("{locale}", {row_id}),\n')
    output.write_text(
        "static LABELS: &[&str] = &[\n"
        + "".join(f"    {json.dumps(label, ensure_ascii=False)},\n" for label in labels)
        + f"];\nstatic ROWS: &[[u16; {len(FIELDS) * len(WIDTHS)}]] = &[\n"
        + "".join(f"    {list(row)},\n" for row in rows)
        + "];\nstatic LOCALES: &[(&str, usize)] = &[\n"
        + "".join(locales) + "];\n",
        encoding="utf-8",
    )
