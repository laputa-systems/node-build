from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
import tomllib
import zipfile
from pathlib import Path

from buildlib import hashing, locks

from buildsys import (
    bootstrap,
    collation_keywords,
    display_fields,
    display_locale_names,
    inputs,
    locale_metadata,
    regexp_data,
)
from buildsys.targets import target_for_triple

CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
WORKSPACE = Path("rust/icu4x")
VENDOR = "icu4x-vendor"
UCD = "unicode-ucd"
ICU_EXPORT = "icu4x-icuexport"
CLDR = "icu4x-cldr"
TZDB = "icu4x-tzdb"
COLLATOR_PATCH = Path(__file__).resolve().parents[1] / "patches/node/icu4x-collator-wtf16.patch"
LIST_PATTERNS_PATCH = COLLATOR_PATCH.with_name("icu4x-list-stock-patterns.patch")
PLURAL_OPERANDS_PATCH = COLLATOR_PATCH.with_name("icu4x-plural-operands.patch")
PLURAL_RANGES_PATCH = COLLATOR_PATCH.with_name("icu4x-plural-ranges.patch")
RELATIVE_CATEGORY_PATCH = COLLATOR_PATCH.with_name("icu4x-relative-category.patch")


class ICU4XError(Exception):
    pass


def _crate_inputs(lockfile: Path) -> list[locks.Input]:
    with lockfile.open("rb") as stream:
        cargo_lock = tomllib.load(stream)
    packages = cargo_lock.get("package")
    if not isinstance(packages, list) or not packages:
        raise ICU4XError(f"missing packages in {lockfile}")
    crates = []
    for package in packages:
        if not isinstance(package, dict):
            raise ICU4XError(f"invalid package in {lockfile}")
        if "source" not in package:
            continue
        name, version, sha256 = (package.get(key) for key in ("name", "version", "checksum"))
        if (
            package["source"] != CRATES_IO
            or not isinstance(name, str)
            or not re.fullmatch(r"[A-Za-z0-9_-]+", name)
            or not isinstance(version, str)
            or not re.fullmatch(r"[0-9][A-Za-z0-9.+-]*", version)
            or not hashing.is_sha256(sha256)
        ):
            raise ICU4XError(f"unsupported registry package in {lockfile}: {package}")
        crates.append(locks.Input(
            name, version, sha256, (f"https://static.crates.io/crates/{name}/{name}-{version}.crate",)
        ))
    return crates


type CachedInput = tuple[locks.Input, Path]


def _locked_files(repo_root: Path) -> tuple[CachedInput, CachedInput, CachedInput, CachedInput, list[CachedInput]]:
    cache = repo_root / "build/cache/icu4x"
    sources = locks.load_sources(repo_root / "sources.lock.json")
    ucd = sources.get(UCD)
    export = sources.get(ICU_EXPORT)
    cldr = sources.get(CLDR)
    tzdb = sources.get(TZDB)
    crates = _crate_inputs(repo_root / WORKSPACE / "Cargo.lock")
    return (ucd, cache / f"ucd-{ucd.sha256}.zip"), (export, cache / f"icuexport-{export.sha256}.zip"), (
        cldr, cache / f"cldr-{cldr.sha256}.zip",
    ), (tzdb, cache / f"tzdb-{tzdb.sha256}.tar.gz"), [
        (crate, cache / f"{crate.sha256}.crate") for crate in crates
    ]


def fetch(repo_root: Path) -> list[Path]:
    try:
        ucd, export, cldr, tzdb, crates = _locked_files(repo_root)
        return [locks.fetch_input(entry, path) for entry, path in [ucd, export, cldr, tzdb, *crates]]
    except (locks.LockError, locks.FetchError, ValueError, OSError) as error:
        raise ICU4XError(str(error)) from error


def _vendor(crates: list[CachedInput], vendor: Path) -> None:
    for crate, path in crates:
        inputs.safe_extract(path, vendor)
        root = vendor / f"{crate.name}-{crate.version}"
        patches = {
            "icu_collator": (COLLATOR_PATCH,),
            "icu_plurals": (PLURAL_OPERANDS_PATCH, RELATIVE_CATEGORY_PATCH),
            "icu_provider_source": (LIST_PATTERNS_PATCH, PLURAL_RANGES_PATCH),
        }.get(crate.name, ())
        for patch in patches:
            try:
                subprocess.run(
                    ["git", "apply", "--whitespace=nowarn", patch],
                    cwd=root, env={**os.environ, "GIT_CEILING_DIRECTORIES": str(vendor.resolve())},
                    capture_output=True, text=True, check=True, timeout=60,
                )
            except subprocess.CalledProcessError as error:
                raise ICU4XError(f"{patch.name} failed: {error.stderr}") from error
            except subprocess.TimeoutExpired as error:
                raise ICU4XError(f"applying {patch.name} timed out") from error
        inputs.render_json({
            "package": crate.sha256,
            "files": {
                file.relative_to(root).as_posix(): hashing.sha256_file(file)
                for file in sorted(root.rglob("*")) if file.is_file()
            },
        }, root / ".cargo-checksum.json")


def _cargo(
    repo_root: Path, work: Path, package: str, jobs: int, channel: str, *, triple: str | None = None,
) -> list[str]:
    return [
        "rustup", "run", channel, "cargo", "build", "--frozen", "--release", "--jobs", str(jobs),
        "--manifest-path", str(repo_root / WORKSPACE / "Cargo.toml"),
        "--target-dir", str(work / "target"),
        "--config", 'source.crates-io.replace-with="icu4x-vendor"',
        "--config", f"source.icu4x-vendor.directory={json.dumps(str(work / VENDOR), ensure_ascii=False)}",
        *(["--target", triple] if triple else []), "-p", package,
    ]


def _generate_currency_digits(cldr: Path, output: Path) -> None:
    with zipfile.ZipFile(cldr) as archive:
        supplemental = json.loads(archive.read("cldr-core/supplemental/currencyData.json"))
    fractions = supplemental["supplemental"]["currencyData"]["fractions"]
    default = int(fractions["DEFAULT"]["_digits"])
    # ICU 78.3 retains two standard fraction digits for the Serbian dinar.
    digits = {code: int(value["_digits"]) for code, value in fractions.items() if code != "DEFAULT"}
    digits["RSD"] = 2
    entries = "".join(
        f'    (*b"{code}", {count}),\n'
        for code, count in sorted(digits.items()) if count != default
    )
    output.write_text(
        f"const DEFAULT_DIGITS: u8 = {default};\n"
        f"const CURRENCY_DIGITS: &[([u8; 3], u8)] = &[\n{entries}];\n",
        encoding="ascii",
    )


def _generate_numbering_digits(cldr: Path, output: Path) -> None:
    with zipfile.ZipFile(cldr) as archive:
        supplemental = json.loads(archive.read("cldr-core/supplemental/numberingSystems.json"))
    systems = supplemental["supplemental"]["numberingSystems"]
    rows = []
    for name, data in sorted(systems.items()):
        if data["_type"] != "numeric":
            continue
        digits = data["_digits"]
        if len(digits) != 10:
            raise ICU4XError(f"invalid digits for numbering system {name}")
        chars = ", ".join(f"'\\u{{{ord(char):x}}}'" for char in digits)
        rows.append(f'    ("{name}", [{chars}]),\n')
    output.write_text(
        "const NUMBERING_DIGITS: &[(&str, [char; 10])] = &[\n" + "".join(rows) + "];\n",
        encoding="ascii",
    )


def _generate_number_affixes(cldr: Path, output: Path) -> None:
    rows = {}
    with zipfile.ZipFile(cldr) as archive:
        for member in archive.namelist():
            if not member.startswith("cldr-numbers-full/main/") or not member.endswith("/numbers.json"):
                continue
            for locale, data in json.loads(archive.read(member))["main"].items():
                numbers = data["numbers"]
                for key, symbols in numbers.items():
                    if not key.startswith("symbols-numberSystem-") or not isinstance(symbols, dict):
                        continue
                    system = key.removeprefix("symbols-numberSystem-")
                    pattern = numbers.get(f"percentFormats-numberSystem-{system}", {}).get("standard", "")
                    range_pattern = numbers.get(f"miscPatterns-numberSystem-{system}", {}).get("range", "{0}–{1}")
                    rows[locale, system] = (
                        pattern, symbols["percentSign"], symbols["exponential"],
                        symbols["infinity"], symbols["nan"], symbols.get("approximatelySign", "~"),
                        range_pattern,
                    )
    output.write_text(
        "const NUMBER_AFFIXES: &[((&str, &str), Affixes)] = &[\n" + "".join(
            f"    (({json.dumps(locale)}, {json.dumps(system)}), "
            f"Affixes({', '.join(json.dumps(value, ensure_ascii=False) for value in values)})),\n"
            for (locale, system), values in sorted(rows.items())
        ) + "];\n",
        encoding="utf-8",
    )


def _generate_number_format_data(cldr: Path, output: Path) -> None:
    categories = ("zero", "one", "two", "few", "many", "other")

    def quoted(value: str) -> str:
        return json.dumps(value, ensure_ascii=False)

    def plural_array(values: dict[str, str], prefix: str) -> str:
        other = values.get(f"{prefix}other")
        if other is None:
            raise ICU4XError(f"missing plural fallback in {values}")
        return "[" + ", ".join(
            quoted(values.get(f"{prefix}{category}", other)) for category in categories
        ) + "]"

    def compact_entries(values: dict[str, str]) -> dict[int, tuple[int, dict[str, str]]]:
        entries: dict[int, dict[str, str]] = {}
        multipliers: dict[int, int] = {}
        for key, pattern in values.items():
            if "alt" in key:
                continue
            power, plural = key.split("-count-", 1)
            magnitude = len(power) - 1
            entries.setdefault(magnitude, {})[plural] = pattern
            zeros = 0
            for char in pattern:
                if char == "0":
                    zeros += 1
                elif zeros:
                    break
            multiplier = zeros - magnitude - 1 if zeros else 0
            if magnitude in multipliers and multipliers[magnitude] != multiplier:
                raise ICU4XError(f"inconsistent compact multiplier for {power}")
            multipliers[magnitude] = multiplier
        return {
            magnitude: (multipliers[magnitude], patterns)
            for magnitude, patterns in entries.items()
        }

    def compact_table(name: str, values: dict[str, str]) -> str:
        rows = []
        for magnitude, (multiplier, patterns) in sorted(compact_entries(values).items()):
            rows.append(
                f"    ({magnitude}, {multiplier}, {plural_array(patterns, '')}),\n"
            )
        return f"const {name}: &[(u8, i8, [&str; 6])] = &[\n" + "".join(rows) + "];\n"

    with zipfile.ZipFile(cldr) as archive:
        numbers = json.loads(archive.read("cldr-numbers-full/main/en/numbers.json"))["main"]["en"]["numbers"]
        currencies = json.loads(archive.read("cldr-numbers-full/main/en/currencies.json"))["main"]["en"]["numbers"]["currencies"]
        units = json.loads(archive.read("cldr-units-full/main/en/units.json"))["main"]["en"]["units"]

    latn_decimal = numbers["decimalFormats-numberSystem-latn"]
    latn_currency = numbers["currencyFormats-numberSystem-latn"]
    unit_patterns = plural_array({
        key: value for key, value in latn_currency.items() if key.startswith("unitPattern-count-")
    }, "unitPattern-count-")
    systems = {
        "latn": (
            latn_decimal["standard"],
            latn_currency["standard"],
            latn_currency["accounting"],
        ),
        "arab": (
            "#,##0.###",
            "#,##0.00 ¤",
            "#,##0.00 ¤",
        ),
        "arabext": (
            "#,##0.###",
            "¤#,##0.00",
            "¤#,##0.00;(¤#,##0.00)",
        ),
    }
    system_rows = "".join(
        f"    ({quoted(name)}, NumberSystemPatterns({quoted(decimal)}, {quoted(currency)}, "
        f"{quoted(accounting)}, {unit_patterns})),\n"
        for name, (decimal, currency, accounting) in sorted(systems.items())
    )

    currency_rows = []
    for code, values in sorted(currencies.items()):
        names = plural_array({
            key.removeprefix("displayName-count-"): value
            for key, value in values.items() if key.startswith("displayName-count-")
        }, "")
        symbol = values.get("symbol")
        narrow = values.get("symbol-alt-narrow")
        currency_rows.append(
            f"    ({quoted(code)}, CurrencyNames("
            f"{f'Some({quoted(symbol)})' if symbol is not None else 'None'}, "
            f"{f'Some({quoted(narrow)})' if narrow is not None else 'None'}, {names})),\n"
        )

    width_names = ("long", "short", "narrow")
    per_patterns = []
    unit_rows = []
    for width in width_names:
        per_patterns.append(quoted(units[width]["per"]["compoundUnitPattern"]))
    identifiers = sorted(
        identifier
        for identifier in set.intersection(*(set(units[width]) for width in width_names)) - {"per", "times"}
        if all(
            any(key.startswith("unitPattern-count-") for key in units[width][identifier])
            for width in width_names
        )
    )
    unit_values = []
    for identifier in identifiers:
        if identifier.startswith("durationUnit-type-"):
            continue
        width_values = []
        for width in width_names:
            values = units[width][identifier]
            width_values.append(
                "UnitWidthPatterns(" + plural_array({
                    key.removeprefix("unitPattern-count-"): value
                    for key, value in values.items() if key.startswith("unitPattern-count-")
                }, "") + ", " + (
                    f'Some({quoted(values["perUnitPattern"])})' if "perUnitPattern" in values else "None"
                ) + ")"
            )
        subtype = identifier.split("-", 1)[1] if "-" in identifier else identifier
        unit_values.append((subtype, width_values))
    for subtype, width_values in sorted(unit_values):
        unit_rows.append(
            f"    ({quoted(subtype)}, UnitPatterns({width_values[0]}, {width_values[1]}, {width_values[2]})),\n"
        )

    output.write_text(
        "#[derive(Clone, Copy)]\n"
        "struct NumberSystemPatterns(&'static str, &'static str, &'static str, [&'static str; 6]);\n"
        "const NUMBER_SYSTEM_PATTERNS: &[(&str, NumberSystemPatterns)] = &[\n"
        + system_rows + "];\n"
        "#[derive(Clone, Copy)]\n"
        "struct CurrencyNames(Option<&'static str>, Option<&'static str>, [&'static str; 6]);\n"
        "const CURRENCY_NAMES: &[(&str, CurrencyNames)] = &[\n"
        + "".join(currency_rows) + "];\n"
        + compact_table(
            "COMPACT_DECIMAL_SHORT", latn_decimal["short"]["decimalFormat"],
        ) + "\n"
        + compact_table(
            "COMPACT_DECIMAL_LONG", latn_decimal["long"]["decimalFormat"],
        ) + "\n"
        + compact_table(
            "COMPACT_CURRENCY_SHORT", latn_currency["short"]["standard"],
        ) + "\n"
        "#[derive(Clone, Copy)]\n"
        "struct UnitWidthPatterns([&'static str; 6], Option<&'static str>);\n"
        "#[derive(Clone, Copy)]\n"
        "struct UnitPatterns(UnitWidthPatterns, UnitWidthPatterns, UnitWidthPatterns);\n"
        "const UNIT_PATTERNS: &[(&str, UnitPatterns)] = &[\n"
        + "".join(unit_rows) + "];\n"
        "const UNIT_PER_PATTERNS: [&str; 3] = [" + ", ".join(per_patterns) + "];\n",
        encoding="utf-8",
    )


def _generate_date_range_patterns(cldr: Path, output: Path) -> None:
    rows = {}
    with zipfile.ZipFile(cldr) as archive:
        for member in archive.namelist():
            if not member.startswith("cldr-dates-full/main/") or not member.endswith("/ca-gregorian.json"):
                continue
            for locale, data in json.loads(archive.read(member))["main"].items():
                formats = data["dates"]["calendars"]["gregorian"]["dateTimeFormats"]
                pattern = formats["intervalFormats"].get("intervalFormatFallback")
                if pattern is not None:
                    if pattern.count("{0}") != 1 or pattern.count("{1}") != 1:
                        raise ICU4XError(f"invalid date range pattern for {locale}")
                    rows[locale] = pattern
    output.write_text(
        "const DATE_RANGE_PATTERNS: &[(&str, &str)] = &[\n"
        + "".join(f"    ({json.dumps(locale)}, {json.dumps(pattern, ensure_ascii=False)}),\n"
                  for locale, pattern in sorted(rows.items()))
        + "];\n",
        encoding="utf-8",
    )


def _generate_locale_aliases(cldr: Path, output: Path) -> None:
    aliases: dict[tuple[str, str, str], str] = {}
    with zipfile.ZipFile(cldr) as archive:
        for name in sorted(archive.namelist()):
            if not name.startswith("cldr-bcp47/bcp47/") or not name.endswith(".json"):
                continue
            for extension, keys in json.loads(archive.read(name))["keyword"].items():
                for key, values in keys.items():
                    if key.startswith("_"):
                        continue
                    for value, data in values.items():
                        if value.startswith("_"):
                            continue
                        preferred = data.get("_preferred", value)
                        for alias in (value, *data.get("_alias", "").lower().split()):
                            if alias != preferred and re.fullmatch(r"[a-z0-9]{3,8}(?:-[a-z0-9]{3,8})*", alias):
                                aliases[extension, key, alias] = preferred
    rows = "".join(f'    (("{ext}", "{key}", "{alias}"), "{value}"),\n'
                   for (ext, key, alias), value in sorted(aliases.items()))
    output.write_text(f"const KEYWORD_ALIASES: &[((&str, &str, &str), &str)] = &[\n{rows}];\n", encoding="ascii")


def build(repo_root: Path, triple: str, jobs: int) -> Path:
    if jobs < 1:
        raise ICU4XError("jobs must be positive")
    target = target_for_triple(triple)
    repo_root = repo_root.resolve()
    try:
        ucd, export, cldr, tzdb, crates = _locked_files(repo_root)
        for entry, path in [ucd, export, cldr, tzdb, *crates]:
            locks.verify_file(path, entry)
        channel = bootstrap.rust_channel(bootstrap.load_bootstrap_lock(repo_root / "bootstrap.lock.json"))
        dest = repo_root / "build" / triple / "icu4x"
        dest.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="build-", dir=dest) as scratch:
            work = Path(scratch)
            _vendor(crates, work / VENDOR)
            rscd, data = work / "rscd", work / "data"
            zones = work / "tzdb"
            inputs.safe_extract(tzdb[1], zones)
            with zipfile.ZipFile(ucd[1]) as archive:
                archive.extractall(rscd / "ucd")
            env = {
                **os.environ,
                "CARGO_HOME": str(work / "cargo-home"),
                "CARGO_NET_OFFLINE": "true",
                "RUSTC_WRAPPER": "kache",
                "RUSTC_WORKSPACE_WRAPPER": "",
                "CARGO_ENCODED_RUSTFLAGS": "\x1f".join((
                    f"--remap-path-prefix={repo_root}=/node-build",
                    f"--remap-path-prefix={work}=/icu4x-build",
                )),
                "NODE_ICU4X_DATA": str(data),
            }
            subprocess.run(_cargo(repo_root, work, "node-icu4x-generator", jobs, channel), env=env, check=True)
            subprocess.run(
                [work / "target/release/node-icu4x-generator", rscd, export[1], cldr[1], zones, data],
                env=env, check=True,
            )
            regexp_data.generate(ucd[1], export[1], data / regexp_data.PROPERTY_HEADER)
            _generate_currency_digits(cldr[1], data / "currency_digits.rs")
            _generate_numbering_digits(cldr[1], data / "numbering_digits.rs")
            _generate_number_affixes(cldr[1], data / "number_affixes.rs")
            _generate_number_format_data(cldr[1], data / "number_format_data.rs")
            _generate_date_range_patterns(cldr[1], data / "date_range_patterns.rs")
            _generate_locale_aliases(cldr[1], data / "locale_aliases.rs")
            display_fields.generate(cldr[1], data / "display_fields.rs")
            display_locale_names.generate(cldr[1], data / "display_locale_names.rs")
            collation_keywords.generate(export[1], cldr[1], data / "node-collation-keywords.h")
            locale_metadata.generate(cldr[1], data / "node-locale-metadata.h")
            if target.is_linux:
                env["CARGO_ENCODED_RUSTFLAGS"] += "\x1f-Clink-arg=-fuse-ld=mold"
            else:
                env["MACOSX_DEPLOYMENT_TARGET"] = target.deployment_target
            subprocess.run(_cargo(repo_root, work, "node-icu4x", jobs, channel, triple=triple), env=env, check=True)
            library = dest / "libnode_icu4x.a"
            for file in sorted(data.iterdir()):
                file.replace(dest / file.name)
            (work / "target" / triple / "release" / library.name).replace(library)
        return library
    except locks.FetchError as error:
        raise ICU4XError(f"{error}; run fetch --icu4x first") from error
    except (locks.LockError, ValueError, OSError, subprocess.CalledProcessError,
            inputs.UnsafeArchiveError, zipfile.BadZipFile) as error:
        raise ICU4XError(str(error)) from error
