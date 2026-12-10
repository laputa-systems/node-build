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


def _generate_date_patterns(cldr: Path, output: Path) -> None:
    rows = {}
    styles = ("full", "long", "medium", "short")
    with zipfile.ZipFile(cldr) as archive:
        for member in archive.namelist():
            parts = member.split("/")
            if len(parts) != 4 or parts[1] != "main" or not parts[0].startswith(("cldr-dates-full", "cldr-cal-")):
                continue
            _, _, locale, filename = parts
            if locale not in {"en", "und"} or not filename.startswith("ca-") or not filename.endswith(".json"):
                continue
            calendars = json.loads(archive.read(member))["main"][locale]["dates"]["calendars"]
            for calendar, data in calendars.items():
                calendar = {"gregorian": "gregory", "ethiopic-amete-alem": "ethioaa"}.get(calendar, calendar)
                for style in styles:
                    for kind, section in (("date", "dateFormats"), ("time", "timeFormats"),
                                          ("join", "dateTimeFormats")):
                        pattern = data.get(section, {}).get(style)
                        if isinstance(pattern, str):
                            rows[locale, calendar, f"{kind}-{style}"] = pattern
                for skeleton, pattern in data.get("dateTimeFormats", {}).get("availableFormats", {}).items():
                    if skeleton.isascii() and skeleton.isalpha() and isinstance(pattern, str):
                        rows[locale, calendar, skeleton] = pattern
    output.write_text(
        "const DATE_PATTERNS: &[((&str, &str, &str), &str)] = &[\n"
        + "".join(
            f"    (({json.dumps(locale)}, {json.dumps(calendar)}, {json.dumps(key)}), "
            f"{json.dumps(pattern, ensure_ascii=False)}),\n"
            for (locale, calendar, key), pattern in sorted(rows.items())
        ) + "];\n",
        encoding="utf-8",
    )


def _generate_number_units(cldr: Path, output: Path) -> None:
    rows = {}
    with zipfile.ZipFile(cldr) as archive:
        for member in archive.namelist():
            if not member.startswith("cldr-units-full/main/") or not member.endswith("/units.json"):
                continue
            locale = member.split("/")[2]
            if locale.split("-")[0] not in {"en", "und"}:
                continue
            units = json.loads(archive.read(member))["main"][locale]["units"]
            for width, entries in enumerate((units["short"], units["narrow"], units["long"])):
                for unit, entry in entries.items():
                    if not isinstance(entry, dict):
                        continue
                    unit = unit.split("-", 1)[-1]
                    for key, value in entry.items():
                        if key.startswith("unitPattern-count-"):
                            rows[locale, width, unit, key.removeprefix("unitPattern-count-")] = value
                        elif key in {"perUnitPattern", "compoundUnitPattern"} and (
                            key == "perUnitPattern" or unit == "per"
                        ):
                            rows[locale, width, unit, key] = value
    output.write_text(
        "const UNIT_PATTERNS: &[((&str, u8, &str, &str), &str)] = &[\n"
        + "".join(
            f"    (({json.dumps(loc)}, {width}, {json.dumps(unit)}, {json.dumps(kind)}), "
            f"{json.dumps(value, ensure_ascii=False)}),\n"
            for (loc, width, unit, kind), value in sorted(rows.items())
            if loc in {"en", "und"} or rows.get(("en", width, unit, kind)) != value
        ) + "];\n",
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


def _generate_number_currencies(cldr: Path, output: Path) -> None:
    rows = {}
    with zipfile.ZipFile(cldr) as archive:
        for member in archive.namelist():
            if not member.startswith("cldr-numbers-full/main/") or not member.endswith("/currencies.json"):
                continue
            locale = member.split("/")[2]
            if locale not in {"en", "en-NH", "en-RH", "en-US-posix", "und"}:
                continue
            currencies = json.loads(archive.read(member))["main"][locale]["numbers"]["currencies"]
            for code, fields in currencies.items():
                for field, value in fields.items():
                    if field in {"symbol", "symbol-alt-narrow", "displayName"} or field.startswith("displayName-count-"):
                        rows[locale, code, field] = value
    output.write_text(
        "const CURRENCY_LABELS: &[((&str, &str, &str), &str)] = &[\n"
        + "".join(
            f"    (({json.dumps(locale)}, {json.dumps(code)}, {json.dumps(field)}), "
            f"{json.dumps(value, ensure_ascii=False)}),\n"
            for (locale, code, field), value in sorted(rows.items())
        ) + "];\n",
        encoding="utf-8",
    )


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
            _generate_number_units(cldr[1], data / "number_units.rs")
            _generate_number_currencies(cldr[1], data / "number_currencies.rs")
            _generate_date_range_patterns(cldr[1], data / "date_range_patterns.rs")
            _generate_date_patterns(cldr[1], data / "date_patterns.rs")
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
