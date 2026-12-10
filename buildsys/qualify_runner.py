from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

from buildlib import hashing

from buildsys import inputs, relocate, smoke, validate_product
from buildsys.product import NODE_VERSION, archive_name


class QualifyError(Exception):
    pass


def qualify_dir(repo_root: Path, triple: str) -> Path:
    return repo_root / "build" / triple / "qualify"


def check_legacy_break_contract(
    node: Path, work: Path, tests: Path, headers: Path, *, is_linux: bool,
) -> smoke.SmokeFinding:
    name = "legacy-break-contract"
    addon = work / "legacy-break-context.node"
    compiler = ["g++", "-shared", "-fPIC"] if is_linux else [
        "clang++", "-bundle", "-undefined", "dynamic_lookup",
    ]
    try:
        compiled = subprocess.run(
            [*compiler, "-std=c++20", "-DNODE_GYP_MODULE_NAME=legacy_break_context",
             "-isystem", str(headers), str(tests / "legacy-break-context.cc"), "-o", str(addon)],
            capture_output=True, text=True, timeout=smoke.CHECK_TIMEOUT, check=False,
        )
        if compiled.returncode != 0:
            return smoke.SmokeFinding(name, False, f"addon compile failed: {compiled.stderr[:250]}")
        completed = smoke.run_node(node, [str(tests / "legacy-break-contract.cjs"), str(addon)], work)
        if completed.returncode != 0 or completed.stdout.strip() != "Raw V8 break iteration contract passed":
            return smoke.SmokeFinding(name, False, f"exit {completed.returncode}: {completed.stderr[:250]}")
    except (OSError, subprocess.TimeoutExpired) as error:
        return smoke.SmokeFinding(name, False, str(error)[:300])
    return smoke.SmokeFinding(name, True, "raw V8 cursor and word statuses match the frozen stock cases")


def check_segmenter_contract(node: Path, work: Path, tests: Path) -> smoke.SmokeFinding:
    name = "intl-segmenter-contract"
    try:
        completed = smoke.run_node(node, [str(tests / "segmenter-contract.cjs")], work)
        if completed.returncode != 0:
            return smoke.SmokeFinding(name, False, f"exit {completed.returncode}: {completed.stderr[:300]}")
        actual = json.loads(completed.stdout)
        shipped = json.loads((tests / "segmenter-small-icu.json").read_text(encoding="utf-8"))
        stock = json.loads((tests / "segmenter-stock.json").read_text(encoding="utf-8"))
    except (OSError, subprocess.TimeoutExpired, ValueError) as error:
        return smoke.SmokeFinding(name, False, str(error)[:300])
    expected = {
        **stock,
        "resolutions": shipped["resolutions"],
        "cases": [
            {**row, "result": {**row["result"], "resolved": shipped_row["result"]["resolved"]}}
            for row, shipped_row in zip(stock["cases"], shipped["cases"], strict=True)
        ],
    }
    if actual != expected:
        return smoke.SmokeFinding(name, False, "differs from stock segmentation or the shipped locale contract")
    return smoke.SmokeFinding(name, True, "stock segmentation and shipped locale resolution match")


def check_normalization_contract(node: Path, work: Path, tests: Path) -> smoke.SmokeFinding:
    return _check_string_contract(node, work, tests, "normalization")


def check_casing_contract(node: Path, work: Path, tests: Path) -> smoke.SmokeFinding:
    return _check_string_contract(node, work, tests, "casing")


def check_properties_contract(node: Path, work: Path, tests: Path) -> smoke.SmokeFinding:
    return _check_contract(
        node, work, tests, "properties", "unicode-properties-contract",
        "Unicode properties", ("--expose-internals",),
    )


def check_regexp_case_contract(node: Path, work: Path, tests: Path) -> smoke.SmokeFinding:
    return _check_contract(node, work, tests, "regexp-case", "regexp-case-contract", "RegExp Unicode semantics")


def check_collation_contract(node: Path, work: Path, tests: Path) -> smoke.SmokeFinding:
    return _check_contract(
        node, work, tests, "collation", "collation-contract", "collation",
        env={**os.environ, "LC_ALL": "C"},
    )


def check_collation_keywords_contract(node: Path, work: Path, tests: Path) -> smoke.SmokeFinding:
    env = {**os.environ, "LC_ALL": "C"}
    env.pop("NODE_ICU_DATA", None)
    env.pop("NODE_OPTIONS", None)
    return _check_contract(
        node, work, tests, "collation-keywords", "collation-keywords-contract",
        "collation keywords", env=env, baseline="small-icu",
    )


def _check_string_contract(node: Path, work: Path, tests: Path, feature: str) -> smoke.SmokeFinding:
    return _check_contract(node, work, tests, feature, f"string-{feature}-contract", f"UTF-16 {feature}")


def check_list_format_contract(node: Path, work: Path, tests: Path) -> smoke.SmokeFinding:
    return _check_contract(
        node, work, tests, "list-format", "list-format-contract", "list formatting",
        env={**os.environ, "LC_ALL": "C"},
    )


def check_plural_rules_contract(node: Path, work: Path, tests: Path) -> smoke.SmokeFinding:
    return _check_contract(
        node, work, tests, "plural-rules", "plural-rules-contract", "plural rules",
        env={**os.environ, "LC_ALL": "C"},
    )


def check_relative_time_contract(node: Path, work: Path, tests: Path) -> smoke.SmokeFinding:
    return _check_contract(
        node, work, tests, "relative-time", "relative-time-contract", "relative time formatting",
        env={**os.environ, "LC_ALL": "C"},
    )


def check_locale_contract(node: Path, work: Path, tests: Path) -> smoke.SmokeFinding:
    name = "locale-contract"
    env = {**os.environ, "LC_ALL": "C"}
    env.pop("NODE_ICU_DATA", None)
    env.pop("NODE_OPTIONS", None)
    try:
        completed = smoke.run_node(
            node, ["--harmony-intl-best-fit-matcher", str(tests / "locale-contract.cjs")], work, env=env,
        )
        if completed.returncode != 0 or completed.stdout.strip() != "Locale canonicalization and negotiation contract passed":
            return smoke.SmokeFinding(name, False, f"exit {completed.returncode}: {completed.stderr[:300]}")
    except (OSError, subprocess.TimeoutExpired) as error:
        return smoke.SmokeFinding(name, False, str(error)[:300])
    return smoke.SmokeFinding(name, True, "locale canonicalization, negotiation and supported-value inventories match")


def check_number_format_contract(node: Path, work: Path, tests: Path) -> smoke.SmokeFinding:
    return _check_contract(
        node, work, tests, "number-format", "number-format-contract",
        "currency precision and rendering", baseline="icu4x",
    )


def check_number_rendering_contract(node: Path, work: Path, tests: Path) -> smoke.SmokeFinding:
    env = {**os.environ, "LC_ALL": "C"}
    env.pop("NODE_ICU_DATA", None)
    env.pop("NODE_OPTIONS", None)
    return _check_contract(
        node, work, tests, "number-rendering", "number-rendering-contract",
        "number rendering", env=env, baseline="icu4x",
    )


def check_decimal_rounding_contract(node: Path, work: Path, tests: Path) -> smoke.SmokeFinding:
    return _check_contract(
        node, work, tests, "decimal-rounding", "decimal-rounding-contract", "decimal rounding",
        env={**os.environ, "LC_ALL": "C"},
    )


def check_duration_format_contract(node: Path, work: Path, tests: Path) -> smoke.SmokeFinding:
    name = "duration-format-contract"
    env = {**os.environ, "LC_ALL": "C"}
    env.pop("NODE_ICU_DATA", None)
    env.pop("NODE_OPTIONS", None)
    try:
        completed = smoke.run_node(node, [str(tests / "duration-format-contract.cjs")], work, env=env)
        if completed.returncode != 0:
            return smoke.SmokeFinding(name, False, f"exit {completed.returncode}: {completed.stderr[:300]}")
        actual = json.loads(completed.stdout)
        shipped = json.loads((tests / "duration-format-small-icu.json").read_text(encoding="utf-8"))
    except (OSError, subprocess.TimeoutExpired, ValueError) as error:
        return smoke.SmokeFinding(name, False, str(error)[:300])
    if actual != shipped:
        return smoke.SmokeFinding(name, False, "differs from shipped small-ICU duration formatting")
    return smoke.SmokeFinding(name, True, "shipped small-ICU duration formatting matches")


def check_display_fields_contract(node: Path, work: Path, tests: Path) -> smoke.SmokeFinding:
    env = {**os.environ, "LC_ALL": "C"}
    env.pop("NODE_ICU_DATA", None)
    env.pop("NODE_OPTIONS", None)
    return _check_contract(
        node, work, tests, "display-fields", "display-fields-contract",
        "date-time field naming", env=env,
    )


def check_display_region_calendar_contract(node: Path, work: Path, tests: Path) -> smoke.SmokeFinding:
    env = {**os.environ, "LC_ALL": "C"}
    env.pop("NODE_ICU_DATA", None)
    env.pop("NODE_OPTIONS", None)
    return _check_contract(
        node, work, tests, "display-region-calendar", "display-region-calendar-contract",
        "region, calendar, script and currency naming", env=env, baseline="small-icu",
    )


def check_temporal_zoneinfo_contract(node: Path, work: Path, tests: Path) -> smoke.SmokeFinding:
    return _check_contract(
        node, work, tests, "temporal-zoneinfo", "temporal-zoneinfo-contract",
        "Temporal time-zone conversions",
    )


def check_date_time_format_contract(node: Path, work: Path, tests: Path) -> smoke.SmokeFinding:
    env = {**os.environ, "LC_ALL": "C", "TZ": "UTC"}
    env.pop("NODE_ICU_DATA", None)
    env.pop("NODE_OPTIONS", None)
    return _check_contract(
        node, work, tests, "date-time-format", "date-time-format-contract",
        "date and time formatting", env=env, baseline="icu4x",
    )


def check_display_language_contract(node: Path, work: Path, tests: Path) -> smoke.SmokeFinding:
    env = {**os.environ, "LC_ALL": "C"}
    env.pop("NODE_ICU_DATA", None)
    env.pop("NODE_OPTIONS", None)
    return _check_contract(
        node, work, tests, "display-language", "display-language-contract",
        "language naming", env=env, baseline="small-icu",
    )


def check_transcode_contract(node: Path, work: Path, tests: Path) -> smoke.SmokeFinding:
    return _check_contract(node, work, tests, "transcode", "transcode-contract", "Buffer transcoding")


def check_text_decoder_contract(node: Path, work: Path, tests: Path) -> smoke.SmokeFinding:
    env = {**os.environ, "LC_ALL": "C"}
    env.pop("NODE_ICU_DATA", None)
    env.pop("NODE_OPTIONS", None)
    return _check_contract(
        node, work, tests, "text-decoder", "text-decoder-contract", "streaming TextDecoder",
        env=env, baseline="small-icu",
    )


def _check_contract(
    node: Path, work: Path, tests: Path, feature: str, name: str, description: str,
    flags: tuple[str, ...] = (),
    *,
    env: dict[str, str] | None = None,
    baseline: str = "stock",
) -> smoke.SmokeFinding:
    try:
        args = [*flags, str(tests / f"{feature}-contract.cjs")]
        completed = smoke.run_node(node, args, work, env=env) if env is not None else smoke.run_node(node, args, work)
        if completed.returncode != 0:
            return smoke.SmokeFinding(name, False, f"exit {completed.returncode}: {completed.stderr[:300]}")
        actual = json.loads(completed.stdout)
        expected = json.loads((tests / f"{feature}-{baseline}.json").read_text(encoding="utf-8"))
    except (OSError, subprocess.TimeoutExpired, ValueError) as error:
        return smoke.SmokeFinding(name, False, str(error)[:300])
    reference = {
        "stock": "stock",
        "small-icu": "shipped small-ICU",
        "static-zone": "static-zone",
        "icu4x": "ICU4X",
    }[baseline]
    if actual != expected:
        return smoke.SmokeFinding(name, False, f"differs from {reference} {description}")
    return smoke.SmokeFinding(name, True, f"{reference} {description} matches")


def qualify(repo_root: Path, triple: str) -> dict:
    from buildsys import node as node_driver
    from buildsys.targets import target_for_triple

    wanted = target_for_triple(triple)
    archive = repo_root / "dist" / triple / archive_name(NODE_VERSION, triple)
    if not archive.is_file():
        raise QualifyError(f"no packaged archive; run package first: {archive}")
    work = qualify_dir(repo_root, triple)
    if work.exists():
        shutil.rmtree(work)
    extracted = work / "extracted" / "node"
    inputs.safe_extract(archive, extracted.parent)
    if not (extracted / "bin" / "node").is_file():
        raise QualifyError(f"archive has no bin/node: {archive}")
    findings = validate_product.validate_install_tree(
        extracted,
        wanted.machine,
        wanted.deployment_target,
        [str(repo_root / "build" / triple / "stage").encode()],
        [str(node_driver.source_dir(repo_root)).encode()],
        family=wanted.family,
    )
    smoke_work = work / "smoke-work"
    smoke_work.mkdir(parents=True, exist_ok=True)
    smoke_findings = smoke.run_suite(
        extracted / "bin" / "node",
        extracted,
        extracted / "include" / "node",
        smoke_work,
        repo_root / "tests" / "fixtures",
        triple,
    )
    smoke_findings.append(check_segmenter_contract(extracted / "bin" / "node", smoke_work, repo_root / "tests"))
    smoke_findings.append(check_locale_contract(extracted / "bin" / "node", smoke_work, repo_root / "tests"))
    smoke_findings.append(check_legacy_break_contract(
        extracted / "bin" / "node", smoke_work, repo_root / "tests", extracted / "include" / "node",
        is_linux=wanted.is_linux,
    ))
    smoke_findings.append(check_normalization_contract(extracted / "bin" / "node", smoke_work, repo_root / "tests"))
    smoke_findings.append(check_casing_contract(extracted / "bin" / "node", smoke_work, repo_root / "tests"))
    smoke_findings.append(check_properties_contract(extracted / "bin" / "node", smoke_work, repo_root / "tests"))
    smoke_findings.append(check_regexp_case_contract(extracted / "bin" / "node", smoke_work, repo_root / "tests"))
    smoke_findings.append(check_collation_contract(extracted / "bin" / "node", smoke_work, repo_root / "tests"))
    smoke_findings.append(check_collation_keywords_contract(extracted / "bin" / "node", smoke_work, repo_root / "tests"))
    smoke_findings.append(check_list_format_contract(extracted / "bin" / "node", smoke_work, repo_root / "tests"))
    smoke_findings.append(check_plural_rules_contract(extracted / "bin" / "node", smoke_work, repo_root / "tests"))
    smoke_findings.append(check_relative_time_contract(extracted / "bin" / "node", smoke_work, repo_root / "tests"))
    smoke_findings.append(check_number_format_contract(extracted / "bin" / "node", smoke_work, repo_root / "tests"))
    smoke_findings.append(check_number_rendering_contract(extracted / "bin" / "node", smoke_work, repo_root / "tests"))
    smoke_findings.append(check_decimal_rounding_contract(extracted / "bin" / "node", smoke_work, repo_root / "tests"))
    smoke_findings.append(check_duration_format_contract(extracted / "bin" / "node", smoke_work, repo_root / "tests"))
    smoke_findings.append(check_display_fields_contract(extracted / "bin" / "node", smoke_work, repo_root / "tests"))
    smoke_findings.append(check_display_region_calendar_contract(extracted / "bin" / "node", smoke_work, repo_root / "tests"))
    smoke_findings.append(check_temporal_zoneinfo_contract(extracted / "bin" / "node", smoke_work, repo_root / "tests"))
    smoke_findings.append(check_date_time_format_contract(extracted / "bin" / "node", smoke_work, repo_root / "tests"))
    smoke_findings.append(check_transcode_contract(extracted / "bin" / "node", smoke_work, repo_root / "tests"))
    smoke_findings.append(check_text_decoder_contract(extracted / "bin" / "node", smoke_work, repo_root / "tests"))
    smoke_findings.append(check_display_language_contract(extracted / "bin" / "node", smoke_work, repo_root / "tests"))
    reloc_findings = relocate.verify_relocation(
        extracted,
        work / "reloc-a",
        work / "reloc b with spaces",
        [str(repo_root / "build" / triple / "stage").encode()],
        [str(node_driver.source_dir(repo_root)).encode()],
    )
    record = {
        "archive": str(archive),
        "sha256": hashing.sha256_file(archive),
        "product_checks": [
            {"name": finding.name, "ok": finding.ok, "detail": finding.detail}
            for finding in findings
        ],
        "smoke": [
            {"name": finding.name, "ok": finding.ok, "detail": finding.detail}
            for finding in smoke_findings
        ],
        "relocation": [
            {"name": finding.name, "ok": finding.ok, "detail": finding.detail}
            for finding in reloc_findings
        ],
        "smoke_passed": sum(1 for finding in smoke_findings if finding.ok),
        "smoke_total": len(smoke_findings),
    }
    inputs.render_json(record, work / "qualify-record.json")
    failures = (
        [finding for finding in findings if not finding.ok]
        + [finding for finding in smoke_findings if not finding.ok]
        + [finding for finding in reloc_findings if not finding.ok]
    )
    if failures:
        names = ", ".join(finding.name for finding in failures)
        raise QualifyError(f"qualification failed: {names}")
    return record
