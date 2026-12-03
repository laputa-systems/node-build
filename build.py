from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from buildsys import bootstrap, crypto_shim, node, package, qualify_runner, recipes
from buildsys import published_smoke as published_smoke_runner
from buildsys import release as release_assembler
from buildsys.targets import (
    SUPPORTED_TRIPLES,
    UnsupportedTargetError,
    native_target,
    target_for_triple,
)

REPO_ROOT = Path(__file__).resolve().parent
BOOTSTRAP_LOCK = REPO_ROOT / "bootstrap.lock.json"


def _fail(message: str) -> int:
    print(f"error: {message}", file=sys.stderr)
    return 2


def cmd_doctor(args: argparse.Namespace) -> int:
    try:
        wanted = target_for_triple(args.target)
    except UnsupportedTargetError as error:
        return _fail(str(error))
    try:
        lock = bootstrap.load_bootstrap_lock(BOOTSTRAP_LOCK)
    except (TypeError, ValueError) as error:
        return _fail(str(error))
    if wanted.is_linux:
        from buildsys import recipes as recipe_mod

        try:
            identity = bootstrap.linux_current_identity()
        except (RuntimeError, OSError) as error:
            return _fail(f"toolchain inspection failed: {error}")
        print(f"target: {wanted.triple}")
        print(f"family: {wanted.family}")
        print(f"cpu baseline: {wanted.cpu_baseline_cflag}")
        print(f"deployment target: {wanted.deployment_target}")
        print(f"gcc: {identity.gcc_version}")
        print(f"clang: {identity.clang_version}")
        print(f"musl: {identity.musl_version}")
        print(f"kernel: {identity.kernel_release}")
        print(f"host: {identity.host_machine} {identity.host_system}")
        findings = bootstrap.check_linux_toolchain(lock, identity, wanted.machine)
        findings += bootstrap.check_linux_baseline(lock, wanted)
        failed = [finding for finding in findings if not finding.ok]
        for finding in findings:
            print(f"[{'ok' if finding.ok else 'MISMATCH'}] {finding.name}: {finding.detail}")
        if failed:
            return _fail("toolchain does not match bootstrap.lock.json")
        recipe_mod.validate_recipe(recipe_mod.recipe_for_triple(wanted.triple))
        print("[ok] recipe: required flags present, no banned flags")
        return 0
    try:
        identity = bootstrap.current_identity()
    except (RuntimeError, OSError) as error:
        return _fail(f"toolchain inspection failed: {error}")
    print(f"target: {wanted.triple}")
    print(f"family: {wanted.family}")
    print(f"cpu baseline: {wanted.cpu_baseline_cflag}")
    print(f"deployment target: {wanted.deployment_target}")
    print(f"xcode: {identity.xcode_version}")
    print(f"sdk: {identity.sdk_version} ({identity.sdk_path})")
    print(f"clang: {identity.clang_version}")
    print(f"host: {identity.host_machine} {identity.host_system}")
    findings = bootstrap.check_locked_toolchain(lock, identity)
    findings += bootstrap.check_locked_baseline(lock)
    findings.append(crypto_shim.toolchain_finding())
    failed = [finding for finding in findings if not finding.ok]
    for finding in findings:
        print(f"[{'ok' if finding.ok else 'MISMATCH'}] {finding.name}: {finding.detail}")
    if failed:
        return _fail("toolchain does not match bootstrap.lock.json")
    recipes.validate_recipe(recipes.macos_recipe())
    print("[ok] recipe: required flags present, no banned flags")
    return 0


def cmd_fetch(args: argparse.Namespace) -> int:
    try:
        wanted = target_for_triple(args.target)
    except UnsupportedTargetError as error:
        return _fail(str(error))
    try:
        cached = node.fetch_sources(REPO_ROOT)
    except node.BuildError as error:
        return _fail(str(error))
    for path in cached:
        print(f"cached: {path} (verified)")
    if wanted.is_linux:
        try:
            linker = bootstrap.fetch_mold(REPO_ROOT, wanted.triple)
        except bootstrap.BootstrapError as error:
            return _fail(f"mold: {error}")
        print(f"cached: {linker} (verified)")
    if crypto_shim.links_shim(wanted.triple):
        try:
            vendored = crypto_shim.fetch(REPO_ROOT)
        except crypto_shim.CryptoShimError as error:
            return _fail(f"crypto shim: {error}")
        print(f"vendored: {vendored} (verified against Cargo.lock and sources.lock.json)")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="build.py")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("doctor", "fetch", "build", "qualify", "package", "reproduce",
                 "compare-reference", "controller-test", "assemble", "published-smoke",
                 "check-budgets", "rustls-ffi", "openssl-census", "node-suite"):
        child = sub.add_parser(name)
        if name not in ("controller-test", "doctor"):
            child.add_argument("--target", default=None)
        if name == "doctor":
            child.add_argument("--target", default=None)
        if name in ("build", "reproduce"):
            child.add_argument("--jobs", type=int, default=10)
        if name in ("openssl-census", "node-suite"):
            child.add_argument("--record", action="store_true")
        if name == "build":
            child.add_argument(
                "--cc-cache", choices=[cache.value for cache in node.CompilerCache], default=node.CompilerCache.NONE.value,
            )
        if name == "compare-reference":
            child.add_argument("--reference", default=None)
    return parser


def resolve_target(raw: str | None) -> str:
    if raw is not None:
        return target_for_triple(raw).triple
    try:
        return native_target().triple
    except UnsupportedTargetError:
        print(
            f"error: no --target given and this machine has no target description "
            f"(supported: {sorted(SUPPORTED_TRIPLES)})",
            file=sys.stderr,
        )
        raise SystemExit(2) from None


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command not in ("assemble", "controller-test", "rustls-ffi"):
        try:
            args.target = resolve_target(args.target)
        except UnsupportedTargetError as error:
            return _fail(f"{args.command} --target: {error}. See build.py {args.command} --help")
    if args.command == "doctor":
        return cmd_doctor(args)
    if args.command == "fetch":
        return cmd_fetch(args)
    if args.command == "controller-test":
        import unittest

        loader = unittest.TestLoader()
        suite = loader.discover("tests", pattern="test_*.py", top_level_dir=str(REPO_ROOT))
        runner = unittest.TextTestRunner(verbosity=2)
        result = runner.run(suite)
        return 0 if result.wasSuccessful() else 1
    if args.command == "build":
        try:
            binary = node.build(REPO_ROOT, args.target, args.jobs, node.CompilerCache(args.cc_cache))
        except node.BuildError as error:
            return _fail(str(error))
        print(f"built: {binary}")
        return 0
    if args.command == "package":
        try:
            from buildsys import node as node_driver

            result = package.package(REPO_ROOT, args.target, node_driver.source_dir(REPO_ROOT))
        except package.PackageError as error:
            return _fail(str(error))
        print(f"archive: {result['archive']}")
        print(f"sha256: {result['sha256']}")
        return 0
    if args.command == "qualify":
        try:
            record = qualify_runner.qualify(REPO_ROOT, args.target)
        except qualify_runner.QualifyError as error:
            return _fail(str(error))
        print(f"qualified: {record['archive']}")
        print(f"smoke: {record['smoke_passed']}/{record['smoke_total']} passed")
        return 0
    if args.command == "assemble":
        from buildsys.targets import SUPPORTED_TRIPLES

        if args.target is None:
            triples = tuple(sorted(SUPPORTED_TRIPLES))
        else:
            triples = tuple(part.strip() for part in args.target.split(",") if part.strip())
            if not triples:
                return _fail("no --target given")
        try:
            result = release_assembler.assemble_all(REPO_ROOT, triples)
        except UnsupportedTargetError as error:
            return _fail(f"assemble --target: {error}. See build.py assemble --help")
        except release_assembler.AssemblyError as error:
            return _fail(str(error))
        print(f"release: {result['release_dir']}")
        print(f"targets: {', '.join(result['targets'])}")
        print(f"assets: {', '.join(result['assets'])}")
        return 0
    if args.command == "published-smoke":
        try:
            record = published_smoke_runner.published_smoke(REPO_ROOT, args.target)
        except published_smoke_runner.PublishedSmokeError as error:
            return _fail(str(error))
        print(f"published smoke: {record['passed']}/{record['total']} passed")
        return 0
    if args.command == "compare-reference":
        try:
            from buildsys import comparison

            record = comparison.compare(REPO_ROOT, args.target, args.reference)
        except comparison.CompareError as error:
            return _fail(str(error))
        for name, probe in record["probes"].items():
            print(f"{name}: {probe['verdict']}")
        return 0
    if args.command == "check-budgets":
        try:
            from buildsys import budgets

            record = budgets.check_budgets(REPO_ROOT, args.target)
        except budgets.BudgetError as error:
            return _fail(str(error))
        print(f"budgets ok: compressed {record['compressed']}, payload {record['payload']}")
        return 0
    if args.command in ("openssl-census", "node-suite"):
        import json

        from buildsys import ratchets

        try:
            source = node.source_dir(REPO_ROOT)
            if args.command == "openssl-census":
                observed = ratchets.census(source)
                baseline = REPO_ROOT / "baselines" / f"openssl-census-{args.target}.json"
                regressions = set() if args.record else ratchets.compare_census(observed, ratchets.load_baseline(baseline))
            else:
                import tempfile

                raw_parent = REPO_ROOT / ".work" / "node-suite"
                try:
                    raw_parent.mkdir(parents=True, exist_ok=True)
                    raw_dir = Path(tempfile.mkdtemp(prefix=f"{args.target}-", dir=raw_parent))
                except OSError as error:
                    raise ratchets.RatchetError(f"cannot create raw suite output: {error}") from error
                print(f"node-suite raw output: {raw_dir}", file=sys.stderr)
                suite = ratchets.run_node_suite(source, raw_dir)
                observed = suite.failures
                print(f"node-suite raw failures: {json.dumps(sorted(observed))}", file=sys.stderr)
                baseline = REPO_ROOT / "baselines" / f"node-suite-{args.target}.json"
                regressions = set() if args.record else ratchets.compare_suite(observed, ratchets.load_baseline(baseline))
                if not args.record:
                    reviewed, details = ratchets.reviewed_retirements(source, REPO_ROOT, suite)
                    regressions -= reviewed
                    for name, detail in details.items():
                        print(f"node-suite {name}: {detail}", file=sys.stderr)
        except ratchets.RatchetError as error:
            return _fail(str(error))
        print(json.dumps(sorted(observed) if args.record else sorted(regressions), indent=2))
        if regressions:
            return _fail(f"{args.command}: {len(regressions)} new failures")
        return 0
    if args.command == "rustls-ffi":
        try:
            archive, _ = crypto_shim.build_archive(REPO_ROOT, "aarch64-apple-darwin")
        except crypto_shim.CryptoShimError as error:
            return _fail(str(error))
        print(f"rustls-ffi: {archive}")
        return 0
    if args.command == "reproduce":
        try:
            from buildsys import reproduce as reproduce_runner

            record = reproduce_runner.reproduce(REPO_ROOT, args.target, args.jobs)
        except reproduce_runner.ReproduceError as error:
            return _fail(str(error))
        print(f"reproduce verdict: {record['verdict']}")
        return 0
    return _fail(f"unknown command: {args.command}")


if __name__ == "__main__":
    raise SystemExit(main())
