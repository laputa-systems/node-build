from __future__ import annotations

import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from functools import partial
from pathlib import Path

from buildsys import node


class RatchetError(Exception):
    pass


def nm_symbols(output: str, *, undefined: bool) -> set[str]:
    symbols: set[str] = set()
    for line in output.splitlines():
        fields = line.split()
        if len(fields) < 2 or len(fields[-2]) != 1:
            continue
        kind, name = fields[-2:]
        if (kind == "U") != undefined or (not undefined and not kind.isupper()):
            continue
        symbols.add(name.removeprefix("_") if sys.platform == "darwin" else name)
    return symbols


def census(source: Path) -> set[str]:
    output = source / "out" / "Release"
    archives = [path for path in (output / "libopenssl.a",
                                  output / "obj.target" / "deps" / "openssl" / "libopenssl.a")
                if path.is_file()]
    objects = [path for name in ("node", "node_base", "libnode", "ncrypto", "ncrypto_engine")
               for path in (output / "obj.target" / name).rglob("*.o")]
    if len(archives) > 1:
        raise RatchetError("multiple OpenSSL archives found; clean the Node output and rebuild")
    if not archives or not objects:
        raise RatchetError("OpenSSL archive or Node objects are missing; build Node first")
    archive = archives[0]

    def nm(paths: list[Path]) -> set[str]:
        found: set[str] = set()
        for start in range(0, len(paths), 100):
            try:
                result = subprocess.run(["nm", "-g", *map(str, paths[start:start + 100])],
                                        capture_output=True, text=True, check=True, timeout=120)
            except (OSError, subprocess.SubprocessError) as error:
                raise RatchetError(f"nm failed: {error}") from error
            found.update(nm_symbols(result.stdout, undefined=paths != [archive]))
        return found

    return nm(objects) & nm([archive])


def parse_tap(text: str) -> set[str]:
    plan = re.search(r"(?m)^1\.\.(\d+)\s*$", text)
    results = re.findall(r"(?m)^(not ok|ok) (\d+) (\S+)([^\n]*)$", text)
    if plan is None or int(plan.group(1)) == 0 or len(results) != int(plan.group(1)):
        raise RatchetError("incomplete or empty Node test runner TAP output")
    numbers = [int(number) for _, number, _, _ in results]
    if sorted(numbers) != list(range(1, len(results) + 1)):
        raise RatchetError("invalid Node test runner TAP numbering")
    for _, _, name, directive in results:
        if directive.strip().lower() == "# skip missing crypto":
            raise RatchetError(f"Node test runner skipped {name} because crypto is unavailable")
    return {name for status, _, name, _ in results if status == "not ok"}


class _Termination(BaseException):
    def __init__(self, signum: int) -> None:
        self.signum = signum


def _run_suite_command(command: list[str], source: Path, timeout: float) -> subprocess.CompletedProcess[str]:
    def interrupt(signum: int, _frame: object) -> None:
        raise _Termination(signum)

    signals = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT)
    previous = {signum: signal.getsignal(signum) for signum in signals
                if signal.getsignal(signum) != signal.SIG_IGN}
    for signum in previous:
        signal.signal(signum, interrupt)
    termination = None
    try:
        with subprocess.Popen(command, cwd=source, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              text=True, start_new_session=True) as process:
            try:
                stdout, stderr = process.communicate(timeout=timeout)
            except BaseException:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.communicate()
                raise
            return subprocess.CompletedProcess(command, process.returncode, stdout, stderr)
    except _Termination as error:
        termination = error.signum
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)
    if termination is not None:
        print("Node test suite interrupted; rerun to retry.", file=sys.stderr)
        signal.signal(termination, signal.SIG_DFL)
        signal.raise_signal(termination)
        raise _Termination(termination)
    raise RuntimeError("unreachable")


@dataclass(frozen=True)
class SuiteResult:
    failures: set[str]
    stdout: str
    stderr: str
    binary: Path
    binary_sha256: str


def _sha256(path: Path) -> str:
    try:
        with path.open("rb") as stream:
            return hashlib.file_digest(stream, "sha256").hexdigest()
    except OSError as error:
        raise RatchetError(f"cannot read {path}: {error}") from error


def run_node_suite(source: Path, raw_dir: Path | None = None) -> SuiteResult:
    try:
        binary = node.built_node(source).resolve(strict=True)
    except (node.BuildError, OSError) as error:
        raise RatchetError(str(error)) from error
    digest = _sha256(binary)
    command = [sys.executable, "tools/test.py", "--shell", str(binary), "--progress", "tap",
               "--no-store-unexpected-output", "--flaky-tests", "run", "-j", "2",
               "(parallel|sequential|async-hooks|wpt)/test-(crypto|webcrypto|tls|https)*"]
    try:
        result = _run_suite_command(command, source, timeout=7200)
        if raw_dir is not None:
            raw_dir.mkdir(parents=True, exist_ok=True)
            (raw_dir / "stdout.tap").write_text(result.stdout, encoding="utf-8")
            (raw_dir / "stderr.txt").write_text(result.stderr, encoding="utf-8")
    except (OSError, subprocess.SubprocessError) as error:
        raise RatchetError(f"Node test runner failed: {error}") from error
    if _sha256(binary) != digest:
        raise RatchetError("Node binary changed during the test suite")
    failures = parse_tap(result.stdout + "\n" + result.stderr)
    if result.returncode not in (0, 1) or (result.returncode == 0) != (not failures):
        raise RatchetError(f"Node test runner exited {result.returncode} with inconsistent TAP results")
    return SuiteResult(failures, result.stdout, result.stderr, binary, digest)


def node_suite(source: Path) -> set[str]:
    return run_node_suite(source).failures


_DSA_TEST = "parallel/test-crypto-keygen-async-dsa-key-object"
_DSA_SOURCE_SHA256 = "a75df97334fdb810cb92aeca910392414f80280ba12985a3c5c3eb39bc878227"
_DSA_PROOF_SHA256 = "6e736b68252493fa7c1b9115347f403d078f9b04218c899de6da57f7fa851f8e"
_DSA_MESSAGE = "DSA is not supported by this Node.js build"
_DSA_CODE = "ERR_CRYPTO_UNSUPPORTED_OPERATION"
_DSA_PROOF = "reviewed-retirement:dsa-async-keygen\n"


def _dsa_failure(output: str) -> bool:
    # Accept only the known uncaught exception and its ordinary Node stack.
    # Extra output, a second failure, a signal, or a changed source location
    # leaves the stock test unresolved.
    pattern = (
        r"(?s)^\s*node:internal/crypto/keygen:\d+\s*\n"
        r"\s*(?:throw new ERR_CRYPTO_UNSUPPORTED_OPERATION\('DSA'\);|"
        r"return new DsaKeyPairGenJob\()\s*\n\s*\^\s*\n\s*"
        r"Error(?: \[ERR_CRYPTO_UNSUPPORTED_OPERATION\])?: "
        r"DSA is not supported by this Node\.js build\s*\n"
        r"(?:\s*at [^\n]+\n)+\s*code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION'\s*\n"
        r"\s*}\s*\n\s*Node\.js v26\.14\.0\s*$"
    )
    return (re.fullmatch(pattern, output) is not None and
            re.search(r"test-crypto-keygen-async-dsa-key-object\.js:19:3\)", output) is not None)


def _reviewed_tap_failure(tap: str, test_name: str, failure: Callable[[str], bool]) -> bool:
    name = re.escape(test_name)
    results = re.findall(rf"(?m)^(?:not ok|ok) \d+ {name}(?:\s|$)", tap)
    blocks = re.findall(rf"(?ms)^not ok \d+ {name}\s*\n(.*?^  \.\.\.\s*$)", tap)
    if len(results) != 1 or len(blocks) != 1:
        return False
    match = re.fullmatch(
        r"(?s)  ---\n  duration_ms: [0-9.]+\n  severity: fail\n"
        r"  exitcode: 1\n  stack: \|-\n(.*?)\n  \.\.\.\s*", blocks[0])
    return match is not None and failure(match.group(1))


def _dsa_tap_failure(tap: str) -> bool:
    return _reviewed_tap_failure(tap, _DSA_TEST, _dsa_failure)


@dataclass(frozen=True)
class RetiredBlock:
    name: str
    first_line: int
    last_line: int


def _run_without_retired_blocks(source: Path, repo_root: Path, binary: Path, test_name: str,
                                blocks: tuple[RetiredBlock, ...]) -> subprocess.CompletedProcess[str]:
    lines = (source / "test" / f"{test_name}.js").read_text(encoding="utf-8").splitlines(keepends=True)
    retired = {number for block in blocks for number in range(block.first_line, block.last_line + 1)}
    if any(not 1 <= block.first_line <= block.last_line <= len(lines) for block in blocks):
        raise RatchetError(f"retired block lies outside {test_name}")
    scratch = repo_root / ".work" / "tmp"
    scratch.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=scratch) as directory:
        tests = Path(directory) / "test"
        remainder = tests / f"{test_name}.js"
        remainder.parent.mkdir(parents=True)
        for shared in ("common", "fixtures"):
            (tests / shared).symlink_to(source / "test" / shared, target_is_directory=True)
        remainder.write_text("".join(line for number, line in enumerate(lines, 1) if number not in retired),
                             encoding="utf-8")
        return _run_suite_command([str(binary), str(remainder)], source, timeout=60)


def _reviewed_case(source: Path, repo_root: Path, suite: SuiteResult, *,
                   test_name: str, source_sha256: str, proof_name: str, proof_sha256: str,
                   proof_output: str, failure: Callable[[str], bool],
                   tap_failure: Callable[[str], bool], label: str,
                   test_args: tuple[str, ...] = (), proof_args: tuple[str, ...] = (),
                   retired_blocks: tuple[RetiredBlock, ...] = ()) -> tuple[set[str], dict[str, str]]:
    if test_name not in suite.failures:
        return set(), {}
    def unresolved(reason: str) -> tuple[set[str], dict[str, str]]:
        return set(), {test_name: reason}
    test_file = source / "test" / f"{test_name}.js"
    proof = repo_root / "tests/fixtures/crypto" / proof_name
    if os.environ.get("NODE_OPTIONS"):
        return unresolved("NODE_OPTIONS may alter the stock test or product proof")
    try:
        if _sha256(test_file) != source_sha256:
            return unresolved("stock test source does not match the reviewed hash")
        if not tap_failure(suite.stdout):
            return unresolved(f"stock TAP does not identify the reviewed {label} failure")
        if _sha256(suite.binary) != suite.binary_sha256:
            return unresolved("Node binary changed since the suite")
        stock = _run_suite_command([str(suite.binary), *test_args, str(test_file)], source, timeout=30)
        if stock.returncode != 1 or stock.stdout or not failure(stock.stderr):
            return unresolved("direct stock test did not reproduce the reviewed failure")
        if not proof.is_file():
            return unresolved("product retirement proof is missing")
        if _sha256(proof) != proof_sha256:
            return unresolved("product retirement proof does not match the reviewed hash")
        product = _run_suite_command([str(suite.binary), *proof_args, str(proof)], source, timeout=30)
        if product.returncode != 0 or product.stdout != proof_output or product.stderr:
            return unresolved("product retirement proof did not pass cleanly")
        if retired_blocks:
            remainder = _run_without_retired_blocks(source, repo_root, suite.binary, test_name, retired_blocks)
            if remainder.returncode != 0 or remainder.stdout or remainder.stderr:
                return unresolved("stock test without its retired blocks did not pass cleanly")
        if (_sha256(suite.binary) != suite.binary_sha256 or _sha256(test_file) != source_sha256
                or _sha256(proof) != proof_sha256):
            return unresolved("Node binary, stock test or product proof changed during qualification")
    except (RatchetError, OSError, subprocess.SubprocessError) as error:
        return unresolved(f"reviewed retirement check failed: {error}")
    removed = f" without {'; '.join(block.name for block in retired_blocks)}" if retired_blocks else ""
    return {test_name}, {test_name: f"reviewed {label} retirement proved{removed}"}


_DH_TEST = "parallel/test-crypto-keygen-dh-classic"
_DH_SOURCE_SHA256 = "d4400f81d7e20902fc5de410dcf07aba364affd44b6872faab9d4f4e91f95982"
_DH_PROOF_SHA256 = "89bc160bde02f5712c2a8841d79d30ee8c3026e627e8c5d65ecbe93070ea2091"
_DH_PROOF = "reviewed-retirement:dh-async-keygen\n"


def _dh_failure(output: str) -> bool:
    pattern = (
        r"(?s)^\s*node:internal/crypto/keygen:\d+\s*\n"
        r"\s*return new DhKeyPairGenJob\(\s*\n\s*\^\s*\n\s*"
        r"Error(?: \[ERR_CRYPTO_UNSUPPORTED_OPERATION\])?: "
        r"finite-field DH is not supported by this Node\.js build\s*\n"
        r"(?:\s*at [^\n]+\n)+\s*code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION'\s*\n"
        r"\s*}\s*\n\s*Node\.js v26\.14\.0\s*$"
    )
    return (re.fullmatch(pattern, output) is not None and
            re.search(r"test-crypto-keygen-dh-classic\.js:19:3\)", output) is not None)


def _dh_tap_failure(tap: str) -> bool:
    return _reviewed_tap_failure(tap, _DH_TEST, _dh_failure)


_AES_KW_TEST = "parallel/test-webcrypto-aes-kw-short-input"
_AES_KW_SOURCE_SHA256 = "6e3b15514faf9eee0570617d1dd704fdd1a642a26413c76bf69a5b48ce51ea05"
_AES_KW_PROOF_SHA256 = "05b415926c2a14234073fc9210d566b3c70fcbd8b5784d78dec098d30975167e"
_AES_KW_PROOF = "reviewed-retirement:aes-kw-short-input\n"


def _aes_kw_failure(output: str) -> bool:
    pattern = (
        r"(?s)^\s*node:internal/crypto/util:\d+\s*\n"
        r"\s*throw lazyDOMException\('Unrecognized algorithm name', 'NotSupportedError'\);\s*\n"
        r"\s*\^\s*\n\s*DOMException \[NotSupportedError\]: Unrecognized algorithm name\s*\n"
        r"\s*at normalizeAlgorithm \(node:internal/crypto/util:\d+:\d+\)\s*\n"
        r"\s*at SubtleCrypto\.generateKeyImpl \(node:internal/crypto/webcrypto:\d+:\d+\)\s*\n"
        r"\s*at callSubtleCryptoMethod \(node:internal/crypto/webcrypto:\d+:\d+\)\s*\n"
        r"\s*at SubtleCrypto\.generateKey \(node:internal/crypto/webcrypto:\d+:\d+\)\s*\n"
        r"\s*at [^\n]*test-webcrypto-aes-kw-short-input\.js:18:38\s*\n"
        r"\s*Node\.js v26\.14\.0\s*$"
    )
    return re.fullmatch(pattern, output) is not None


def _aes_kw_tap_failure(tap: str) -> bool:
    return _reviewed_tap_failure(tap, _AES_KW_TEST, _aes_kw_failure)


_TLS_FINISHED_TEST = "parallel/test-tls-finished"
_TLS_FINISHED_SOURCE_SHA256 = "2d96541dca2ed4da0daded589ea6d94eeb50867498c7e81831b666e19df6f9d3"
_TLS_FINISHED_PROOF_SHA256 = "3d66166bdea8f2d50b43bd7baae0f4db9318baba66ff54f7dd49bbd0bbac8b01"
_TLS_FINISHED_PROOF = "reviewed-retirement:tls-finished\n"


def _tls_finished_failure(output: str) -> bool:
    pattern = (
        r"(?s)^\s*node:internal/tls/wrap:(?P<proxy_line>1185|1190)\s*\n"
        r"\s*return ReflectApply\(this\._handle\[name\], this\._handle, args\);\s*\n"
        r"\s*\^\s*\n\s*"
        r"Error: TLS finished messages are not supported\s*\n"
        r"\s*at TLSSocket\.socketMethodProxy \[as getPeerFinished\] "
        r"\(node:internal/tls/wrap:(?P=proxy_line):14\)\s*\n"
        r"\s*at Server\.<anonymous> \([^\n]*test-tls-finished\.js:49:16\)\s*\n"
        r"\s*at Server\.<anonymous> \([^\n]*test/common/index\.js:512:15\)\s*\n"
        r"\s*at Server\.wrapper \(node:events:639:12\)\s*\n"
        r"\s*at Server\.emit \(node:events:514:20\)\s*\n"
        r"\s*at emitListeningNT \(node:net:2486:10\)\s*\n"
        r"\s*at process\.processTicksAndRejections "
        r"\(node:internal/process/task_queues:89:21\) \{\s*\n"
        r"\s*code: 'ERR_CRYPTO_OPERATION_FAILED'\s*\n"
        r"\s*\}\s*\n\s*Node\.js v26\.14\.0\s*$"
    )
    return re.fullmatch(pattern, output) is not None


def _tls_finished_tap_failure(tap: str) -> bool:
    return _reviewed_tap_failure(tap, _TLS_FINISHED_TEST, _tls_finished_failure)


_TLS_ENGINE_TESTS = {
    "parallel/test-tls-keyengine-unsupported": ("22318503a670ac919843cdbc5b676e66b1e5c2dbed119fe207163def0330cc40", "25:11"),
    "parallel/test-tls-clientcertengine-unsupported": ("79ea81926e5d6d3ba542080d9a57be38b2b31b606ebdb74a5f3d225e072d49d8", "24:17"),
}
_TLS_ENGINE_PROOF_SHA256 = "2adacd1317ee945716ae0b6ee0c5f200d2894b9af186aa3c9cdb211f3a2e9c63"
_TLS_ENGINE_PROOF = "reviewed-retirement:tls-engines\n"


def _tls_engine_failure(output: str, test_name: str, call_site: str) -> bool:
    filename = re.escape(test_name.rsplit("/", 1)[1] + ".js")
    path = rf"[^\n]*{filename}"
    # Strip only indentation.  Each remaining line and stack frame is checked,
    # including the compared properties and both exact upstream call sites.
    lines = [line.strip() for line in output.strip().splitlines() if line.strip()]
    patterns = [
        r"node:assert:456", r"throw err;", r"\^",
        r"AssertionError \[ERR_ASSERTION\]: Expected values to be strictly deep-equal:",
        r"\+ actual - expected", r"Comparison \{",
        r"\+   code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION',",
        r"\+   message: 'TLS engine keys is not supported by this Node\.js build'",
        r"-   code: 'ERR_CRYPTO_CUSTOM_ENGINE_NOT_SUPPORTED',",
        r"-   message: 'Custom engines not supported by this OpenSSL'", r"\}",
        rf"at Object\.<anonymous> \({path}:23:10\)",
        r"at Module\._compile \(node:internal/modules/cjs/loader:1968:14\)",
        r"at Object\.\.js \(node:internal/modules/cjs/loader:2108:10\)",
        r"at Module\.load \(node:internal/modules/cjs/loader:1690:32\)",
        r"at Module\._load \(node:internal/modules/cjs/loader:1480:12\)",
        r"at wrapModuleLoad \(node:internal/modules/cjs/loader:261:19\)",
        r"at Module\.executeUserEntryPoint \[as runMain\] \(node:internal/modules/run_main:173:5\)",
        r"at node:internal/main/run_main_module:33:47 \{", r"generatedMessage: true,",
        r"code: 'ERR_ASSERTION',",
        r"actual: Error \[ERR_CRYPTO_UNSUPPORTED_OPERATION\]: TLS engine keys is not supported by this Node\.js build",
    ]
    newer = r"at rejectEngineOption \(node:internal/tls/secure-context:129:11\)"
    has_newer_frame = len(lines) > len(patterns) and re.fullmatch(newer, lines[len(patterns)]) is not None
    if has_newer_frame:
        patterns.append(newer)
    patterns += [
        r"at validateContextOptions \(node:internal/tls/secure-context:(?:13[467]|142):(?:3|11)\)",
        r"at configSecureContext \(node:internal/tls/secure-context:(?:147|154):3\)",
        r"at Object\.createSecureContext \(node:internal/tls/common:115:3\)",
        rf"at assert\.throws\.code \({path}:{re.escape(call_site)}\)",
        r"at getActual \(node:assert:580:5\)", r"at assert\.throws \(node:assert:728:24\)",
        rf"at Object\.<anonymous> \({path}:23:10\)",
        r"at Module\._compile \(node:internal/modules/cjs/loader:1968:14\)",
        (r"at Object\.\.js \(node:internal/modules/cjs/loader:2108:10\) \{" if has_newer_frame else
         r"at Object\.\.js \(node:internal/modules/cjs/loader:2108:10\)"),
    ]
    if not has_newer_frame:
        patterns.append(r"at Module\.load \(node:internal/modules/cjs/loader:1690:32\) \{")
    patterns += [
        r"code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION'", r"\},", r"expected: \{",
        r"code: 'ERR_CRYPTO_CUSTOM_ENGINE_NOT_SUPPORTED',",
        r"message: 'Custom engines not supported by this OpenSSL'", r"\},",
        r"operator: 'throws',", r"diff: 'simple'", r"\}", r"Node\.js v26\.14\.0",
    ]
    return len(lines) == len(patterns) and all(re.fullmatch(pattern, line) for pattern, line in zip(patterns, lines))


_DH_STATELESS_TEST = "parallel/test-crypto-dh-stateless"
_DH_STATELESS_SOURCE_SHA256 = "5a88f600f8432d1164ed6b1138b11e989e880151e768557271e866063653e6f2"
_DH_STATELESS_PROOF_SHA256 = "440880d63e8445f4617b07cdbfbcb86615a67fa7ac7b655b74227724f437e3ac"
_DH_STATELESS_PROOF = "reviewed-retirement:dh-stateless\n"
_DH_STATELESS_RETIRED = (
    RetiredBlock("finite-field DH key import, generation and agreement", 242, 416),
    RetiredBlock("X448 agreement", 436, 450),
    RetiredBlock("X448 key generation for error cases", 554, 554),
    RetiredBlock("X448 and X25519 key-type mismatch", 604, 610),
)


def _dh_stateless_failure(output: str) -> bool:
    pattern = (
        r"(?s)^\s*node:internal/crypto/keys:\d+\s*\n"
        r"\s*handle\.init\(kKeyTypePrivate, data, format \?\? null,\s*\n\s*\^\s*\n\s*"
        r"Error(?: \[ERR_CRYPTO_UNSUPPORTED_OPERATION\])?: "
        r"key algorithm is not supported by this Node\.js build\s*\n"
        r"\s*at Object\.createPrivateKey \(node:internal/crypto/keys:\d+:\d+\)\s*\n"
        r"\s*at Object\.<anonymous> \([^\n]*test-crypto-dh-stateless\.js:246:34\)\s*\n"
        r"(?:\s*at [^\n]+\n)+\s*code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION'\s*\n"
        r"\s*}\s*\n\s*Node\.js v26\.14\.0\s*$"
    )
    return re.fullmatch(pattern, output) is not None


_KEYGEN_TEST = "parallel/test-crypto-keygen"
_KEYGEN_SOURCE_SHA256 = "11d27e8f49d1f2a0e00ccddf7d647111589bc22600802708208ea8ae1daecec9"
_KEYGEN_PROOF_SHA256 = "efa1aabe91dd109f62a588351fcefd11c6d2b91aa4935166876363ff0ee19a15"
_KEYGEN_PROOF = "reviewed-retirement:keygen\n"
_KEYGEN_RETIRED = (
    RetiredBlock("secp256k1 key generation", 522, 536),
    RetiredBlock("finite-field DH group lookup", 557, 565),
)


def _keygen_failure(output: str) -> bool:
    pattern = (
        r"(?s)^\s*node:internal/crypto/keygen:\d+\s*\n"
        r"\s*return new EcKeyPairGenJob\(\s*\n\s*\^\s*\n\s*"
        r"Error(?: \[ERR_CRYPTO_UNSUPPORTED_OPERATION\])?: "
        r"elliptic curve is not supported by this Node\.js build\s*\n"
        r"\s*at createJob \(node:internal/crypto/keygen:\d+:\d+\)\s*\n"
        r"\s*at generateKeyPair \(node:internal/crypto/keygen:\d+:\d+\)\s*\n"
        r"\s*at Object\.<anonymous> \([^\n]*test-crypto-keygen\.js:526:5\)\s*\n"
        r"(?:\s*at [^\n]+\n)+\s*code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION'\s*\n"
        r"\s*}\s*\n\s*Node\.js v26\.14\.0\s*$"
    )
    return re.fullmatch(pattern, output) is not None


def reviewed_retirements(source: Path, repo_root: Path, suite: SuiteResult) -> tuple[set[str], dict[str, str]]:
    dsa, dsa_report = _reviewed_case(
        source, repo_root, suite, test_name=_DSA_TEST, source_sha256=_DSA_SOURCE_SHA256,
        proof_name="reviewed-dsa-keygen.cjs", proof_sha256=_DSA_PROOF_SHA256, proof_output=_DSA_PROOF,
        failure=_dsa_failure, tap_failure=_dsa_tap_failure, label="DSA")
    dh, dh_report = _reviewed_case(
        source, repo_root, suite, test_name=_DH_TEST, source_sha256=_DH_SOURCE_SHA256,
        proof_name="reviewed-dh-keygen.cjs", proof_sha256=_DH_PROOF_SHA256, proof_output=_DH_PROOF,
        failure=_dh_failure, tap_failure=_dh_tap_failure, label="DH")
    aes_kw, aes_kw_report = _reviewed_case(
        source, repo_root, suite, test_name=_AES_KW_TEST, source_sha256=_AES_KW_SOURCE_SHA256,
        proof_name="reviewed-aes-kw.cjs", proof_sha256=_AES_KW_PROOF_SHA256, proof_output=_AES_KW_PROOF,
        failure=_aes_kw_failure, tap_failure=_aes_kw_tap_failure, label="AES-KW")
    tls_finished, tls_finished_report = _reviewed_case(
        source, repo_root, suite, test_name=_TLS_FINISHED_TEST,
        source_sha256=_TLS_FINISHED_SOURCE_SHA256,
        proof_name="reviewed-tls-finished.cjs", proof_sha256=_TLS_FINISHED_PROOF_SHA256,
        proof_output=_TLS_FINISHED_PROOF, failure=_tls_finished_failure,
        tap_failure=_tls_finished_tap_failure, label="TLS finished")
    dh_stateless, dh_stateless_report = _reviewed_case(
        source, repo_root, suite, test_name=_DH_STATELESS_TEST, source_sha256=_DH_STATELESS_SOURCE_SHA256,
        proof_name="reviewed-dh-stateless.cjs", proof_sha256=_DH_STATELESS_PROOF_SHA256,
        proof_output=_DH_STATELESS_PROOF, failure=_dh_stateless_failure,
        tap_failure=partial(_reviewed_tap_failure, test_name=_DH_STATELESS_TEST, failure=_dh_stateless_failure),
        label="finite-field DH and X448", retired_blocks=_DH_STATELESS_RETIRED)
    keygen, keygen_report = _reviewed_case(
        source, repo_root, suite, test_name=_KEYGEN_TEST, source_sha256=_KEYGEN_SOURCE_SHA256,
        proof_name="reviewed-keygen.cjs", proof_sha256=_KEYGEN_PROOF_SHA256, proof_output=_KEYGEN_PROOF,
        failure=_keygen_failure,
        tap_failure=partial(_reviewed_tap_failure, test_name=_KEYGEN_TEST, failure=_keygen_failure),
        label="secp256k1 and finite-field DH keygen", retired_blocks=_KEYGEN_RETIRED)
    proved = dsa | dh | aes_kw | tls_finished | dh_stateless | keygen
    report = dsa_report | dh_report | aes_kw_report | tls_finished_report | dh_stateless_report | keygen_report
    for name, (source_hash, call_site) in _TLS_ENGINE_TESTS.items():
        failure = partial(_tls_engine_failure, test_name=name, call_site=call_site)
        engine, engine_report = _reviewed_case(
            source, repo_root, suite, test_name=name, source_sha256=source_hash,
            proof_name="reviewed-tls-engines.cjs", proof_sha256=_TLS_ENGINE_PROOF_SHA256,
            proof_output=_TLS_ENGINE_PROOF, failure=failure,
            tap_failure=partial(_reviewed_tap_failure, test_name=name, failure=failure), label="TLS engine",
            test_args=("--expose-internals",), proof_args=("--expose-internals", "--no-warnings"))
        proved |= engine
        report |= engine_report
    return proved, report


def compare_census(observed: set[str], baseline: object) -> set[str]:
    if not isinstance(baseline, list) or any(not isinstance(item, str) for item in baseline):
        raise RatchetError("census baseline must be a list of symbol names")
    return observed - set(baseline)


def compare_suite(observed: set[str], baseline: object) -> set[str]:
    if not isinstance(baseline, dict) or any(
        not isinstance(name, str) or not isinstance(tag, str) or not re.fullmatch(r"retire|[A-Z][0-9][a-z]?[0-9]?", tag)
        for name, tag in baseline.items()
    ):
        raise RatchetError("suite baseline must map test names to retire or fixing slice")
    return observed - baseline.keys()


def load_baseline(path: Path) -> object:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise RatchetError(f"cannot read baseline {path}: {error}") from error
