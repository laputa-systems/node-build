from __future__ import annotations

import json
import os
import re
import signal
import subprocess
import sys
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


def node_suite(source: Path) -> set[str]:
    try:
        binary = node.built_node(source)
    except node.BuildError as error:
        raise RatchetError(str(error)) from error
    command = [sys.executable, "tools/test.py", "--shell", str(binary.resolve()), "--progress", "tap",
               "--no-store-unexpected-output", "--flaky-tests", "run", "-j", "2",
               "(parallel|sequential|async-hooks|wpt)/test-(crypto|webcrypto|tls|https)*"]
    try:
        result = _run_suite_command(command, source, timeout=7200)
    except (OSError, subprocess.SubprocessError) as error:
        raise RatchetError(f"Node test runner failed: {error}") from error
    failures = parse_tap(result.stdout + "\n" + result.stderr)
    if result.returncode not in (0, 1) or (result.returncode == 0) != (not failures):
        raise RatchetError(f"Node test runner exited {result.returncode} with inconsistent TAP results")
    return failures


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
