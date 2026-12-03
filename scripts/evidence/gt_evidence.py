"""Shared helpers for the readiness evidence scripts (scripts/evidence/).

Evidence is the envelope scripts/readiness_score.py reads from gates/evidence/<dim>.json:

    {"measured_on": "YYYY-MM-DD", "commit": "<sha>", "metrics": {...}, "details": {...}}

The scripts turn real results (pytest's JUnit XML, the per-test record that
plugin/gt_evidence_plugin.py writes, tool exit statuses) into evidence. A result that is
missing, cut short or inconsistent raises IncompleteResult, and then nothing is written
and a stale file at the output path is removed: a gate must never score a partial run.

Evidence holds counts, exit statuses, test file paths and test function names only. It
never holds a test's parameters, its output or a failure message, so nothing a test
planted or matched can reach it. Every name is checked against a strict pattern first.

Standard library only (tests/platform runs under a plain python3). Every write is a new
temporary file in the target directory renamed into place, never through a link.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import json
import os
import re
import subprocess
import sys
import tempfile
import tomllib
import xml.etree.ElementTree as ET
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
THRESHOLDS = ROOT / "gates" / "thresholds.toml"
PLUGIN_DIR = Path(__file__).resolve().parent / "plugin"
PLUGIN = "gt_evidence_plugin"
RECORD_ENV = "GT_EVIDENCE_RECORD"

# What a name in evidence may look like. Anything else is refused, not cleaned up.
SAFE_FILE = re.compile(r"tests/[A-Za-z0-9_/]+\.py")
SAFE_FUNCTION = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)?")
SAFE_HOST = re.compile(r"[a-z][a-z0-9-]{0,31}")
# pytest's exit statuses: 0 all passed, 1 some failed. 2 interrupted, 3 internal error,
# 4 usage error and 5 no tests collected are not a complete result.
PYTEST_COMPLETE = (0, 1)


class IncompleteResult(Exception):
    """A result is missing, cut short or inconsistent: no evidence may be written."""


class EvidenceDefinitionError(Exception):
    """A named suite matched no test: the evidence's definition is out of date."""


# --- thresholds and identity -------------------------------------------------------------


def load_thresholds(path: Path = THRESHOLDS) -> dict[str, Any]:
    with path.open("rb") as handle:
        return tomllib.load(handle)


def today() -> dt.date:
    return dt.datetime.now(dt.UTC).date()


def commit(root: Path = ROOT) -> str:
    """The commit measured: GITHUB_SHA in CI, else the checkout's HEAD ('' if unknown)."""
    if os.environ.get("GITHUB_SHA"):
        return os.environ["GITHUB_SHA"]
    try:
        out = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], capture_output=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return ""
    return out.stdout.decode().strip() if out.returncode == 0 else ""


VERSION = re.compile(r"\d+\.\d+\.\d+[a-z0-9]*")


def tests_python(uv: str, sdk: Path) -> str:
    """The version of the interpreter the suites ran on (the SDK's locked environment, not
    the one running this script); '' if it cannot be told."""
    try:
        out = subprocess.run(
            [uv, "run", "--frozen", "python", "-c", "import platform; print(platform.python_version())"],
            cwd=sdk,
            capture_output=True,
            text=True,
            timeout=300,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    version = out.stdout.strip()
    return version if out.returncode == 0 and VERSION.fullmatch(version) else ""


def identity(tests_python: str) -> dict[str, str]:
    return {"tests_python": tests_python, "platform": sys.platform}


# --- writing -------------------------------------------------------------------------------


def write_json(path: Path, data: Mapping[str, Any]) -> None:
    """Replace ``path`` with ``data`` as JSON, never writing through a link."""
    if path.is_symlink() or path.parent.is_symlink():
        raise OSError(f"{path} or its directory is a symbolic link; refusing to write")
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(data, indent=2, sort_keys=True) + "\n"
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            if hasattr(os, "fchmod"):
                os.fchmod(handle.fileno(), 0o644)  # mkstemp makes it 0600
        os.replace(temporary, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temporary)
        raise


def remove_stale(path: Path) -> None:
    """Remove evidence left at ``path`` by an earlier run, so a failed run leaves none.
    Only a regular file is removed; a link is left alone (it was never ours)."""
    if path.is_file() and not path.is_symlink():
        path.unlink()


def envelope(
    metrics: dict[str, Any], details: dict[str, Any], *, measured_on: dt.date, sha: str
) -> dict[str, Any]:
    return {"measured_on": measured_on.isoformat(), "commit": sha, "metrics": metrics, "details": details}


# --- running -------------------------------------------------------------------------------


@dataclass
class Step:
    """One command whose exit status is a result."""

    name: str
    argv: list[str]
    cwd: Path
    env: dict[str, str] = field(default_factory=dict)
    unset: tuple[str, ...] = ()

    def describe(self) -> dict[str, Any]:
        """What ran, for the evidence's details (commands are ours; no paths of the run's
        temporary directory, which differ every time)."""
        argv = [a if not a.startswith("--junitxml=") else "--junitxml=<junit>" for a in self.argv]
        return {"name": self.name, "command": " ".join([Path(argv[0]).name, *argv[1:]])}


def run_step(step: Step) -> int:
    """Run ``step`` with its output going to ours; return its exit status."""
    env = {**os.environ, **step.env}
    for key in step.unset:
        env.pop(key, None)
    print(f"::group::{step.name}: {' '.join(step.argv)}", flush=True)
    try:
        completed = subprocess.run(step.argv, cwd=step.cwd, env=env, check=False)
    finally:
        print("::endgroup::", flush=True)
    return completed.returncode


# --- JUnit XML -------------------------------------------------------------------------------


@dataclass
class JUnitCounts:
    """Test cases by outcome. A case that failed and also errored (in teardown) counts once,
    under failed_or_errored; skipped includes xfail."""

    cases: int = 0
    passed: int = 0
    failed_or_errored: int = 0
    skipped: int = 0

    def add(self, other: JUnitCounts) -> None:
        self.cases += other.cases
        self.passed += other.passed
        self.failed_or_errored += other.failed_or_errored
        self.skipped += other.skipped

    def as_dict(self) -> dict[str, int]:
        return {
            "cases": self.cases,
            "passed": self.passed,
            "failed_or_errored": self.failed_or_errored,
            "skipped_or_xfailed": self.skipped,
        }


def parse_junit(path: Path) -> JUnitCounts:
    """Count pytest's JUnit XML; IncompleteResult unless the file is whole and agrees with
    itself: each <testsuite>'s failures, errors and skipped attributes equal what its
    <testcase> elements hold, and its tests attribute fits the cases (pytest counts a test
    whose teardown errored after its call twice, once if the call had failed)."""
    if path.is_symlink() or not path.is_file():
        raise IncompleteResult(f"{path.name}: no JUnit XML")
    try:
        root = ET.parse(path).getroot()
    except (ET.ParseError, OSError) as error:
        raise IncompleteResult(f"{path.name}: unreadable JUnit XML ({error})") from None
    if root.tag not in ("testsuite", "testsuites"):
        raise IncompleteResult(f"{path.name}: not JUnit XML")
    suites = [root] if root.tag == "testsuite" else root.findall("testsuite")
    if not suites:
        raise IncompleteResult(f"{path.name}: no <testsuite> in the JUnit XML")
    counts = JUnitCounts()
    for suite in suites:
        cases = suite.findall("testcase")
        children = {"failure": 0, "error": 0, "skipped": 0}
        for case in cases:
            kinds = {child.tag for child in case}
            for kind in children:
                children[kind] += len(case.findall(kind))
            if "failure" in kinds or "error" in kinds:
                counts.failed_or_errored += 1
            elif "skipped" in kinds:
                counts.skipped += 1
            else:
                counts.passed += 1
        try:
            tests = int(suite.attrib["tests"])
            declared = {
                "failure": int(suite.attrib["failures"]),
                "error": int(suite.attrib["errors"]),
                "skipped": int(suite.attrib.get("skipped", "0")),
            }
        except (KeyError, ValueError):
            raise IncompleteResult(f"{path.name}: a <testsuite> lacks its counts") from None
        if declared != children:
            raise IncompleteResult(f"{path.name}: the suite's counts disagree with its test cases")
        both = sum(1 for c in cases if c.find("failure") is not None and c.find("error") is not None)
        if not len(cases) - both <= tests <= len(cases) + children["error"]:
            raise IncompleteResult(f"{path.name}: the suite's test count disagrees with its test cases")
        counts.cases += len(cases)
    if counts.cases == 0:
        raise IncompleteResult(f"{path.name}: no test cases")
    return counts


# --- the per-test record (plugin/gt_evidence_plugin.py) ------------------------------------


@dataclass(frozen=True)
class TestResult:
    file: str
    function: str
    outcome: str  # passed, failed, error, skipped, xfailed, xpassed
    host: str | None
    hypothesis: dict[str, Any] | None


OUTCOMES = frozenset({"passed", "failed", "error", "skipped", "xfailed", "xpassed"})
FAILING = frozenset({"failed", "error"})


def read_record(path: Path) -> tuple[list[TestResult], dict[str, Any]]:
    """The plugin's record; IncompleteResult unless the session finished, every collected
    test has an outcome, and every name is safe."""
    if path.is_symlink() or not path.is_file():
        raise IncompleteResult(f"{path.name}: no per-test record (did the session finish?)")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise IncompleteResult(f"{path.name}: unreadable record ({error})") from None
    if not isinstance(data, dict) or data.get("version") != 1 or not isinstance(data.get("tests"), list):
        raise IncompleteResult(f"{path.name}: not a version 1 record")
    if data.get("exitstatus") not in PYTEST_COMPLETE:
        raise IncompleteResult(f"{path.name}: pytest ended with status {data.get('exitstatus')!r}")
    tests = data["tests"]
    if data.get("collected") != len(tests) or not tests:
        raise IncompleteResult(
            f"{path.name}: {len(tests)} outcomes for {data.get('collected')!r} collected tests"
        )
    results = []
    for row in tests:
        if not isinstance(row, dict):
            raise IncompleteResult(f"{path.name}: a malformed row")
        file, function, outcome, host = (
            row.get("file"),
            row.get("function"),
            row.get("outcome"),
            row.get("host"),
        )
        if not (isinstance(file, str) and SAFE_FILE.fullmatch(file)):
            raise IncompleteResult(f"{path.name}: a test file name is not a plain tests/ path")
        if not (isinstance(function, str) and SAFE_FUNCTION.fullmatch(function)):
            raise IncompleteResult(f"{path.name}: a test function name is not an identifier")
        if outcome not in OUTCOMES:
            raise IncompleteResult(f"{path.name}: a test has no outcome")
        if host is not None and not (isinstance(host, str) and SAFE_HOST.fullmatch(host)):
            host = None  # a host parameter that is not a host name is not a host
        hypothesis = row.get("hypothesis")
        if hypothesis is not None and not isinstance(hypothesis, dict):
            raise IncompleteResult(f"{path.name}: malformed Hypothesis statistics")
        results.append(TestResult(file, function, outcome, host, hypothesis))
    return results, data


def tally(results: Sequence[TestResult]) -> dict[str, int]:
    counts = {outcome: 0 for outcome in sorted(OUTCOMES)}
    for result in results:
        counts[result.outcome] += 1
    counts["total"] = len(results)
    return counts
