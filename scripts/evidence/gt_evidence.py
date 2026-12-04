"""Shared helpers for the readiness evidence scripts (scripts/evidence/).

Evidence is the envelope scripts/readiness_score.py reads from gates/evidence/<dim>.json:

    {"measured_on": "YYYY-MM-DD", "commit": "<sha>", "metrics": {...}, "details": {...}}

The scripts turn real results (pytest's JUnit XML, the per-test record that
plugin/gt_evidence_plugin.py writes, tool exit statuses) into evidence. Two kinds of
failure are kept apart:

- A measurement that broke its protocol raises ProtocolViolation: a result missing, cut
  short or inconsistent (IncompleteResult), a suite short of its baseline, a deselected
  or skipped test the protocol does not allow, the wrong seed or too few examples, a
  checkout with uncommitted changes, or a named suite that matched nothing
  (EvidenceDefinitionError). Then no evidence is written, and the script exits non-zero.
- A product failure (a failing test, a host that fails open, a type error) is a result:
  the evidence says so, and the script exits 1.

Before anything runs, the output file is claimed (claim_output): an earlier file there is
removed when it lies in gates/evidence/, and an existing path anywhere else is refused,
so a crashed, killed or interrupted run leaves no evidence at all. The new file is written
atomically, and only at the end of a complete run. `commit` is the checked-out HEAD, and
the checkout must be clean before and after the run.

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
import signal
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
TEST_COUNTS = ROOT / "gates" / "test_counts.json"
# The only directory these scripts ever delete a file in.
EVIDENCE_DIR = ROOT / "gates" / "evidence"
PLUGIN_DIR = Path(__file__).resolve().parent / "plugin"
PLUGIN = "gt_evidence_plugin"
RECORD_ENV = "GT_EVIDENCE_RECORD"
# Never inherited by a measured run: each changes what pytest selects or loads, or how
# Hypothesis draws. The scripts set what they need themselves.
UNSET_FOR_PYTEST = (
    "PYTEST_ADDOPTS",
    "PYTEST_PLUGINS",
    "PYTEST_DISABLE_PLUGIN_AUTOLOAD",
    "HYPOTHESIS_PROFILE",
    "GT_FUZZ_SEED",
    "GT_FUZZ_EXAMPLES",
)

# What a name in evidence may look like. Anything else is refused, not cleaned up.
SAFE_FILE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_/]*\.py")
SAFE_FUNCTION = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)?")
SAFE_HOST = re.compile(r"[a-z][a-z0-9-]{0,31}")
VERSION = re.compile(r"\d+\.\d+\.\d+[a-z0-9]*")
SHA = re.compile(r"[0-9a-f]{40}")
# pytest's exit statuses: 0 all passed, 1 some failed. 2 interrupted, 3 internal error,
# 4 usage error and 5 no tests collected are not a complete result.
PYTEST_COMPLETE = (0, 1)


class ProtocolViolation(Exception):
    """The measurement did not follow its protocol: no evidence may be written."""


class IncompleteResult(ProtocolViolation):
    """A result is missing, cut short or inconsistent."""


class EvidenceDefinitionError(ProtocolViolation):
    """A named suite matched no test: the evidence's definition is out of date."""


# --- thresholds, baselines and identity ---------------------------------------------------


def load_thresholds(path: Path = THRESHOLDS) -> dict[str, Any]:
    with path.open("rb") as handle:
        return tomllib.load(handle)


def load_test_counts(path: Path = TEST_COUNTS) -> dict[str, Any]:
    """gates/test_counts.json's suites; ProtocolViolation if it cannot be read."""
    try:
        suites = json.loads(path.read_text(encoding="utf-8"))["suites"]
        if not isinstance(suites, dict):
            raise TypeError("suites is not an object")
        return suites
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise ProtocolViolation(f"{path.name}: cannot read the baseline counts ({error!r})") from None


def today() -> dt.date:
    return dt.datetime.now(dt.UTC).date()


def _git(root: Path, *args: str) -> str | None:
    try:
        out = subprocess.run(
            ["git", "-C", str(root), *args], capture_output=True, text=True, timeout=60, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return out.stdout if out.returncode == 0 else None


def checkout(root: Path = ROOT) -> str:
    """The checked-out HEAD, the commit a measurement describes. ProtocolViolation when it
    cannot be named or the tree differs from it (uncommitted or untracked files; ignored
    files, gates/evidence/*.json among them, do not count)."""
    head = (_git(root, "rev-parse", "--verify", "HEAD") or "").strip()
    if not SHA.fullmatch(head):
        raise ProtocolViolation("not a git checkout: the commit measured cannot be named")
    status = _git(root, "status", "--porcelain=v1", "--untracked-files=all")
    if status is None:
        raise ProtocolViolation("git status failed: cannot tell whether the tree is the commit")
    changed = [line for line in status.splitlines() if line.strip()]
    if changed:
        raise ProtocolViolation(
            f"the checkout has {len(changed)} uncommitted or untracked paths: evidence would not "
            f"describe {head[:12]}; commit or remove them first"
        )
    return head


def commit_time(root: Path = ROOT) -> dt.datetime:
    """When HEAD was committed (its committer date); ProtocolViolation if git cannot say."""
    out = (_git(root, "show", "-s", "--format=%cI", "HEAD") or "").strip()
    try:
        when = dt.datetime.fromisoformat(out)
    except ValueError:
        raise ProtocolViolation("git cannot say when HEAD was committed") from None
    return when


# What a dimension's metrics alone say failed (gate.py reads it when a file's details carry
# no product_failures list, and adds it to any list they carry).
def metric_failures(dimension: str, metrics: Mapping[str, Any]) -> list[str]:
    found: list[str] = []

    def false(key: str, what: str) -> None:
        if metrics.get(key) is False:
            found.append(what)

    if dimension == "code_quality":
        failed = metrics.get("tests_failed")
        if isinstance(failed, (int, float)) and not isinstance(failed, bool) and failed > 0:
            found.append(f"{failed:g} test(s) failed")
        false("typecheck_ok", "the type check failed")
        false("lint_ok", "lint failed")
    elif dimension == "robustness":
        false("large_input_ok", "a large-input test failed")
        false("fuzz_ok", "a fuzz target failed")
        false("property_tests_ok", "a property test failed")
        closed, total = metrics.get("hosts_fail_closed"), metrics.get("hosts_total")
        if isinstance(closed, int) and isinstance(total, int) and closed < total:
            found.append(f"{total - closed} host(s) not fail-closed")
    elif dimension == "platform":
        green, required = metrics.get("cells_green"), metrics.get("cells_required")
        if isinstance(green, int) and isinstance(required, int) and green < required:
            found.append(f"{required - green} of {required} matrix cells not green")
    elif dimension == "docs":
        false("security_model_page", "the security-model page or its drift test failed")
    return found


def identity(tests_python: str) -> dict[str, str]:
    return {"tests_python": tests_python, "platform": sys.platform}


def reset_interrupt() -> None:
    """Started with SIGINT ignored (a background job), every child would inherit that and
    a test of Ctrl-C would fail for the way it was started. A handler, unlike an ignore,
    is reset to the default in the children."""
    if signal.getsignal(signal.SIGINT) == signal.SIG_IGN:
        signal.signal(signal.SIGINT, signal.default_int_handler)


# --- output --------------------------------------------------------------------------------


def _inside_evidence_dir(path: Path) -> bool:
    directory = EVIDENCE_DIR
    if directory.is_symlink() or not directory.is_dir() or path.parent.is_symlink():
        return False
    return path.parent.resolve() == directory.resolve()


def claim_output(path: Path) -> None:
    """Make sure no evidence survives at ``path`` from an earlier run, before measuring.
    In gates/evidence/ an earlier regular file is removed; anywhere else an existing path
    is refused (nothing outside gates/evidence/ is ever deleted), and so is a link."""
    if path.is_symlink():
        raise ProtocolViolation(f"{path} is a symbolic link; refusing to use it")
    if not path.exists():
        return
    if _inside_evidence_dir(path) and path.is_file():
        path.unlink()
        return
    raise ProtocolViolation(f"{path} exists outside gates/evidence/; remove it or name a new path")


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


def work_dir(parent: Path | None, prefix: str) -> Path:
    """A new, empty directory for one run's reports, so no report of an earlier run can be
    read as this one's."""
    if parent is not None:
        parent.mkdir(parents=True, exist_ok=True)
    return Path(tempfile.mkdtemp(prefix=prefix, dir=parent))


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
    unset: tuple[str, ...] = UNSET_FOR_PYTEST

    def describe(self) -> dict[str, Any]:
        """What ran, for the evidence's details (commands are ours; no paths of the run's
        temporary directory, which differ every time)."""
        argv = [a if not a.startswith("--junitxml=") else "--junitxml=<junit>" for a in self.argv]
        return {"name": self.name, "command": " ".join([Path(argv[0]).name, *argv[1:]])}


def ignored_settings(steps: Sequence[Step]) -> list[str]:
    """Settings in our environment that the measured runs will not see."""
    unset = {key for step in steps for key in step.unset}
    return sorted(key for key in unset if os.environ.get(key))


def run_step(step: Step) -> int:
    """Run ``step`` with its output going to ours; return its exit status. Our environment
    loses ``step.unset`` first; the step's own settings then apply, whatever their name."""
    env = dict(os.environ)
    for key in step.unset:
        env.pop(key, None)
    env.update(step.env)
    print(f"::group::{step.name}: {' '.join(step.argv)}", flush=True)
    try:
        completed = subprocess.run(step.argv, cwd=step.cwd, env=env, check=False)
    except (OSError, subprocess.SubprocessError) as error:
        # A step that cannot start (a missing uv, say) measured nothing: a protocol breach
        # (exit 2, nothing written), never a product failure.
        raise ProtocolViolation(f"{step.name} could not run ({type(error).__name__})") from None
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


@dataclass(frozen=True)
class JUnitCase:
    """One <testcase>. ``name`` (with its parameters) and ``reason`` are read only to match
    results and classify skips; neither is ever written into evidence."""

    file: str  # "tests/test_matrix.py", from pytest's dotted classname
    name: str  # "test_scenario[...]"
    outcome: str  # passed, failed (a failure or an error), skipped, xfailed
    reason: str  # a skip's or an xfail's message, "" otherwise

    @property
    def test(self) -> str:
        return f"{self.file}::{self.name}"


def junit_cases(path: Path) -> list[JUnitCase]:
    """Every test case of pytest's JUnit XML; IncompleteResult unless parse_junit finds the
    file whole and consistent."""
    parse_junit(path)
    root = ET.parse(path).getroot()
    suites = [root] if root.tag == "testsuite" else root.findall("testsuite")
    cases = []
    for suite in suites:
        for case in suite.findall("testcase"):
            classname, name = case.get("classname") or "", case.get("name") or ""
            if not classname or not name:
                raise IncompleteResult(f"{path.name}: a test case without a class or a name")
            kinds = {child.tag: child for child in case}
            reason = ""
            if "failure" in kinds or "error" in kinds:
                outcome = "failed"
            elif "skipped" in kinds:
                skipped = kinds["skipped"]
                outcome = "xfailed" if skipped.get("type") == "pytest.xfail" else "skipped"
                reason = skipped.get("message") or ""
            else:
                outcome = "passed"
            file, classes = split_classname(classname)
            cases.append(JUnitCase(file, "::".join([*classes, name]), outcome, reason))
    return cases


def split_classname(classname: str) -> tuple[str, list[str]]:
    """pytest's dotted classname as (test file, test classes): "tests.test_x.TestC" is
    tests/test_x.py and class TestC (a test class's name starts with an upper-case
    letter; a module's does not), so its case is "tests/test_x.py::TestC::test_y"."""
    parts = classname.split(".")
    first_class = next((i for i, part in enumerate(parts) if part[:1].isupper()), len(parts))
    if first_class == 0:
        raise IncompleteResult("a JUnit classname names no test file")
    return "/".join(parts[:first_class]) + ".py", parts[first_class:]


# --- the per-test record (plugin/gt_evidence_plugin.py) ------------------------------------


@dataclass(frozen=True)
class TestResult:
    file: str
    function: str
    outcome: str  # passed, failed, error, skipped, xfailed, xpassed
    host: str | None
    hypothesis: dict[str, Any] | None

    @property
    def name(self) -> str:
        return f"{self.file}::{self.function}"


OUTCOMES = frozenset({"passed", "failed", "error", "skipped", "xfailed", "xpassed"})
FAILING = frozenset({"failed", "error"})
# Not a measurement: a skip, or an xfail mark (a quarantined test), whatever its outcome.
NOT_MEASURED = frozenset({"skipped", "xfailed", "xpassed"})


@dataclass
class Record:
    results: list[TestResult]
    exitstatus: int
    python: str


def read_record(path: Path) -> Record:
    """The plugin's record; IncompleteResult unless the session finished, every collected
    test has an outcome and every name is safe; ProtocolViolation if pytest deselected a
    test or skipped a whole module at collection."""
    if path.is_symlink() or not path.is_file():
        raise IncompleteResult(f"{path.name}: no per-test record (did the session finish?)")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise IncompleteResult(f"{path.name}: unreadable record ({error})") from None
    if not isinstance(data, dict) or data.get("version") != 2 or not isinstance(data.get("tests"), list):
        raise IncompleteResult(f"{path.name}: not a version 2 record")
    if data.get("exitstatus") not in PYTEST_COMPLETE:
        raise IncompleteResult(f"{path.name}: pytest ended with status {data.get('exitstatus')!r}")
    tests = data["tests"]
    if data.get("collected") != len(tests) or not tests:
        raise IncompleteResult(
            f"{path.name}: {len(tests)} outcomes for {data.get('collected')!r} collected tests"
        )
    if data.get("deselected") != 0:
        raise ProtocolViolation(f"{path.name}: {data.get('deselected')!r} tests were deselected")
    if data.get("collect_skipped") != 0:
        raise ProtocolViolation(f"{path.name}: {data.get('collect_skipped')!r} modules were skipped whole")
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
            raise IncompleteResult(f"{path.name}: a test file name is not a plain relative path")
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
    python = data.get("python")
    return Record(
        results, data["exitstatus"], python if isinstance(python, str) and VERSION.fullmatch(python) else ""
    )


def check_run(status: int, record_path: Path, junit_path: Path) -> tuple[Record, JUnitCounts]:
    """One pytest run's record and JUnit XML, checked against its exit status and each
    other; IncompleteResult or ProtocolViolation if they are not one complete run."""
    if status not in PYTEST_COMPLETE:
        raise IncompleteResult(f"pytest exited {status}, not a complete run")
    record = read_record(record_path)
    if record.exitstatus != status:
        raise IncompleteResult("the record's exit status differs from pytest's")
    junit = parse_junit(junit_path)
    failing = sum(1 for r in record.results if r.outcome in FAILING)
    if junit.cases != len(record.results) or junit.failed_or_errored != failing:
        raise IncompleteResult("the JUnit XML and the per-test record disagree")
    if (status == 0) != (failing == 0):
        raise IncompleteResult(f"pytest exited {status} with {failing} failed or errored tests")
    return record, junit


def check_skips(results: Sequence[TestResult], allowed: Mapping[str, int], spare: int = 0) -> dict[str, int]:
    """Skipped and xfail-marked tests by test function; ProtocolViolation for any beyond
    ``allowed`` (test function -> how many may skip) and ``spare`` (any test)."""
    seen: dict[str, int] = {}
    for result in results:
        if result.outcome in NOT_MEASURED:
            seen[result.name] = seen.get(result.name, 0) + 1
    over = {
        name: count - allowed.get(name, 0) for name, count in seen.items() if count > allowed.get(name, 0)
    }
    if sum(over.values()) > spare:
        listed = ", ".join(f"{name} ({count})" for name, count in sorted(over.items()))
        raise ProtocolViolation(f"skipped or xfail-marked tests the protocol does not allow: {listed}")
    return dict(sorted(seen.items()))


def tally(results: Sequence[TestResult]) -> dict[str, int]:
    counts = {outcome: 0 for outcome in sorted(OUTCOMES)}
    for result in results:
        counts[result.outcome] += 1
    counts["total"] = len(results)
    return counts
