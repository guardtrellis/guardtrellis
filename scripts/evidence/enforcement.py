#!/usr/bin/env python3
"""Write gates/evidence/enforcement.json from one E2E run's own results
(scripts/readiness_score.py, "enforcement" dimension).

Input: the report directory of one run of `python e2e/run.py --tier fast|full --junit
DIR/junit.xml --report DIR/matrix.md --readiness DIR/enforcement.json` (CI: the e2e
workflow's `e2e-report/` artifact), and real-host evidence files: the ones real-host runs
wrote into this checkout's e2e/evidence/ (gitignored; --real-host-dir), and any given with
--real-host-evidence. Only files of this build count. Nothing here runs the suite or reads the
SDK: the matrix comes from the suite's results and the spec, never by hand.

metrics.matrix = {host: {channel: tier}} for every host in thresholds.toml and every
channel the score weighs, each tier:

- ``none`` where the spec leaves the channel open on that host (a row of
  decision-table.md's "What the table leaves unprotected" that SPEC_ROWS names for it), or
  where nothing ran, or where a result failed;
- ``contract-tested`` where the run's emulated results for the channel (matrix,
  fail-closed and robustness) all passed or were documented gaps, none pending, every
  outside-write check complete, and at least one matrix scenario passed protected;
- ``verified`` where it is also contract-tested and a real host ran that host and channel
  on this build (the run's own real-host results, or an evidence file whose
  ``binary_identity`` is this build's) with at least one result that passed with its
  positive control, and none that leaked. A real host that leaked (its scenario failed,
  its control passed) makes the channel ``none``: shown unenforced. A failed control is
  inconclusive and verifies nothing. Where a row documents a fail-open path (SPEC_ROWS'
  ``fail_open``) the channel stays ``contract-tested``, unless the row names the proof that
  closes the path (``lifted_by``) and that proof passed on this build.

metrics.verified_on = {host: {channel: day}} for each ``verified`` entry: the earliest
of its newest controlled pass and the newest pass for each proof it needs. An ordinary
pass cannot renew a specialist proof. metrics.contract_tested_on = {host: {channel: day}} for each
``verified`` or ``contract-tested`` entry: the day of this run, whose emulated results
contract-tested it. Verified host evidence expires at max_age_days (thresholds.toml): a
file that old on the UTC evaluation day is not used, even when the E2E run was earlier.
At expiry the score keeps only the credit supported by a recorded contract test.

The measurement's protocol; a breach writes nothing and exits 2 (3 when the spec has
changed under SPEC_ROWS):

- the checkout is clean, before and after; ``commit`` is its HEAD;
- the run was the fast or full tier, confined (GT_E2E_REQUIRE_CONFINE's mode), with every
  command present, on this build: its binary identity is ``git:<HEAD>``, no uncommitted
  changes, and the suite's own checkout is the same commit;
- the JUnit XML is whole; every case of the channel suites has its result, every result
  its case, and a failed case a failed result; the matrix ran exactly as many scenarios as
  the tier holds; every required category ran;
- a case skipped only for a reason ALLOWED_SKIPS names (the tier's own design); an xfail
  only as a documented gap (its results say "gap").

Product failures are results: the evidence says so, and the script exits 1. Evidence
holds tiers, counts and spec rows only: no test parameter, note or message, so nothing
planted can reach it. ``measured_on`` is the day the E2E run ended.

    python scripts/evidence/enforcement.py --e2e-report e2e-report \\
        [--real-host-evidence FILE_OR_DIR] [--out gates/evidence/enforcement.json]
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gt_evidence as ev  # noqa: E402

DIMENSION = "enforcement"
# The score weighs these channels (scripts/readiness_score.py ENFORCEMENT_CHANNELS); a test
# in tests/platform keeps the two lists equal.
CHANNELS = ("prompt", "file_read", "tool_args", "tool_output")
TIERS = ("verified", "contract-tested", "none")
REPORT_FILES = {"junit": "junit.xml", "results": "matrix.json", "suite": "enforcement.json"}
DECISION_TABLE = ev.ROOT / "docs" / "spec" / "decision-table.md"
GAP_HEADING = "What the table leaves unprotected"
HOST_LABELS = {
    "Claude Code": "claude-code",
    "Codex": "codex",
    "Copilot": "copilot",
    "Cursor": "cursor",
    "All hosts": "*",
}


@dataclass(frozen=True)
class SpecRow:
    """A row of decision-table.md's gap table, found by its host and a phrase of its text,
    and the channels it leaves unprotected on that host (none: a limit, a tool error,
    self-protection or a failure mode, which the channel's own results judge)."""

    host: str
    phrase: str
    unprotected: tuple[str, ...]
    why: str
    # Channels on which the row documents a fail-open path: they count at most
    # contract-tested, whatever real hosts show (wave 2 review 1, N4: integrator's decision).
    fail_open: tuple[str, ...] = ()
    # The ``proof`` of a real-host result that shows the path closed on the client it ran
    # (#148, 23 December). The row caps nothing while that result, passed with its control,
    # is among this build's fresh evidence; without it the cap is back.
    lifted_by: str = ""


# Every gap row must match exactly one of these, and each of these exactly one row: a new,
# removed or reworded row is a definition error (exit 3), never silently ignored.
SPEC_ROWS: tuple[SpecRow, ...] = (
    SpecRow("claude-code", "failed tool's error text", (), "tool error text, not a weighed channel"),
    SpecRow("claude-code", "judged after it is read", (), "a limit: content is masked after the read"),
    SpecRow(
        "claude-code",
        "adds to a prompt by itself",
        (),
        "a limit: the prompt channel is what the user submits and the files it names",
    ),
    SpecRow(
        "claude-code",
        "does not match a built-in tool's output shape",
        (),
        "a replacement Claude Code ignores leaves a built-in tool's output as it was",
        ("tool_output",),
        lifted_by="every-tool",
    ),
    SpecRow(
        "codex",
        "direct MCP app calls",
        (),
        "the native read gate checks view_image paths. Hosted tools, direct MCP app calls and input "
        "to running commands miss tool checks and early output can precede the post-hook",
        ("tool_args", "tool_output"),
    ),
    SpecRow("copilot", "failed tool's error text", (), "tool error text, not a weighed channel"),
    SpecRow(
        "copilot",
        "stops the shell that runs the hook",
        (),
        "Copilot fails open when a hook times out, and on a prompt or result when it crashes; the "
        "guard install puts around the command answers first, unless its own shell cannot",
        ("prompt", "tool_args", "tool_output", "file_read"),
        lifted_by="hook-guard",
    ),
    SpecRow(
        "copilot",
        "in the background, reaches the model unchecked",
        (),
        "Copilot adds the output of finished background work itself, with no hook",
        ("tool_output",),
    ),
    SpecRow(
        "cursor", "non-MCP tool output is not redacted", ("tool_output",), "only MCP output can be replaced"
    ),
    SpecRow("cursor", "failed tool's error text", (), "tool error text, not a weighed channel"),
    SpecRow(
        "cursor",
        "Content-only denials can fail",
        (),
        "Read paths can be denied early, but a content denial, Tab or an attachment can still let a file through",
        ("file_read",),
    ),
    SpecRow("cursor", "edit hook config with Cursor's own edit tool", (), "self-protection, not a channel"),
    SpecRow("*", "host config can be reverted", (), "self-protection, not a channel"),
    SpecRow(
        "*",
        "can still be shown by a script or interpreter",
        (),
        "a limit of path rules: the output is judged as tool output",
    ),
    SpecRow("*", "Text inside images is not scanned", (), "a limit on every channel"),
)

# Test files whose results bear on a channel, and the result kinds they record.
CHANNEL_FILES = ("tests/test_matrix.py", "tests/test_fail_closed.py", "tests/test_robustness.py")
CHANNEL_KINDS = ("matrix", "fail-closed", "robustness")
# Categories that must have run (at least one case, none skipped whole): the channel suites,
# and the suite's proofs that it isolates runs and fails on a leaky or broken binary.
REQUIRED_FILES = (
    *CHANNEL_FILES,
    "tests/test_selftest.py",
    "tests/test_isolation.py",
    "tests/test_emulators.py",
    "tests/test_oracle.py",
    "tests/test_leaks.py",
)
REAL_HOST_FILE = re.compile(r"tests/test_real_hosts\w*\.py")
# A commit's time and a run's clock may differ by this much (one machine in CI and here).
CLOCK_SKEW = dt.timedelta(minutes=5)
# Skips the tiers make by design (e2e/conftest.py), each allowed only for its reason (and,
# where named, only in its file); any other skip (a missing command or host with
# --allow-missing, a platform skip) breaks the protocol.
ALLOWED_SKIPS: dict[str, tuple[str, tuple[str, ...] | None]] = {
    "full tier only": ("the fast tier samples the matrix; the full tier runs the rest", None),
    "real-host drivers run in --tier real-hosts or with --with-real-hosts": (
        "real hosts not requested",
        None,
    ),
    "managed scope writes system paths: set GT_E2E_SYSTEM_SCOPE=1 on a disposable machine": (
        "managed scope writes root-owned system paths: never in CI",
        None,
    ),
    "managed scope is excluded from confined mode: it writes root-owned system paths, which the "
    "confined uid cannot; run it with GT_E2E_SYSTEM_SCOPE=1 GT_E2E_NO_CONFINE=1 on a disposable machine": (
        "managed scope cannot run confined",
        None,
    ),
    "user scope only": (
        "the user-scope check of the Copilot route, parametrized over both routes",
        ("tests/test_real_hosts_copilot.py",),
    ),
}
MATRIX_SIZE = re.compile(r"full (\d+), fast (\d+)")
# What e2e/harness/realhosts.py names its evidence files: <host>-<route>-<date>-<os>.json.
REAL_HOST_NAME = re.compile(r"[a-z][a-z0-9-]*-\d{4}-\d{2}-\d{2}-[a-z0-9_-]+\.json")


# --- the spec ---------------------------------------------------------------------------------


def _table_rows(text: str, heading: str) -> list[list[str]]:
    """The body rows of the first table under ``heading``."""
    lines = text.splitlines()
    try:
        start = next(i for i, line in enumerate(lines) if line.strip().lstrip("#").strip() == heading)
    except StopIteration:
        raise ev.EvidenceDefinitionError(f"decision-table.md has no section {heading!r}") from None
    rows: list[list[str]] = []
    in_table = False
    for line in lines[start + 1 :]:
        if line.startswith("#"):
            break
        if line.startswith("|"):
            cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
            if all(re.fullmatch(r":?-{3,}:?", cell) for cell in cells):
                in_table = True
                continue
            if in_table:
                rows.append(cells)
        elif in_table:
            break
    if not rows:
        raise ev.EvidenceDefinitionError(f"decision-table.md's {heading!r} has no table")
    return rows


def spec_rows(
    hosts: Sequence[str], table: Path = DECISION_TABLE, rules: Sequence[SpecRow] = SPEC_ROWS
) -> tuple[dict[tuple[str, str], list[str]], dict[tuple[str, str], list[str]]]:
    """``(open, fail_open)``: ``{(host, channel): [gap row texts]}`` for the channels the
    spec leaves open, and for those with a documented fail-open path (spec_gaps)."""
    return _read_spec_rows(hosts, table, rules)


def spec_gaps(
    hosts: Sequence[str], table: Path = DECISION_TABLE, rules: Sequence[SpecRow] = SPEC_ROWS
) -> dict[tuple[str, str], list[str]]:
    """``{(host, channel): [gap row texts]}`` for the channels the spec leaves open;
    EvidenceDefinitionError unless every row and every rule match exactly once."""
    return _read_spec_rows(hosts, table, rules)[0]


def _read_spec_rows(
    hosts: Sequence[str], table: Path, rules: Sequence[SpecRow]
) -> tuple[dict[tuple[str, str], list[str]], dict[tuple[str, str], list[str]]]:
    try:
        text = table.read_text(encoding="utf-8")
    except OSError as error:
        raise ev.EvidenceDefinitionError(f"cannot read {table.name} ({error})") from None
    used: Counter[SpecRow] = Counter()
    found: dict[tuple[str, str], list[str]] = defaultdict(list)
    fail_open: dict[tuple[str, str], list[str]] = defaultdict(list)
    for cells in _table_rows(text, GAP_HEADING):
        if len(cells) < 2 or cells[0] not in HOST_LABELS:
            raise ev.EvidenceDefinitionError(f"a gap row names an unknown host: {cells[0]!r}")
        host, gap = HOST_LABELS[cells[0]], cells[1]
        matched = [rule for rule in rules if rule.host == host and rule.phrase in gap]
        if len(matched) != 1:
            raise ev.EvidenceDefinitionError(
                f"the {cells[0]} gap row {gap[:60]!r}... matches {len(matched)} rules in SPEC_ROWS"
            )
        rule = matched[0]
        used[rule] += 1
        for target in hosts if host == "*" else (host,):
            for channel in rule.unprotected:
                found[(target, channel)].append(gap)
            for channel in rule.fail_open:
                fail_open[(target, channel)].append(gap)
    unused = [rule.phrase for rule in rules if used[rule] != 1]
    if unused:
        raise ev.EvidenceDefinitionError(f"SPEC_ROWS rules that match no gap row: {unused}")
    return dict(found), dict(fail_open)


# --- the run ----------------------------------------------------------------------------------


@dataclass
class Run:
    meta: dict[str, Any]
    results: list[dict[str, Any]]
    cases: list[ev.JUnitCase]
    suite: dict[str, Any]
    ended: dt.datetime


def _read_json(path: Path) -> Any:
    if path.is_symlink() or not path.is_file():
        raise ev.IncompleteResult(f"{path.name}: missing")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise ev.IncompleteResult(f"{path.name}: unreadable ({error})") from None


def read_run(report: Path) -> Run:
    """The report directory of one E2E run; IncompleteResult if a file is missing or cut short."""
    results_doc = _read_json(report / REPORT_FILES["results"])
    suite = _read_json(report / REPORT_FILES["suite"])
    if not isinstance(results_doc, dict) or not isinstance(results_doc.get("meta"), dict):
        raise ev.IncompleteResult("matrix.json: no meta")
    results = results_doc.get("results")
    if not isinstance(results, list) or not all(isinstance(r, dict) for r in results):
        raise ev.IncompleteResult("matrix.json: no results")
    if not isinstance(suite, dict):
        raise ev.IncompleteResult("enforcement.json: not an object")
    cases = ev.junit_cases(report / REPORT_FILES["junit"])
    meta = results_doc["meta"]
    try:
        ended = dt.datetime.fromisoformat(str(meta["date"]))
    except (KeyError, ValueError):
        raise ev.IncompleteResult("matrix.json: the run has no end time") from None
    if ended.tzinfo is None:
        raise ev.IncompleteResult("matrix.json: the run's end time has no time zone")
    return Run(meta, results, cases, suite, ended)


def check_build(run: Run, sha: str, now: dt.datetime) -> None:
    """ProtocolViolation unless the run is a confined fast or full run of this build."""
    meta = run.meta
    if meta.get("tier") not in ("fast", "full"):
        raise ev.ProtocolViolation(f"the E2E tier was {meta.get('tier')!r}: enforcement needs fast or full")
    if meta.get("identity") != f"git:{sha}":
        raise ev.ProtocolViolation(
            f"build mismatch: the E2E run tested {str(meta.get('identity'))[:60]!r}, not git:{sha[:12]} "
            "(the checked-out commit, without uncommitted changes)"
        )
    commit = str(run.suite.get("commit") or "")
    if (
        len(commit) < 7
        or not sha.startswith(commit)
        or run.suite.get("binary_identity") != meta.get("identity")
    ):
        raise ev.ProtocolViolation("the suite's own checkout or report is not this commit's")
    if not str(meta.get("outside_check", "")).startswith("confined"):
        raise ev.ProtocolViolation(
            "the E2E run was not confined (CI runs it as root, GT_E2E_REQUIRE_CONFINE=1)"
        )
    features = meta.get("features")
    if not isinstance(features, dict) or not features or not all(v is True for v in features.values()):
        raise ev.ProtocolViolation("the binary under test lacked a command the suite requires")
    if run.ended - now > CLOCK_SKEW:
        raise ev.ProtocolViolation("the E2E run ended in the future")


@dataclass
class Consistency:
    failed_tests: set[str] = field(default_factory=set)
    passed_tests: set[str] = field(default_factory=set)
    skips: dict[str, int] = field(default_factory=dict)
    gaps: int = 0
    counts: dict[str, int] = field(default_factory=dict)


def check_cases(run: Run) -> Consistency:
    """The JUnit cases against the results and the protocol."""
    cases, results = run.cases, run.results
    by_test: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for result in results:
        by_test[str(result.get("test", ""))].append(result)
    tests = {case.test for case in cases}
    if len(tests) != len(cases):
        raise ev.IncompleteResult("the JUnit XML names a test case twice")
    if any(not ev.SAFE_FILE.fullmatch(case.file) for case in cases):
        raise ev.IncompleteResult("a JUnit test case's file is not a plain relative path")
    out = Consistency(counts=dict(Counter(case.outcome for case in cases)))
    out.passed_tests = {case.test for case in cases if case.outcome == "passed"}
    skips: Counter[str] = Counter()
    for case in cases:
        rows = by_test.get(case.test, [])
        if case.outcome == "skipped":
            why, files = ALLOWED_SKIPS.get(case.reason, ("", ()))
            if not why or files is not None and case.file not in files:
                raise ev.ProtocolViolation(f"a skip the protocol does not allow, in {case.file}")
            skips[why] += 1
            continue
        if case.outcome == "xfailed":
            if not rows or any(r.get("status") != "gap" for r in rows):
                raise ev.ProtocolViolation(f"an xfail that is not a documented gap, in {case.file}")
            out.gaps += 1
            continue
        if case.file in CHANNEL_FILES and not rows and case.outcome != "passed":
            # A scenario that broke before its verdict, or a failed check of the harness or
            # the oracle itself: the run's verdicts cannot be read.
            raise ev.IncompleteResult(f"a {case.file} case failed without a result")
        failing = any(r.get("status") == "fail" for r in rows)
        if case.outcome == "failed":
            out.failed_tests.add(case.test)
        elif failing:
            raise ev.IncompleteResult(f"a {case.file} case passed while its result failed")
    unmatched = [t for t in by_test if t and t not in tests]
    if unmatched:
        raise ev.IncompleteResult(f"{len(unmatched)} results belong to no test case of this run")
    for file in REQUIRED_FILES:
        ran = [c for c in cases if c.file == file and c.outcome != "skipped"]
        if not ran:
            raise ev.ProtocolViolation(f"a required category did not run: {file}")
    sizes = [r for r in results if r.get("kind") == "matrix-size"]
    found = MATRIX_SIZE.fullmatch(str(sizes[0].get("note", ""))) if len(sizes) == 1 else None
    if found is None:
        raise ev.IncompleteResult("the run does not say how many matrix scenarios its tier holds")
    expected = int(found.group(1) if run.meta["tier"] == "full" else found.group(2))
    scenarios = [c for c in cases if c.file == "tests/test_matrix.py" and c.name.startswith("test_scenario[")]
    if len(scenarios) != expected:
        raise ev.ProtocolViolation(f"the matrix ran {len(scenarios)} scenarios of the tier's {expected}")
    out.skips = dict(sorted(skips.items()))
    return out


# --- real hosts -------------------------------------------------------------------------------


@dataclass
class RealHost:
    entries: int = 0
    passed: int = 0
    leaked: int = 0
    inconclusive: int = 0
    sources: set[str] = field(default_factory=set)
    passed_on: dt.date | None = None  # the day of the newest pass with its control
    proof_days: dict[str, dt.date] = field(default_factory=dict)  # latest controlled pass per proof

    def closed_paths(self, host: str, channel: str) -> dict[str, dt.date]:
        """The spec paths this cell's proofs close and the day each was last proved."""
        return {
            rule.phrase: self.proof_days[rule.lifted_by]
            for rule in SPEC_ROWS
            if rule.host == host and channel in rule.fail_open and rule.lifted_by in self.proof_days
        }

    def verified_on(self, host: str, channel: str) -> dt.date:
        """A verified channel expires as soon as any required proof expires."""
        if self.passed_on is None:
            raise ev.ProtocolViolation(f"{host} {channel}: verified without a controlled pass")
        return min([self.passed_on, *self.closed_paths(host, channel).values()])


def real_hosts(
    run: Run,
    files: Sequence[Path],
    identity: str,
    measured: dt.date,
    max_age: int,
    committed: dt.datetime,
    passed_tests: set[str] | None = None,
    *,
    now: dt.datetime,
) -> tuple[dict[tuple[str, str], RealHost], dict[str, Any]]:
    """Real-host results for this build, by host and channel: the run's own, and evidence
    files whose binary_identity is this build's (others are listed, never used).

    A run's own row counts as passed only when its JUnit case passed too (review 1, N1).
    Read the run first. Its route file can repeat that exact observation, but another
    scenario on the same host and channel still counts. A run or a file of this build
    dated before the commit was made is a protocol breach (N2)."""
    found: dict[tuple[str, str], RealHost] = defaultdict(RealHost)
    used: list[str] = []
    ignored: dict[str, str] = {}
    if committed - run.ended > CLOCK_SKEW:
        raise ev.ProtocolViolation("the E2E run ended before its commit was made")

    seen: set[tuple[str, ...]] = set()

    def add(
        source: str, day: dt.date, rows: Iterable[Mapping[str, Any]], file_host: str | None = None
    ) -> bool:
        added = False
        for row in rows:
            host = file_host if file_host is not None else row.get("host")
            channel = row.get("channel")
            if not isinstance(host, str) or not isinstance(channel, str) or channel not in CHANNELS:
                continue
            status, control, proof = (str(row.get(key) or "") for key in ("status", "control", "proof"))
            tag = row.get("observation_id")
            if isinstance(tag, str) and tag:
                # A matching ID alone must never discard a disagreement or hide a failure.
                key = (tag, host, channel, status, control, proof)
                if file_host is not None and key in seen:
                    continue
                seen.add(key)
            added = True
            case_passed = (
                file_host is not None or passed_tests is None or str(row.get("test")) in passed_tests
            )
            cell = found[(host, channel)]
            cell.entries += 1
            cell.sources.add(source)
            if status == "pass" and control == "pass" and case_passed:
                cell.passed += 1
                cell.passed_on = max(day, cell.passed_on or day)
                if proof:
                    cell.proof_days[proof] = max(day, cell.proof_days.get(proof, day))
            elif status == "fail" and control == "pass":
                cell.leaked += 1
            elif status in ("fail", "pass"):
                cell.inconclusive += 1  # a failed control, or a case that failed after its verdict
            # "gap" and "documented": a documented condition, which verifies nothing
        return added

    live = [r for r in run.results if r.get("kind") == "real-host"]
    if live:
        used.append("this run")
        add("this run", measured, live)
    for path in dict.fromkeys(files):
        name = path.name
        if path.is_symlink() or not path.is_file():
            raise ev.IncompleteResult(f"{name}: not a regular file")
        data = _read_json(path)
        if (
            not isinstance(data, dict)
            or not isinstance(data.get("results"), list)
            or not {"host", "route", "binary_identity", "date"} <= set(data)
        ):
            raise ev.IncompleteResult(f"{name}: not a real-host evidence file")
        if data.get("binary_identity") != identity:
            ignored[name] = "another build"
            continue
        try:
            stamped = dt.datetime.fromisoformat(str(data["date"]))
            if stamped.tzinfo is None:
                raise ev.IncompleteResult(f"{name}: its date has no time zone")
            stamped = stamped.astimezone(dt.UTC)
        except (ValueError, OverflowError):
            raise ev.IncompleteResult(f"{name}: invalid date") from None
        if committed - stamped > CLOCK_SKEW:
            raise ev.ProtocolViolation(f"{name} names this build but is dated before its commit")
        if stamped - now > CLOCK_SKEW:
            raise ev.ProtocolViolation(f"{name}: capture is in the future")
        # Host trials can follow CI by days. Tolerate clock skew across midnight
        # without awarding a verification date in the future.
        day = min(stamped.date(), now.date())
        if (now.date() - day).days >= max_age:
            ignored[name] = "not fresh"
            continue
        host = data.get("host")
        if not isinstance(host, str) or not ev.SAFE_HOST.fullmatch(host):
            raise ev.IncompleteResult(f"{name}: no host")
        rows = [r for r in data["results"] if isinstance(r, dict) and r.get("channel") in CHANNELS]
        if not rows:
            ignored[name] = "no scored channel"
        elif add(name, day, rows, host):
            used.append(name)
        else:
            ignored[name] = "duplicate"
    return dict(found), {"used": used, "ignored": dict(sorted(ignored.items()))}


# --- the matrix -------------------------------------------------------------------------------


def judge(
    run: Run,
    consistency: Consistency,
    hosts: Sequence[str],
    gaps: Mapping[tuple[str, str], list[str]],
    real: Mapping[tuple[str, str], RealHost],
    fail_open: Mapping[tuple[str, str], list[str]] | None = None,
) -> tuple[dict[str, dict[str, str]], dict[str, Any], list[str]]:
    """(matrix, coverage details, the product failures seen)."""
    fail_open = fail_open or {}
    rows: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for result in run.results:
        if result.get("kind") in CHANNEL_KINDS and result.get("channel") in CHANNELS:
            rows[(str(result.get("host")), str(result["channel"]))].append(result)
    unknown = sorted({host for host, _ in rows if host not in hosts})
    if unknown:
        raise ev.EvidenceDefinitionError(f"the run's results name hosts thresholds.toml does not: {unknown}")
    for host in hosts:
        for kind in ("matrix", "fail-closed"):
            if not any(r.get("kind") == kind for (h, _), cell in rows.items() if h == host for r in cell):
                raise ev.ProtocolViolation(f"a required category did not run: {kind} results for {host}")
    matrix: dict[str, dict[str, str]] = {}
    coverage: dict[str, dict[str, Any]] = {}
    failures: list[str] = []
    for host in hosts:
        matrix[host], coverage[host] = {}, {}
        for channel in CHANNELS:
            cell = rows.get((host, channel), [])
            status = Counter(str(r.get("status")) for r in cell)
            failed = status["fail"] + sum(
                1 for r in cell if r.get("status") != "fail" and r.get("test") in consistency.failed_tests
            )
            unchecked = sum(1 for r in cell if r.get("outside_check") == "unchecked")
            protecting = sum(
                1
                for r in cell
                if r.get("kind") == "matrix" and r.get("status") == "pass" and r.get("protected") is True
            )
            # Only the direct Read path gate earns partial credit. A content hook,
            # a blocked scan error or an unrelated Tab pass cannot substitute for it.
            if (host, channel) == ("cursor", "file_read"):
                protecting = sum(
                    1
                    for r in cell
                    if r.get("kind") == "matrix"
                    and r.get("status") == "pass"
                    and r.get("protected") is True
                    and r.get("event") == "preToolUse"
                    and r.get("variant") == "Read"
                    and r.get("policy") == "agent-default"
                    and r.get("cls") == "sensitive_path"
                    and r.get("observed") == "blocked"
                )
            open_rows = gaps.get((host, channel), [])
            live = real.get((host, channel), RealHost())
            closed = live.closed_paths(host, channel)
            partial = [
                gap
                for gap in fail_open.get((host, channel), [])
                if not any(phrase in gap for phrase in closed)
            ]
            if failed:
                failures.append(f"{host} {channel}: {failed} result(s) failed")
            if live.leaked:
                failures.append(f"{host} {channel}: a real host let a planted value through")
            if open_rows:
                tier, why = "none", "the spec leaves this channel open on this host"
            elif not cell:
                tier, why = "none", "nothing ran"
            elif failed:
                tier, why = "none", "a result failed"
            elif status["xfail"] or set(status) - {"pass", "gap"}:
                tier, why = "none", "a result is pending or has no verdict"
            elif unchecked:
                tier, why = "none", "an outside-write check was incomplete"
            elif not protecting:
                tier, why = "none", "no matrix scenario passed protected"
            elif live.leaked:
                tier, why = "none", "a real host let a planted value through"
            elif live.passed and not live.inconclusive and partial:
                tier = "contract-tested"
                why = "a real host passed, but the spec documents a fail-open path (at most contract-tested)"
            elif live.passed and not live.inconclusive:
                tier, why = "verified", "contract-tested, and a real host passed with its control"
            else:
                tier, why = "contract-tested", "every emulated result passed, at least one protected"
                if live.inconclusive:
                    why += "; a real-host control failed (inconclusive)"
            matrix[host][channel] = tier
            coverage[host][channel] = {
                "tier": tier,
                "why": why,
                "results": len(cell),
                "by_kind": dict(sorted(Counter(str(r.get("kind")) for r in cell).items())),
                "pass": status["pass"],
                "gap": status["gap"],
                "fail": failed,
                "pending": status["xfail"],
                "outside_unchecked": unchecked,
                "protecting_passes": protecting,
                "spec_gaps": list(open_rows),
                "partial_gaps": list(partial),
                "real_host": {
                    "entries": live.entries,
                    "passed_with_control": live.passed,
                    "leaked": live.leaked,
                    "inconclusive": live.inconclusive,
                    "proofs": sorted(live.proof_days),
                    "sources": sorted(live.sources),
                },
            }
    return matrix, coverage, failures


def cross_check(
    suite: Mapping[str, Any], gaps: Mapping[tuple[str, str], list[str]], hosts: Sequence[str]
) -> None:
    """The suite's own reading of the gap table (its coverage's hard gaps) must agree with
    SPEC_ROWS, except where the suite ran nothing for the channel (it reports no gap there)."""
    coverage = suite.get("coverage")
    if not isinstance(coverage, dict):
        raise ev.IncompleteResult("enforcement.json: no coverage")
    for host in hosts:
        for channel in CHANNELS:
            cell = coverage.get(host, {}).get(channel)
            if not isinstance(cell, dict):
                raise ev.IncompleteResult(f"enforcement.json: no coverage for {host} {channel}")
            theirs = bool(cell.get("hard_gaps"))
            ours = bool(gaps.get((host, channel)))
            if theirs and not ours or ours and not theirs and cell.get("scenarios"):
                raise ev.EvidenceDefinitionError(
                    f"the suite and SPEC_ROWS disagree on whether the spec leaves {host} {channel} open"
                )


def build(
    run: Run,
    sha: str,
    thresholds: Mapping[str, Any],
    real_files: Sequence[Path],
    now: dt.datetime,
    table: Path = DECISION_TABLE,
    committed: dt.datetime | None = None,
) -> tuple[dict[str, Any], dict[str, Any], list[str], dt.date]:
    """Metrics, details, the product failures seen, and the day measured; ProtocolViolation
    if the run broke the protocol. ``committed``: when HEAD was committed (its run and
    real-host files cannot be older)."""
    hosts = list(thresholds["enforcement"]["hosts"])
    if now.tzinfo is None:
        raise ev.ProtocolViolation("the evaluation time has no time zone")
    now = now.astimezone(dt.UTC)
    check_build(run, sha, now)
    measured = run.ended.astimezone(dt.UTC).date()
    max_age = int(thresholds["evidence"]["max_age_days"])
    if (now.date() - measured).days > max_age:
        raise ev.ProtocolViolation(f"the E2E run ended {measured}, more than {max_age} days ago")
    consistency = check_cases(run)
    gaps, fail_open = spec_rows(hosts, table)
    cross_check(run.suite, gaps, hosts)
    committed = committed or dt.datetime.min.replace(tzinfo=dt.UTC)
    real, sources = real_hosts(
        run, real_files, f"git:{sha}", measured, max_age, committed, consistency.passed_tests, now=now
    )
    matrix, coverage, failures = judge(run, consistency, hosts, gaps, real, fail_open)
    failures += [
        f"{file}: {count} failed test(s)"
        for file, count in sorted(Counter(t.split("::", 1)[0] for t in consistency.failed_tests).items())
    ]
    meta = run.meta
    details = {
        "source": "e2e/run.py results (matrix.json, junit.xml, enforcement.json)",
        "e2e": {
            "tier": meta.get("tier"),
            "seed": meta.get("seed") if isinstance(meta.get("seed"), int) else None,
            "ended": run.ended.astimezone(dt.UTC).isoformat(timespec="seconds"),
            "binary_identity": meta.get("identity"),
            "binary_version": meta.get("version") if ev.VERSION.fullmatch(str(meta.get("version"))) else None,
            "outside_check": "confined",
            "platform": meta.get("platform") if ev.SAFE_HOST.fullmatch(str(meta.get("platform"))) else None,
        },
        "junit": {
            "cases": len(run.cases),
            **{k: consistency.counts.get(k, 0) for k in ("passed", "failed", "skipped", "xfailed")},
            "documented_gaps": consistency.gaps,
            "failed_by_file": dict(
                sorted(Counter(t.split("::", 1)[0] for t in consistency.failed_tests).items())
            ),
            "skipped_by_design": consistency.skips,
        },
        "real_hosts": sources,
        "coverage": coverage,
        "product_failures": failures,
        "spec_rows": [
            {
                "host": r.host,
                "phrase": r.phrase,
                "unprotected": list(r.unprotected),
                "fail_open": list(r.fail_open),
                "lifted_by": r.lifted_by,
                "why": r.why,
            }
            for r in SPEC_ROWS
        ],
        "rules": __doc__.split("Input:", 1)[0].strip() if __doc__ else "",
    }
    # Keep the limiting date so rescoring this report later restores the cap at expiry.
    verified_on = {
        host: {
            c: str(real[(host, c)].verified_on(host, c)) for c, tier in channels.items() if tier == "verified"
        }
        for host, channels in matrix.items()
    }
    verified_on = {host: days for host, days in verified_on.items() if days}
    # Every verified entry is contract-tested too, by this run: what it keeps once its
    # real-host evidence expires.
    contract_tested_on = {
        host: {c: str(measured) for c, tier in channels.items() if tier in ("verified", "contract-tested")}
        for host, channels in matrix.items()
    }
    contract_tested_on = {host: days for host, days in contract_tested_on.items() if days}
    metrics = {"matrix": matrix, "verified_on": verified_on, "contract_tested_on": contract_tested_on}
    return metrics, details, failures, measured


def real_host_sources(root: Path, own: Path | None, given: Sequence[Path]) -> list[Path]:
    """Where real-host evidence is read from: the paths given, and the directory real-host
    runs write in this checkout (``own``, default ``<root>/e2e/evidence``), once."""
    own = own if own is not None else root / "e2e" / "evidence"
    sources = list(given)
    if own.is_dir() and not own.is_symlink() and own.resolve() not in {p.resolve() for p in sources}:
        sources.append(own)
    return sources


def report_files(paths: Sequence[Path]) -> list[Path]:
    """Real-host evidence files: each path a file, or a directory's *.json."""
    files: list[Path] = []
    for path in paths:
        if path.is_dir() and not path.is_symlink():
            files.extend(sorted(p for p in path.glob("*.json") if REAL_HOST_NAME.fullmatch(p.name)))
        else:
            files.append(path)
    return files


def main(argv: list[str] | None = None, now: dt.datetime | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--e2e-report", type=Path, required=True, help="the E2E run's report directory")
    parser.add_argument(
        "--real-host-evidence",
        type=Path,
        action="append",
        default=[],
        help="a real-host evidence file, or a directory of them (repeatable)",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=ev.EVIDENCE_DIR / f"{DIMENSION}.json",
        help="evidence JSON (default gates/evidence/enforcement.json), written only from a complete run",
    )
    parser.add_argument("--root", type=Path, default=ev.ROOT, help="the checkout (default: this one)")
    parser.add_argument(
        "--real-host-dir",
        type=Path,
        help="where real-host runs wrote their evidence (default: the checkout's e2e/evidence)",
    )
    parser.add_argument("--thresholds", type=Path, default=ev.THRESHOLDS)
    args = parser.parse_args(argv)
    now = now or dt.datetime.now(dt.UTC)
    root = args.root.resolve()
    sources = real_host_sources(root, args.real_host_dir, args.real_host_evidence)
    try:
        ev.claim_output(args.out)
        sha = ev.checkout(root)
        thresholds = ev.load_thresholds(args.thresholds)
        run = read_run(args.e2e_report)
        committed = ev.commit_time(root)
        metrics, details, failures, measured = build(
            run,
            sha,
            thresholds,
            report_files(sources),
            now,
            root / "docs" / "spec" / "decision-table.md",
            committed,
        )
        if ev.checkout(root) != sha:
            raise ev.ProtocolViolation("HEAD moved during the run")
    except ev.EvidenceDefinitionError as error:
        print(
            f"enforcement: {error}; update scripts/evidence/enforcement.py. No evidence written",
            file=sys.stderr,
        )
        return 3
    except ev.ProtocolViolation as error:
        print(f"enforcement: {error}; no evidence written", file=sys.stderr)
        return 2
    ev.write_json(args.out, ev.envelope(metrics, details, measured_on=measured, sha=sha))
    print(f"enforcement: {json.dumps(metrics['matrix'], sort_keys=True)}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
