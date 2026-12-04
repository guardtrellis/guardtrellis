#!/usr/bin/env python3
"""Write gates/evidence/docs.json (scripts/readiness_score.py, "docs" dimension).

Metrics:

- hosts_supported: the hosts with a quickstart (QUICKSTARTS: Claude Code, Codex, Copilot,
  Cursor, VS Code), whatever ran;
- quickstarts_tested: those whose page's test ran and passed on this build: the E2E
  suite's tests/test_quickstarts.py (it runs the page's own commands, verbatim, in a
  confined sandbox, then the page's try step through the hooks they installed), read from
  one E2E run's report directory as scripts/evidence/enforcement.py reads it. A page with
  a step only a real host can take (REAL_HOST_STEPS: Codex's trust step) counts only when
  the run also passed that step on the real host (--with-real-hosts);
- security_model_page: docs/security-model.md exists and its drift test
  (tests/platform/test_security_model.py) ran here, on this commit, and passed whole.

The protocol (any breach writes nothing and exits 2; 3 when QUICKSTARTS names a host whose
page the suite does not test, or the reverse):

- the checkout is clean, before and after; ``commit`` is its HEAD;
- the E2E run is a confined fast or full run of this build (enforcement.check_build), its
  JUnit XML whole, each quickstart case with its result and none skipped;
- the drift test's pytest run is complete (record and JUnit XML agree, nothing deselected
  or skipped), with GT_REQUIRE_SPEC=1 so a missing module fails instead of skipping.

A page whose test failed, or that has none, counts as untested: honest evidence, exit 1.
Evidence holds host names, counts and test file names only.

    python scripts/evidence/docs.py --e2e-report e2e-report [--out gates/evidence/docs.json]
"""

from __future__ import annotations

import argparse
import datetime as dt
import os
import shutil
import sys
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import enforcement  # noqa: E402
import gt_evidence as ev  # noqa: E402

DIMENSION = "docs"
# Every supported host has a quickstart page; a test may exist for some only (VS Code's
# steps after the install are editor commands, which no test here can run).
QUICKSTARTS: dict[str, str] = {
    "claude-code": "docs/quickstart/claude-code.md",
    "codex": "docs/quickstart/codex.md",
    "copilot": "docs/quickstart/copilot.md",
    "cursor": "docs/quickstart/cursor.md",
    "vscode": "docs/quickstart/vscode.md",
}
UNTESTABLE = {
    "vscode": "its steps after the install are editor commands; VS Code cannot run in the test environment"
}
QUICKSTART_FILE = "tests/test_quickstarts.py"
QUICKSTART_TEST = "test_quickstart_runs_as_written_and_blocks_the_secret"
# Pages whose host-side step only a real host can exercise, and the test that does (wave 2
# review 1, N5): the Codex page's trust step (/hooks) on the real Codex CLI.
REAL_HOST_STEPS = {
    "codex": ("test_codex_quickstart_blocks_on_real_codex_after_its_trust_step", "its trust step")
}
NOT_EXERCISED = (
    "host restarts and new sessions (Claude Code's new session, Cursor's restart) are not "
    "exercised: the try step goes through the host's emulator, which reads the hooks at once"
)
SECURITY_PAGE = "docs/security-model.md"
DRIFT_TEST = "tests/platform/test_security_model.py"


def judge_quickstarts(run: enforcement.Run) -> tuple[dict[str, dict[str, Any]], set[str], list[str]]:
    """Per host: whether its quickstart test passed in this run (and its real-host step,
    where REAL_HOST_STEPS names one); the hosts tested; and the product failures seen."""
    cases = {c.test: c for c in run.cases if c.file == QUICKSTART_FILE}
    if not cases:
        raise ev.ProtocolViolation(f"a required category did not run: {QUICKSTART_FILE}")
    rows = [r for r in run.results if r.get("kind") == "quickstart"]
    tested_hosts = {str(r.get("host")) for r in rows}
    expected = set(QUICKSTARTS) - set(UNTESTABLE)
    if tested_hosts != expected:
        raise ev.EvidenceDefinitionError(
            f"the suite tests the quickstarts of {sorted(tested_hosts)}, "
            f"QUICKSTARTS expects {sorted(expected)}"
        )
    for case in cases.values():
        real_host_step = any(case.name.startswith(test) for test, _ in REAL_HOST_STEPS.values())
        if case.outcome in ("skipped", "xfailed") and not (real_host_step and case.outcome == "skipped"):
            raise ev.ProtocolViolation(f"a {QUICKSTART_FILE} case was skipped")
    found: dict[str, dict[str, Any]] = {}
    passed: set[str] = set()
    failures: list[str] = []
    for host in QUICKSTARTS:
        if host in UNTESTABLE:
            found[host] = {"page": QUICKSTARTS[host], "tested": False, "why": UNTESTABLE[host]}
            continue
        mine = [r for r in rows if r.get("host") == host]
        if len(mine) != 1 or mine[0].get("page") != QUICKSTARTS[host]:
            raise ev.IncompleteResult(f"the run holds {len(mine)} quickstart results for {host}")
        case = cases.get(str(mine[0].get("test")))
        if case is None or not case.name.startswith(QUICKSTART_TEST + "["):
            raise ev.IncompleteResult(f"the {host} quickstart result has no test case in this run")
        ok = mine[0].get("status") == "pass" and case.outcome == "passed"
        if mine[0].get("status") == "fail" and case.outcome == "passed":
            raise ev.IncompleteResult(f"the {host} quickstart case passed while its result failed")
        why = "its test ran the page's commands and blocked the secret" if ok else "its test failed"
        if not ok:
            failures.append(f"{host}: its quickstart test failed")
        if ok and host in REAL_HOST_STEPS:
            test, step = REAL_HOST_STEPS[host]
            extra = [r for r in run.results if r.get("kind") == "quickstart-trust" and r.get("host") == host]
            extra_case = cases.get(str(extra[0].get("test"))) if len(extra) == 1 else None
            if extra_case is None or not extra_case.name.startswith(test):
                ok, why = (
                    False,
                    f"{step} needs a real-host run (--with-real-hosts), which this run did not make",
                )
            elif extra[0].get("status") == "pass" and extra_case.outcome == "passed":
                why += f", and {step} on the real host"
            else:
                ok, why = False, f"{step} failed on the real host"
                failures.append(f"{host}: {step} failed on the real host")
        if ok:
            passed.add(host)
        found[host] = {"page": QUICKSTARTS[host], "tested": ok, "why": why}
    return found, passed, failures


def plan(root: Path, uv: str, work: Path) -> ev.Step:
    return ev.Step(
        "pytest-security-model",
        [
            uv,
            "run",
            "--frozen",
            "--project",
            "sdk",
            "python",
            "-m",
            "pytest",
            "-q",
            "-p",
            "no:cacheprovider",
            "-p",
            ev.PLUGIN,
            f"--junitxml={work / 'security-model.xml'}",
            DRIFT_TEST,
        ],
        root,
        {
            ev.RECORD_ENV: str(work / "security-model-record.json"),
            "PYTHONPATH": str(ev.PLUGIN_DIR),
            "GT_REQUIRE_SPEC": "1",
        },
    )


def judge_security_page(root: Path, record: ev.Record) -> tuple[bool, dict[str, Any]]:
    ev.check_skips(record.results, {})
    page = (root / SECURITY_PAGE).is_file()
    failing = sum(1 for r in record.results if r.outcome in ev.FAILING)
    files = {r.file for r in record.results}
    if files != {DRIFT_TEST}:
        raise ev.IncompleteResult(f"the drift test's run holds other files: {sorted(files)}")
    return page and failing == 0, {
        "page": SECURITY_PAGE,
        "page_exists": page,
        "drift_test": DRIFT_TEST,
        "counts": ev.tally(record.results),
        "python": record.python,
    }


def build(
    run: enforcement.Run,
    sha: str,
    record: ev.Record,
    root: Path,
    thresholds: Mapping[str, Any],
    now: dt.datetime,
) -> tuple[dict[str, Any], dict[str, Any], dt.date]:
    enforcement.check_build(run, sha, now)
    measured = run.ended.astimezone(dt.UTC).date()
    max_age = int(thresholds["evidence"]["max_age_days"])
    if (now.date() - measured).days > max_age:
        raise ev.ProtocolViolation(f"the E2E run ended {measured}, more than {max_age} days ago")
    if any(not ev.SAFE_FILE.fullmatch(c.file) for c in run.cases):
        raise ev.IncompleteResult("a JUnit test case's file is not a plain relative path")
    hosts, passed, failures = judge_quickstarts(run)
    for host, page in QUICKSTARTS.items():
        if not (root / page).is_file():
            hosts[host].update(tested=False, why="the page is missing")
            passed.discard(host)
    page_ok, page = judge_security_page(root, record)
    if not page_ok:
        failures.append(f"{SECURITY_PAGE}: missing, or its drift test failed")
    metrics = {
        "quickstarts_tested": len(passed),
        "hosts_supported": len(QUICKSTARTS),
        "security_model_page": page_ok,
    }
    details = {
        "quickstarts": hosts,
        "e2e": {
            "tier": run.meta.get("tier"),
            "ended": run.ended.astimezone(dt.UTC).isoformat(timespec="seconds"),
            "binary_identity": run.meta.get("identity"),
            "test": f"{QUICKSTART_FILE}::{QUICKSTART_TEST}",
        },
        "security_model": page,
        "not_exercised": NOT_EXERCISED,
        "product_failures": failures,
    }
    return metrics, details, min(measured, now.date())


def main(
    argv: list[str] | None = None,
    runner: Callable[[ev.Step], int] = ev.run_step,
    now: dt.datetime | None = None,
) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--e2e-report", type=Path, required=True, help="the E2E run's report directory")
    parser.add_argument(
        "--out",
        type=Path,
        default=ev.EVIDENCE_DIR / f"{DIMENSION}.json",
        help="evidence JSON (default gates/evidence/docs.json), written only from a complete run",
    )
    parser.add_argument("--root", type=Path, default=ev.ROOT, help="the checkout (default: this one)")
    parser.add_argument("--uv", default=os.environ.get("UV") or shutil.which("uv") or "uv")
    parser.add_argument("--work", type=Path, help="where to make the run's report directory (default: temp)")
    parser.add_argument("--thresholds", type=Path, default=ev.THRESHOLDS)
    args = parser.parse_args(argv)
    now = now or dt.datetime.now(dt.UTC)
    ev.reset_interrupt()
    root = args.root.resolve()
    try:
        ev.claim_output(args.out)
        sha = ev.checkout(root)
        thresholds = ev.load_thresholds(args.thresholds)
        run = enforcement.read_run(args.e2e_report)
        work = ev.work_dir(args.work, "gt-docs-")
        step = plan(root, args.uv, work)
        record, _ = ev.check_run(
            runner(step), work / "security-model-record.json", work / "security-model.xml"
        )
        metrics, details, measured = build(run, sha, record, root, thresholds, now)
        if ev.checkout(root) != sha:
            raise ev.ProtocolViolation("HEAD moved during the run")
    except ev.EvidenceDefinitionError as error:
        print(f"docs: {error}; update scripts/evidence/docs.py. No evidence written", file=sys.stderr)
        return 3
    except ev.ProtocolViolation as error:
        print(f"docs: {error}; no evidence written", file=sys.stderr)
        return 2
    details["command"] = step.describe()["command"]
    ev.write_json(args.out, ev.envelope(metrics, details, measured_on=measured, sha=sha))
    print(f"docs: {metrics}")
    # A page left untested (VS Code; Codex without a real-host run) is not a product failure.
    return 1 if details["product_failures"] else 0


if __name__ == "__main__":
    sys.exit(main())
