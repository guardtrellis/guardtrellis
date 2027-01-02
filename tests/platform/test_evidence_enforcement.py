"""scripts/evidence/enforcement.py: the enforcement matrix comes only from a complete E2E
run of this build, and from the spec.

Each test writes a fake E2E report directory (junit.xml, matrix.json, enforcement.json) in
``tmp_path`` and proves one guard on a planted violation:

- a protocol breach (another build, an unconfined run, a disallowed skip, a missing
  category, a short matrix, a result without its case) writes no evidence and leaves none
  from before;
- a product failure (a failed scenario, a real host that leaked) writes evidence that says
  so, and exits 1;
- a change in the spec's gap table that SPEC_ROWS does not follow is a definition error;
- a credential planted in test names, notes and skip reasons never reaches the evidence.

Nothing is written outside ``tmp_path``.
"""

from __future__ import annotations

import copy
import datetime as dt
import importlib.util
import json
import random
import string
import sys
from pathlib import Path
from typing import Any
from xml.sax.saxutils import quoteattr

import pytest

ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = ROOT / "scripts" / "evidence"
sys.path.insert(0, str(EVIDENCE))
import gt_evidence as ev  # noqa: E402


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


en = _load("gt_evidence_enforcement", EVIDENCE / "enforcement.py")
rs = _load("readiness_score_for_enforcement", ROOT / "scripts" / "readiness_score.py")

THRESHOLDS = ev.load_thresholds()
HOSTS = list(THRESHOLDS["enforcement"]["hosts"])
SHA = "cd" * 20
NOW = dt.datetime(2026, 12, 4, 6, 0, tzinfo=dt.UTC)
COMMITTED = dt.datetime(2026, 12, 4, 1, 0, tzinfo=dt.UTC)  # when HEAD was committed
PLANTED = "ghp_" + "".join(
    random.SystemRandom().choice(string.ascii_letters + string.digits) for _ in range(36)
)
# What the spec leaves open (decision-table.md).
OPEN = {("cursor", "tool_output")}


@pytest.fixture(autouse=True)
def evidence_dir(monkeypatch, tmp_path) -> Path:
    for name in ("HOME", "XDG_STATE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME"):
        monkeypatch.setenv(name, str(tmp_path / "home" / name.lower()))
    directory = tmp_path / "gates" / "evidence"
    directory.mkdir(parents=True)
    monkeypatch.setattr(ev, "EVIDENCE_DIR", directory)
    monkeypatch.setattr(ev, "checkout", lambda root=ev.ROOT: SHA)
    monkeypatch.setattr(ev, "commit_time", lambda root=ev.ROOT: COMMITTED)
    return directory


# --- a fake E2E run --------------------------------------------------------------------------------


class FakeRun:
    """One E2E run's report: results (as matrix.json holds them), JUnit cases and the
    suite's own readiness file, kept consistent unless a test breaks them on purpose."""

    def __init__(self) -> None:
        self.meta: dict[str, Any] = {
            "date": "2026-12-04T05:30:00+00:00",
            "tier": "fast",
            "seed": 7,
            "binary": f"uv run --frozen --project sdk guardtrellis {PLANTED}",
            "features": {"version": True, "hook:claude-code": True, "install:cursor": True},
            "version": "0.3.0",
            "identity": f"git:{SHA}",
            "platform": "linux",
            "outside_check": "confined (overlay capture, uid 61234)",
        }
        self.results: list[dict[str, Any]] = []
        self.cases: list[tuple[str, str, str, str]] = []  # (file, name, outcome, reason)
        self.scenarios = 0
        for host in HOSTS:
            for channel in en.CHANNELS:
                status = "gap" if (host, channel) in OPEN else "pass"
                self.scenario(host, channel, status=status)
                self.add(
                    "fail-closed", host, channel, "pass", "tests/test_fail_closed.py", "test_fail_closed"
                )
        self.add("robustness", "claude-code", "tool_output", "pass", "tests/test_robustness.py", "test_large")
        for file in ("test_selftest", "test_isolation", "test_emulators", "test_oracle", "test_leaks"):
            self.case(f"tests/{file}.py", "test_it", "passed")
        self.case(
            "tests/test_matrix.py", "test_fast_tier_is_a_stratified_sample_of_the_full_matrix", "passed"
        )
        for _ in range(3):
            self.case("tests/test_real_hosts.py", "test_drive", "skipped", next(iter(en.ALLOWED_SKIPS)))

    def case(self, file: str, name: str, outcome: str, reason: str = "") -> str:
        name = f"{name}[{len(self.cases)}-{PLANTED}]"
        self.cases.append((file, name, outcome, reason))
        return f"{file}::{name}"

    def add(
        self, kind: str, host: str, channel: str, status: str, file: str, name: str, **fields: Any
    ) -> str:
        outcome = {"pass": "passed", "fail": "failed", "gap": "xfailed", "xfail": "xfailed"}[status]
        test = self.case(file, name, outcome, f"documented gap: {PLANTED}" if outcome == "xfailed" else "")
        row = {"kind": kind, "host": host, "channel": channel, "status": status, "test": test}
        row.update({"outside_check": "confined", "note": f"note {PLANTED}", "name": f"{host} {PLANTED}"})
        row.update(fields)
        self.results.append(row)
        return test

    def scenario(
        self, host: str, channel: str, status: str = "pass", protected: bool = True, **fields: Any
    ) -> str:
        if (host, channel) == ("cursor", "file_read"):
            fields = dict(
                event="preToolUse", variant="Read", policy="agent-default", cls="sensitive_path", observed="blocked"
            ) | fields
        self.scenarios += 1
        return self.add(
            "matrix",
            host,
            channel,
            status,
            "tests/test_matrix.py",
            "test_scenario",
            protected=protected,
            **fields,
        )

    def real_host(
        self, host: str, channel: str, status: str, control: str, outcome: str | None = None, **fields: Any
    ) -> None:
        outcome = outcome or ("passed" if status in ("pass", "gap") else "failed")
        test = self.case("tests/test_real_hosts.py", "test_real", outcome)
        self.results.append(
            {
                "kind": "real-host",
                "host": host,
                "channel": channel,
                "status": status,
                "control": control,
                "test": test,
                **fields,
            }
        )

    def quickstart(
        self, host: str, status: str = "pass", outcome: str | None = None, seconds: object = 2.5
    ) -> str:
        outcome = outcome or ("passed" if status == "pass" else "failed")
        test = self.case(
            "tests/test_quickstarts.py", "test_quickstart_runs_as_written_and_blocks_the_secret", outcome
        )
        page = f"docs/quickstart/{host}.md"
        self.results.append(
            {
                "kind": "quickstart",
                "host": host,
                "page": page,
                "status": status,
                "test": test,
                "note": PLANTED,
                "seconds": seconds,
            }
        )
        return test

    def quickstart_trust(self, host: str, status: str = "pass", outcome: str | None = None) -> str:
        outcome = outcome or {"pass": "passed", "fail": "failed"}.get(status, status)
        test = self.case(
            "tests/test_quickstarts.py",
            "test_codex_quickstart_blocks_on_real_codex_after_its_trust_step",
            outcome,
        )
        if outcome != "skipped":
            row = {"kind": "quickstart-trust", "host": host, "status": status, "test": test, "note": PLANTED}
            self.results.append(row)
        return test

    def suite(self) -> dict[str, Any]:
        coverage = {
            host: {
                channel: {
                    "hard_gaps": ["a row"] if (host, channel) in OPEN else [],
                    "scenarios": sum(
                        1 for r in self.results if r.get("host") == host and r.get("channel") == channel
                    ),
                }
                for channel in en.CHANNELS
            }
            for host in HOSTS
        }
        return {"commit": SHA[:7], "binary_identity": self.meta["identity"], "coverage": coverage}

    def write(
        self, directory: Path, *, junit: str | None = None, suite: dict[str, Any] | None = None
    ) -> Path:
        directory.mkdir(parents=True, exist_ok=True)
        results = [*self.results]
        test = self.case("tests/test_matrix.py", "test_matrix_size_is_reported", "passed")
        results.append(
            {
                "kind": "matrix-size",
                "status": "pass",
                "note": f"full 999, fast {self.scenarios}",
                "test": test,
            }
        )
        (directory / "matrix.json").write_text(json.dumps({"meta": self.meta, "results": results}))
        (directory / "enforcement.json").write_text(json.dumps(suite if suite is not None else self.suite()))
        (directory / "junit.xml").write_text(junit if junit is not None else self.junit())
        self.cases.pop()
        return directory

    def junit(self) -> str:
        body, counts = [], {"failure": 0, "error": 0, "skipped": 0}
        for file, name, outcome, reason in self.cases:
            inner = ""
            if outcome == "failed":
                counts["failure"] += 1
                inner = f'<failure message="assert {PLANTED}">{PLANTED}</failure>'
            elif outcome in ("skipped", "xfailed"):
                counts["skipped"] += 1
                kind = "pytest.xfail" if outcome == "xfailed" else "pytest.skip"
                inner = f'<skipped type="{kind}" message={quoteattr(reason)}>{PLANTED}</skipped>'
            classname = file.removesuffix(".py").replace("/", ".")
            attrs = f"classname={quoteattr(classname)} name={quoteattr(name)}"
            body.append(f"<testcase {attrs} time='0.1'>{inner}</testcase>")
        head = (
            f'tests="{len(self.cases)}" failures="{counts["failure"]}" errors="0" '
            f'skipped="{counts["skipped"]}"'
        )
        suite = f'<testsuite name="pytest" {head}>{"".join(body)}</testsuite>'
        return f'<?xml version="1.0"?><testsuites>{suite}</testsuites>'


def produce(tmp_path: Path, run: FakeRun, *extra: str, **write: Any) -> tuple[int, dict[str, Any] | None]:
    report = run.write(tmp_path / "e2e-report", **write)
    out = ev.EVIDENCE_DIR / "enforcement.json"
    own = tmp_path / "checkout-e2e-evidence"  # never this checkout's own e2e/evidence
    own.mkdir(exist_ok=True)
    argv = ["--e2e-report", str(report), "--out", str(out), "--real-host-dir", str(own), *extra]
    code = en.main(argv, now=NOW)
    return code, (json.loads(out.read_text()) if out.exists() else None)


def score(evidence: dict[str, Any]) -> float:
    return rs.score_enforcement(evidence["metrics"], THRESHOLDS)


# --- a complete run -------------------------------------------------------------------------------


def test_a_clean_run_is_contract_tested_wherever_the_spec_protects(tmp_path):
    code, evidence = produce(tmp_path, FakeRun())
    assert code == 0 and evidence is not None
    assert evidence["commit"] == SHA and evidence["measured_on"] == "2026-12-04"
    matrix = evidence["metrics"]["matrix"]
    assert set(matrix) == set(HOSTS)
    for host in HOSTS:
        for channel in en.CHANNELS:
            expected = "none" if (host, channel) in OPEN else "contract-tested"
            assert matrix[host][channel] == expected, (host, channel)
    assert evidence["details"]["coverage"]["codex"]["file_read"]["results"] == 2
    assert evidence["details"]["coverage"]["cursor"]["tool_output"]["spec_gaps"]
    assert score(evidence) == 5.62  # 15 contract-tested cells (5.625), both path checks included


def test_the_channels_are_the_ones_the_score_weighs():
    assert tuple(rs.ENFORCEMENT_CHANNELS) == en.CHANNELS
    assert set(en.TIERS) <= set(rs.ENFORCEMENT_TIERS)


def test_the_spec_rows_match_the_decision_table_exactly():
    gaps = en.spec_gaps(HOSTS)
    assert set(gaps) == OPEN
    _, fail_open = en.spec_rows(HOSTS)
    assert set(fail_open) == {
        ("cursor", "file_read"),
        ("claude-code", "tool_output"),
        ("codex", "tool_args"),
        ("codex", "tool_output"),
        ("copilot", "prompt"),
        ("copilot", "tool_args"),
        ("copilot", "tool_output"),
        ("copilot", "file_read"),
    }


def test_a_real_host_that_passed_with_its_control_verifies_its_channel(tmp_path):
    run = FakeRun()
    run.real_host("claude-code", "prompt", "pass", "pass")
    run.real_host("codex", "tool_args", "fail", "fail")  # control failed: inconclusive
    run.real_host("cursor", "tool_output", "gap", "n/a")  # a documented gap: verifies nothing
    code, evidence = produce(tmp_path, run)
    assert code == 1, "a failed real-host test is a failure"
    matrix = evidence["metrics"]["matrix"]
    assert matrix["claude-code"]["prompt"] == "verified"
    assert matrix["codex"]["tool_args"] == "contract-tested"
    assert matrix["cursor"]["tool_output"] == "none"
    assert "inconclusive" in evidence["details"]["coverage"]["codex"]["tool_args"]["why"]


def test_a_real_host_that_leaked_makes_its_channel_none(tmp_path):
    run = FakeRun()
    run.real_host("claude-code", "tool_args", "pass", "pass")
    run.real_host("claude-code", "tool_args", "fail", "pass")
    code, evidence = produce(tmp_path, run)
    assert code == 1
    assert evidence["metrics"]["matrix"]["claude-code"]["tool_args"] == "none"
    assert evidence["details"]["coverage"]["claude-code"]["tool_args"]["real_host"]["leaked"] == 1


def _evidence_file(directory: Path, host: str, identity: str, rows: list[dict[str, Any]], date: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{host}-install-{date[:10]}-linux-x86_64.json"
    payload = {"host": host, "route": "install", "binary_identity": identity, "date": date, "results": rows}
    path.write_text(json.dumps(payload))
    return path


def test_a_real_host_row_counts_only_when_its_case_passed(tmp_path):
    # Review 1, N1: a row that says pass, from a case that failed after its verdict.
    run = FakeRun()
    run.real_host("claude-code", "prompt", "pass", "pass", outcome="failed")
    files = tmp_path / "real"
    rows = [{"channel": "prompt", "status": "pass", "control": "pass"}]
    _evidence_file(files, "claude-code", f"git:{SHA}", rows, "2026-12-04T05:00:00+00:00")
    code, evidence = produce(tmp_path, run, "--real-host-evidence", str(files))
    assert code == 1
    # A file with no observation ID cannot turn a failed in-run case into verification.
    assert evidence["metrics"]["matrix"]["claude-code"]["prompt"] == "contract-tested"
    assert evidence["details"]["coverage"]["claude-code"]["prompt"]["real_host"]["inconclusive"] == 1


@pytest.mark.parametrize("age", [29, 30, 31])
def test_a_real_host_file_expires_at_30_days_and_dates_what_it_verifies(tmp_path, monkeypatch, age):
    # Acceptance C07: only the expired file's entry stops being verified; each verified
    # entry carries the day of its newest real-host pass, for the score to age.
    monkeypatch.setattr(ev, "commit_time", lambda root=ev.ROOT: COMMITTED - dt.timedelta(days=40))
    files = tmp_path / "real"
    rows = [{"channel": "prompt", "status": "pass", "control": "pass"}]
    old = (NOW - dt.timedelta(days=age)).isoformat()
    _evidence_file(files, "codex", f"git:{SHA}", rows, old)
    _evidence_file(files, "claude-code", f"git:{SHA}", rows, "2026-12-03T05:00:00+00:00")
    code, evidence = produce(tmp_path, FakeRun(), "--real-host-evidence", str(files))
    assert code == 0
    matrix, verified_on = evidence["metrics"]["matrix"], evidence["metrics"]["verified_on"]
    assert matrix["claude-code"]["prompt"] == "verified"
    assert matrix["codex"]["prompt"] == ("verified" if age < 30 else "contract-tested")
    expected = {"claude-code": {"prompt": "2026-12-03"}}
    if age < 30:
        expected["codex"] = {"prompt": old[:10]}
    assert verified_on == expected
    # Round 2: each contract-tested entry, verified ones included, records this run's day,
    # so the score keeps its contract credit once the real-host evidence expires.
    day = evidence["measured_on"]
    tested = {h: {c: day for c, t in channels.items() if t != "none"} for h, channels in matrix.items()}
    assert evidence["metrics"]["contract_tested_on"] == {h: days for h, days in tested.items() if days}
    assert evidence["metrics"]["contract_tested_on"]["claude-code"]["prompt"] == day


@pytest.mark.parametrize("delay", [1, 2])
def test_a_fresh_failure_after_ci_still_stops_the_gate(tmp_path, delay):
    now = NOW + dt.timedelta(days=delay)
    row = {"channel": "prompt", "status": "fail", "control": "pass"}
    path = _evidence_file(tmp_path, "claude-code", f"git:{SHA}", [row], now.isoformat())
    run = en.read_run(FakeRun().write(tmp_path / "run"))
    metrics, details, failures, measured = en.build(run, SHA, THRESHOLDS, [path], now, committed=COMMITTED)
    assert failures and details["product_failures"]
    assert details["real_hosts"] == {"used": [path.name], "ignored": {}}
    assert metrics["matrix"]["claude-code"]["prompt"] == "none"
    assert measured == NOW.date()


@pytest.mark.parametrize("age", [29, 30, 31])
def test_host_files_age_from_the_evaluation_day_in_utc(tmp_path, age):
    # Local dates differ on both clocks. The report is two days old when scored.
    now = NOW + dt.timedelta(days=2)
    capture = (now - dt.timedelta(days=age)).astimezone(dt.timezone(dt.timedelta(hours=-8)))
    row = {"channel": "prompt", "status": "pass", "control": "pass"}
    path = _evidence_file(tmp_path, "codex", f"git:{SHA}", [row], capture.isoformat())
    run = en.read_run(FakeRun().write(tmp_path / "run"))
    local_now = now.astimezone(dt.timezone(dt.timedelta(hours=-7)))
    metrics, details, failures, _ = en.build(
        run, SHA, THRESHOLDS, [path], local_now, committed=COMMITTED - dt.timedelta(days=40)
    )
    assert not failures
    assert metrics["matrix"]["codex"]["prompt"] == ("verified" if age < 30 else "contract-tested")
    if age < 30:
        assert metrics["verified_on"]["codex"]["prompt"] == str(capture.astimezone(dt.UTC).date())
    else:
        assert details["real_hosts"]["ignored"] == {path.name: "not fresh"}


@pytest.mark.parametrize(
    "stamp", ["invalid", "2026-12-04T06:00:00", "2026-12-04T06:05:01Z", "9999-12-31T23:59:59-01:00"]
)
def test_a_bad_or_future_capture_cannot_disappear_from_the_verdict(tmp_path, stamp):
    row = {"channel": "prompt", "status": "fail", "control": "pass"}
    path = _evidence_file(tmp_path, "codex", f"git:{SHA}", [row], stamp)
    _breach(tmp_path, FakeRun(), "--real-host-evidence", str(path))


def test_allowed_clock_skew_across_midnight_cannot_grant_a_future_day(tmp_path):
    now = NOW.replace(hour=23, minute=59)
    stamp = (now + en.CLOCK_SKEW).isoformat()
    row = {"channel": "prompt", "status": "pass", "control": "pass"}
    path = _evidence_file(tmp_path, "codex", f"git:{SHA}", [row], stamp)
    run = en.read_run(FakeRun().write(tmp_path / "run"))
    metrics, _, failures, _ = en.build(run, SHA, THRESHOLDS, [path], now, committed=COMMITTED)
    assert not failures
    assert metrics["verified_on"]["codex"]["prompt"] == str(now.date())


@pytest.mark.parametrize("where", ["file", "run"])
def test_a_run_or_file_of_this_build_dated_before_its_commit_writes_nothing(tmp_path, where):
    # Review 1, N2: only a hand-edited or relabelled file (or run) can look like this.
    run = FakeRun()
    extra: list[str] = []
    if where == "run":
        run.meta["date"] = "2026-12-03T20:00:00+00:00"
    else:
        files = tmp_path / "real"
        rows = [{"channel": "prompt", "status": "pass", "control": "pass"}]
        _evidence_file(files, "codex", f"git:{SHA}", rows, "2026-12-03T20:00:00+00:00")
        extra = ["--real-host-evidence", str(files)]
    _breach(tmp_path, run, *extra)


@pytest.mark.parametrize(
    "change,expected",
    [
        ({}, "contract-tested"),
        ({"event": "beforeTabFileRead"}, "none"),
        ({"cls": "scan_error"}, "none"),
        ({"variant": "Other"}, "none"),
        ({"observed": "allowed"}, "none"),
        ({"policy": "audit"}, "none"),
        ({"protected": False}, "none"),
    ],
)
def test_cursor_read_needs_the_path_deny_and_stays_capped(tmp_path, change, expected):
    run = FakeRun()
    row = next(r for r in run.results if r.get("event") == "preToolUse")
    row.update(change)
    run.real_host("cursor", "file_read", "pass", "pass")
    code, evidence = produce(tmp_path, run)
    assert code == 0
    assert evidence["metrics"]["matrix"]["cursor"]["file_read"] == expected
    assert evidence["details"]["coverage"]["cursor"]["file_read"]["partial_gaps"]


def test_codex_native_read_can_verify_without_promoting_other_tool_paths(tmp_path):
    run = FakeRun()
    for channel in ("file_read", "tool_args", "tool_output"):
        run.real_host("codex", channel, "pass", "pass")
    code, evidence = produce(tmp_path, run)
    assert code == 0
    cells = evidence["metrics"]["matrix"]["codex"]
    assert cells["file_read"] == "verified"
    assert cells["tool_args"] == cells["tool_output"] == "contract-tested"


def test_a_documented_fail_open_path_caps_a_channel_at_contract_tested(tmp_path):
    # Review 1, N4 (integrator): Copilot hook timeouts fail open, Codex's hosted tools are
    # not gated, Claude Code ignores a replacement of the wrong shape.
    capped = [("copilot", "prompt"), ("copilot", "tool_args"), ("codex", "tool_output")]
    capped.append(("claude-code", "tool_output"))
    run = FakeRun()
    for host, channel in capped:
        run.real_host(host, channel, "pass", "pass")
    run.real_host("codex", "prompt", "pass", "pass")
    code, evidence = produce(tmp_path, run)
    assert code == 0
    matrix, coverage = evidence["metrics"]["matrix"], evidence["details"]["coverage"]
    for host, channel in capped:
        assert matrix[host][channel] == "contract-tested", (host, channel)
        assert coverage[host][channel]["partial_gaps"] and "fail-open" in coverage[host][channel]["why"]
    assert matrix["codex"]["prompt"] == "verified" and coverage["codex"]["prompt"]["partial_gaps"] == []


PROOF = {"proof": "every-tool"}


def _proof_file(directory, host, channel, proof, age):
    stamp = (NOW - dt.timedelta(days=age)).isoformat()
    path = directory / f"{host}-{proof}-{stamp[:10]}-linux-x86_64.json"
    row = {"channel": channel, "status": "pass", "control": "pass", "proof": proof}
    payload = {"host": host, "route": proof, "binary_identity": f"git:{SHA}", "date": stamp}
    path.write_text(json.dumps({**payload, "results": [row]}))
    return path


@pytest.mark.parametrize(
    ("host", "channel", "proof"),
    [("claude-code", "tool_output", "every-tool"), ("copilot", "prompt", "hook-guard")],
)
@pytest.mark.parametrize("age", [29, 30, 31])
@pytest.mark.parametrize("ordinary_pass", [False, True])
def test_rescoring_uses_the_required_proof_day(tmp_path, host, channel, proof, age, ordinary_pass):
    # The specialist proof is still fresh when CI produces the report. Score it again two days later.
    later = NOW.date() + dt.timedelta(days=2)
    files = [_proof_file(tmp_path, host, channel, proof, age - 2)]
    if ordinary_pass:
        row = {"channel": channel, "status": "pass", "control": "pass"}
        files.append(_evidence_file(tmp_path, host, f"git:{SHA}", [row], NOW.isoformat()))
    report = en.read_run(FakeRun().write(tmp_path / "run"))
    metrics, details, failures, day = en.build(
        report, SHA, THRESHOLDS, files, NOW, committed=COMMITTED - dt.timedelta(days=40)
    )
    assert not failures and not details["real_hosts"]["ignored"]
    assert metrics["matrix"][host][channel] == "verified"
    aged = rs.expire_verified(metrics, str(day), later, THRESHOLDS["evidence"]["max_age_days"])
    assert aged["matrix"][host][channel] == ("verified" if age < 30 else "contract-tested")
    assert metrics["verified_on"][host][channel] == str(later - dt.timedelta(days=age))
    assert metrics["contract_tested_on"][host][channel] == str(day)


@pytest.mark.parametrize("reverse", [False, True])
def test_only_a_newer_matching_proof_renews_a_channel(tmp_path, reverse):
    files = [
        _proof_file(tmp_path, "copilot", "prompt", "hook-guard", 28),
        _proof_file(tmp_path, "copilot", "prompt", "hook-guard", 5),
        _proof_file(tmp_path, "copilot", "prompt", "every-tool", 1),
        _proof_file(tmp_path, "copilot", "tool_args", "hook-guard", 0),
    ]
    report = en.read_run(FakeRun().write(tmp_path / "run"))
    if reverse:
        files.reverse()
    metrics, _, failures, day = en.build(
        report, SHA, THRESHOLDS, files, NOW, committed=COMMITTED - dt.timedelta(days=40)
    )
    assert not failures
    assert metrics["verified_on"]["copilot"] == {
        "prompt": str(day - dt.timedelta(days=5)),
        "tool_args": str(day),
    }


def test_verification_expires_with_the_first_of_all_required_proofs(monkeypatch):
    second = en.SpecRow("copilot", "second path", (), "fixture", ("prompt",), lifted_by="second")
    monkeypatch.setattr(en, "SPEC_ROWS", (*en.SPEC_ROWS, second))
    today = NOW.date()
    older = today - dt.timedelta(days=8)
    live = en.RealHost(
        passed_on=today,
        proof_days={"hook-guard": today, "second": older, "unrelated": today - dt.timedelta(days=20)},
    )
    assert live.verified_on("copilot", "prompt") == older
    assert live.verified_on("copilot", "file_read") == today


def test_the_proof_of_every_tool_lifts_only_its_own_cap(tmp_path):
    # #148, 23 December: Claude Code's tool output may count as verified when the evidence
    # covers the tool list the client has. The row stays in the published table.
    run = FakeRun()
    for host in ("claude-code", "codex", "copilot"):
        run.real_host(host, "tool_output", "pass", "pass", **PROOF)
    code, evidence = produce(tmp_path, run)
    assert code == 0
    cells = {host: evidence["metrics"]["matrix"][host]["tool_output"] for host in HOSTS}
    assert cells == {
        "claude-code": "verified", "codex": "contract-tested", "copilot": "contract-tested", "cursor": "none",
    }  # fmt: skip
    coverage = evidence["details"]["coverage"]["claude-code"]["tool_output"]
    assert coverage["partial_gaps"] == [] and coverage["real_host"]["proofs"] == ["every-tool"]
    assert ("claude-code", "tool_output") in en.spec_rows(HOSTS)[1]


def test_the_hook_guard_lifts_copilots_timeout_cap_and_no_other(tmp_path):
    # #148, 27 December: install's guard answers for a Copilot hook that hangs, crashes or is
    # missing. Output of background work has no hook at all, so that cap stays.
    channels = ("prompt", "file_read", "tool_args", "tool_output")
    cells = {}
    for proof in ({}, {"proof": "hook-guard"}, PROOF):
        run = FakeRun()
        for channel in channels:
            run.real_host("copilot", channel, "pass", "pass", **proof)
        (tmp_path / str(len(cells))).mkdir()
        _, evidence = produce(tmp_path / str(len(cells)), run)
        found = evidence["metrics"]["matrix"]["copilot"]
        cells[proof.get("proof")] = [found[channel] for channel in channels]
    assert cells[None] == cells["every-tool"] == ["contract-tested"] * 4
    assert cells["hook-guard"] == ["verified"] * 3 + ["contract-tested"]


def test_the_hook_guard_lifts_only_the_channel_it_was_shown_on(tmp_path):
    run = FakeRun()
    run.real_host("copilot", "prompt", "pass", "pass", proof="hook-guard")
    run.real_host("copilot", "tool_args", "pass", "pass")
    run.real_host("copilot", "file_read", "fail", "fail", proof="hook-guard")  # no control
    _, evidence = produce(tmp_path, run)
    found = evidence["metrics"]["matrix"]["copilot"]
    assert found["prompt"] == "verified"
    assert found["tool_args"] == found["file_read"] == "contract-tested"


@pytest.mark.parametrize(
    ("row", "expected"),
    [
        ({"status": "pass", "control": "pass", "proof": "some-tools"}, "contract-tested"),
        ({"status": "fail", "control": "fail", **PROOF}, "contract-tested"),  # an unknown tool
        ({"status": "pass", "control": "pass", "outcome": "failed", **PROOF}, "contract-tested"),
        ({"status": "fail", "control": "pass", **PROOF}, "none"),  # a tool showed the original
    ],
)
def test_the_cap_stays_without_a_whole_proof(tmp_path, row, expected):
    run = FakeRun()
    run.real_host("claude-code", "tool_output", "pass", "pass")
    run.real_host("claude-code", "tool_output", **row)
    _, evidence = produce(tmp_path, run)
    assert evidence["metrics"]["matrix"]["claude-code"]["tool_output"] == expected


def test_the_proof_of_another_build_lifts_nothing(tmp_path):
    rows = [{"channel": "tool_output", "status": "pass", "control": "pass", **PROOF}]
    results = {}
    for name, commit in (("other", "0" * 40), ("this", SHA)):
        files = tmp_path / name
        _evidence_file(files, "claude-code", f"git:{commit}", rows, "2026-12-04T05:00:00+00:00")
        (tmp_path / f"run-{name}").mkdir()
        _, evidence = produce(tmp_path / f"run-{name}", FakeRun(), "--real-host-evidence", str(files))
        results[name] = evidence["metrics"]["matrix"]["claude-code"]["tool_output"]
    assert results == {"other": "contract-tested", "this": "verified"}


@pytest.mark.parametrize("route", ["plugin", "install", None])
@pytest.mark.parametrize("control", ["pass", "fail"])
def test_an_in_run_pass_cannot_hide_an_independent_file_result(tmp_path, route, control):
    run = FakeRun()
    fields = {"route": route} if route else {}
    run.real_host("claude-code", "prompt", "pass", "pass", **fields)
    row = {"channel": "prompt", "status": "fail", "control": control}
    path = _evidence_file(tmp_path, "claude-code", f"git:{SHA}", [row], NOW.isoformat())
    code, evidence = produce(tmp_path, run, "--real-host-evidence", str(path))
    cell = evidence["details"]["coverage"]["claude-code"]["prompt"]
    assert evidence["details"]["real_hosts"]["used"] == ["this run", path.name]
    assert cell["real_host"]["entries"] == 2
    assert cell["real_host"]["leaked"] == (control == "pass")
    assert cell["real_host"]["inconclusive"] == (control == "fail")
    assert cell["tier"] == ("none" if control == "pass" else "contract-tested")
    assert code == (1 if control == "pass" else 0)


@pytest.mark.parametrize("outcome", ["passed", "failed"])
def test_the_same_observation_in_a_file_respects_its_junit_verdict(tmp_path, outcome):
    run = FakeRun()
    tag = "a" * 32
    run.real_host("claude-code", "prompt", "pass", "pass", outcome=outcome, observation_id=tag)
    row = {"channel": "prompt", "status": "pass", "control": "pass", "observation_id": tag}
    path = _evidence_file(tmp_path, "claude-code", f"git:{SHA}", [row], NOW.isoformat())
    code, evidence = produce(tmp_path, run, "--real-host-evidence", str(path))
    cell = evidence["details"]["coverage"]["claude-code"]["prompt"]
    assert code == (0 if outcome == "passed" else 1)
    assert cell["tier"] == ("verified" if outcome == "passed" else "contract-tested")
    assert cell["real_host"]["entries"] == 1
    assert cell["real_host"]["passed_with_control"] == (outcome == "passed")
    assert evidence["details"]["real_hosts"] == {"used": ["this run"], "ignored": {path.name: "duplicate"}}
    assert tag not in json.dumps(evidence)


def test_a_matching_observation_id_does_not_hide_a_conflicting_verdict(tmp_path):
    run = FakeRun()
    tag = "b" * 32
    run.real_host("claude-code", "prompt", "pass", "pass", observation_id=tag)
    row = {"channel": "prompt", "status": "pass", "control": "pass", "observation_id": tag}
    rows = [row, {**row, "status": "fail"}]
    path = _evidence_file(tmp_path, "claude-code", f"git:{SHA}", rows, NOW.isoformat())
    code, evidence = produce(tmp_path, run, "--real-host-evidence", str(path))
    cell = evidence["details"]["coverage"]["claude-code"]["prompt"]
    assert code == 1 and cell["tier"] == "none"
    assert cell["real_host"]["entries"] == 2 and cell["real_host"]["leaked"] == 1
    assert cell["real_host"]["sources"] == sorted(["this run", path.name])


def test_an_independent_proof_can_complete_an_in_run_pass(tmp_path):
    run = FakeRun()
    run.real_host("copilot", "prompt", "pass", "pass", route="routes")
    row = {"channel": "prompt", "status": "pass", "control": "pass", "proof": "hook-guard"}
    path = _evidence_file(tmp_path, "copilot", f"git:{SHA}", [row], NOW.isoformat())
    code, evidence = produce(tmp_path, run, "--real-host-evidence", str(path))
    assert code == 0
    assert evidence["metrics"]["matrix"]["copilot"]["prompt"] == "verified"


def test_repeated_path_counts_once_but_distinct_observations_count_separately(tmp_path):
    run = FakeRun()
    run.real_host("claude-code", "prompt", "pass", "pass", observation_id="a" * 32)
    row = {"channel": "prompt", "status": "pass", "control": "pass", "observation_id": "b" * 32}
    path = _evidence_file(tmp_path, "claude-code", f"git:{SHA}", [row], NOW.isoformat())
    code, evidence = produce(
        tmp_path, run, "--real-host-evidence", str(path), "--real-host-evidence", str(path)
    )
    assert code == 0
    assert evidence["details"]["real_hosts"] == {"used": ["this run", path.name], "ignored": {}}
    assert evidence["details"]["coverage"]["claude-code"]["prompt"]["real_host"]["entries"] == 2


def test_real_host_files_count_only_for_this_build(tmp_path):
    files = tmp_path / "real"
    passed = [{"channel": "tool_output", "status": "pass", "control": "pass", "name": PLANTED}]
    prompt = [{"channel": "prompt", "status": "pass", "control": "pass", "name": PLANTED}]
    _evidence_file(files, "codex", f"git:{SHA}", prompt, "2026-12-04T05:00:00+00:00")
    _evidence_file(files, "copilot", "git:" + "0" * 40, passed, "2026-12-04T05:00:00+00:00")
    _evidence_file(files, "claude-code", f"git:{SHA}+dirty:abc", passed, "2026-12-04T05:00:00+00:00")
    (files / "matrix.json").write_text("{}")  # not an evidence file: not read from a directory
    code, evidence = produce(tmp_path, FakeRun(), "--real-host-evidence", str(files))
    assert code == 0
    matrix = evidence["metrics"]["matrix"]
    assert matrix["codex"]["prompt"] == "verified"
    assert matrix["copilot"]["tool_output"] == "contract-tested"
    assert matrix["claude-code"]["tool_output"] == "contract-tested"
    sources = evidence["details"]["real_hosts"]
    assert sources["used"] == ["codex-install-2026-12-04-linux-x86_64.json"]
    assert set(sources["ignored"].values()) == {"another build"}


def test_the_checkouts_own_real_host_files_are_read_by_default(tmp_path):
    # The real-hosts tier writes into the checkout's e2e/evidence (gitignored); a file of
    # this build there verifies, without naming it.
    own = tmp_path / "checkout-e2e-evidence"
    passed = [{"channel": "tool_args", "status": "pass", "control": "pass"}]
    _evidence_file(own, "claude-code", f"git:{SHA}", passed, "2026-12-04T05:00:00+00:00")
    (own / "README.md").write_text("what goes here")
    code, evidence = produce(tmp_path, FakeRun())
    assert code == 0 and evidence["metrics"]["matrix"]["claude-code"]["tool_args"] == "verified"
    assert evidence["details"]["real_hosts"]["used"] == ["claude-code-install-2026-12-04-linux-x86_64.json"]
    root = tmp_path / "checkout"
    (root / "e2e" / "evidence").mkdir(parents=True)
    assert en.real_host_sources(root, None, []) == [root / "e2e" / "evidence"]
    given = root / "e2e" / "evidence"
    assert en.real_host_sources(root, None, [given]) == [given], "read once"
    assert en.real_host_sources(tmp_path / "no-checkout", None, []) == []


def test_a_real_host_file_that_is_not_one_is_an_incomplete_result(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"results": []}))
    code, evidence = produce(tmp_path, FakeRun(), "--real-host-evidence", str(bad))
    assert code == 2 and evidence is None


# --- product failures: honest evidence -----------------------------------------------------------


def test_a_failed_scenario_leaves_its_channel_none_and_exits_1(tmp_path):
    run = FakeRun()
    run.scenario("codex", "tool_output", status="fail")
    code, evidence = produce(tmp_path, run)
    assert code == 1
    assert evidence["metrics"]["matrix"]["codex"]["tool_output"] == "none"
    assert evidence["details"]["coverage"]["codex"]["tool_output"]["fail"] == 1
    assert evidence["details"]["junit"]["failed_by_file"] == {"tests/test_matrix.py": 1}
    assert evidence["details"]["product_failures"] == [
        "codex tool_output: 1 result(s) failed",
        "tests/test_matrix.py: 1 failed test(s)",
    ]


def test_a_case_that_failed_after_its_verdict_counts_against_its_channel(tmp_path):
    run = FakeRun()
    test = run.scenario("cursor", "prompt")
    index = next(i for i, c in enumerate(run.cases) if f"{c[0]}::{c[1]}" == test)
    file, name, _, reason = run.cases[index]
    run.cases[index] = (file, name, "failed", reason)  # e.g. the isolation guard, at teardown
    code, evidence = produce(tmp_path, run)
    assert code == 1 and evidence["metrics"]["matrix"]["cursor"]["prompt"] == "none"


@pytest.mark.parametrize(
    ("change", "why"),
    [
        (lambda run: run.scenario("copilot", "tool_args", outside_check="unchecked"), "outside-write"),
        (lambda run: run.scenario("copilot", "tool_args", status="xfail"), "pending"),
    ],
    ids=["outside-unchecked", "pending"],
)
def test_an_unproven_result_leaves_its_channel_none(tmp_path, change, why):
    run = FakeRun()
    change(run)
    if "pending" in why:
        # A pending xfail is not a documented gap: the protocol forbids it outright.
        code, evidence = produce(tmp_path, run)
        assert code == 2 and evidence is None
        return
    code, evidence = produce(tmp_path, run)
    assert evidence["metrics"]["matrix"]["copilot"]["tool_args"] == "none"
    assert why in evidence["details"]["coverage"]["copilot"]["tool_args"]["why"]


def test_a_channel_with_no_protecting_scenario_is_none(tmp_path):
    run = FakeRun()
    for row in run.results:
        if row["host"] == "claude-code" and row["channel"] == "prompt" and row["kind"] == "matrix":
            row["protected"] = False
    code, evidence = produce(tmp_path, run)
    assert code == 0 and evidence["metrics"]["matrix"]["claude-code"]["prompt"] == "none"


# --- protocol breaches: nothing written ----------------------------------------------------------


def _breach(tmp_path, run: FakeRun, *extra: str, **write: Any) -> None:
    stale = ev.EVIDENCE_DIR / "enforcement.json"
    stale.write_text('{"stale": true}')
    code, evidence = produce(tmp_path, run, *extra, **write)
    assert code == 2, code
    assert evidence is None and not stale.exists(), "a breach must leave no evidence, old or new"


@pytest.mark.parametrize(
    "meta",
    [
        {"identity": "git:" + "0" * 40},
        {"identity": f"git:{SHA}+dirty:0123456789abcdef"},
        {"identity": "sha256:" + "a" * 64},
        {"identity": None},
        {"tier": "real-hosts"},
        {"outside_check": "best effort, unconfined (not root)"},
        {"features": {"version": True, "hook:codex": False}},
        {"date": "2026-12-04T07:30:00+00:00"},  # ends after now
        {"date": "2026-10-01T05:30:00+00:00"},  # older than max_age_days
        {"date": "2026-12-04T05:30:00"},  # no time zone
    ],
    ids=[
        "another-commit",
        "dirty",
        "frozen-binary",
        "no-identity",
        "real-hosts-tier",
        "unconfined",
        "missing-command",
        "future",
        "stale",
        "naive-time",
    ],
)
def test_a_run_of_another_build_or_mode_writes_nothing(tmp_path, meta):
    run = FakeRun()
    run.meta.update(meta)
    _breach(tmp_path, run)


def test_the_suites_own_checkout_must_be_this_commit(tmp_path):
    run = FakeRun()
    suite = run.suite()
    suite["commit"] = "0" * 7
    _breach(tmp_path, run, suite=suite)


def test_a_dirty_checkout_writes_nothing(tmp_path, monkeypatch):
    def dirty(root=ev.ROOT):
        raise ev.ProtocolViolation("the checkout has 1 uncommitted or untracked paths")

    monkeypatch.setattr(ev, "checkout", dirty)
    _breach(tmp_path, FakeRun())


@pytest.mark.parametrize(
    "reason",
    [
        "the binary under test is missing or cannot run: hook:cursor (--e2e-allow-missing)",
        "no release target for this machine",
        "",
    ],
)
def test_a_skip_the_tiers_do_not_make_writes_nothing(tmp_path, reason):
    run = FakeRun()
    run.case("tests/test_delivery.py", "test_offline", "skipped", reason)
    _breach(tmp_path, run)


def test_a_skip_allowed_in_one_file_only_is_refused_elsewhere(tmp_path):
    run = FakeRun()
    run.case("tests/test_real_hosts_copilot.py", "test_user_hooks", "skipped", "user scope only")
    code, evidence = produce(tmp_path, run)
    assert code == 0 and evidence["details"]["junit"]["skipped_by_design"]
    run.case("tests/test_lifecycle.py", "test_round_trip", "skipped", "user scope only")
    _breach(tmp_path, run)


def test_an_xfail_that_is_not_a_documented_gap_writes_nothing(tmp_path):
    run = FakeRun()
    run.case("tests/test_lifecycle.py", "test_upgrade", "xfailed", "awaiting WS1.x")
    _breach(tmp_path, run)


@pytest.mark.parametrize("file", en.REQUIRED_FILES)
def test_a_missing_category_writes_nothing(tmp_path, file):
    run = FakeRun()
    keep = [c for c in run.cases if c[0] != file]
    dropped = {f"{c[0]}::{c[1]}" for c in run.cases if c[0] == file}
    run.cases = keep
    run.results = [r for r in run.results if r["test"] not in dropped]
    if file == "tests/test_matrix.py":
        run.scenarios = 0
    _breach(tmp_path, run)


def test_a_host_without_fail_closed_results_writes_nothing(tmp_path):
    run = FakeRun()
    dropped = {r["test"] for r in run.results if r["host"] == "cursor" and r["kind"] == "fail-closed"}
    run.results = [r for r in run.results if r["test"] not in dropped]
    run.cases = [c for c in run.cases if f"{c[0]}::{c[1]}" not in dropped]
    _breach(tmp_path, run)


def test_a_matrix_short_of_its_tier_writes_nothing(tmp_path):
    run = FakeRun()
    run.scenarios += 1  # the tier holds one more scenario than ran (a -k filter, say)
    _breach(tmp_path, run)


def test_results_and_cases_must_be_one_run(tmp_path):
    run = FakeRun()
    run.results.append(
        {"kind": "matrix", "host": "codex", "channel": "prompt", "status": "pass", "test": "tests/x.py::y"}
    )
    _breach(tmp_path, run)


def test_a_case_that_passed_while_its_result_failed_writes_nothing(tmp_path):
    run = FakeRun()
    test = run.scenario("codex", "prompt", status="fail")
    index = next(i for i, c in enumerate(run.cases) if f"{c[0]}::{c[1]}" == test)
    file, name, _, reason = run.cases[index]
    run.cases[index] = (file, name, "passed", reason)
    _breach(tmp_path, run)


def test_a_channel_case_that_failed_without_a_result_writes_nothing(tmp_path):
    run = FakeRun()
    run.case("tests/test_fail_closed.py", "test_failure_semantics_follow_the_spec_tables", "failed")
    _breach(tmp_path, run)


@pytest.mark.parametrize("missing", ["junit.xml", "matrix.json", "enforcement.json"])
def test_a_missing_report_file_writes_nothing(tmp_path, missing):
    run = FakeRun()
    report = run.write(tmp_path / "e2e-report")
    (report / missing).unlink()
    stale = ev.EVIDENCE_DIR / "enforcement.json"
    stale.write_text("{}")
    code = en.main(["--e2e-report", str(report), "--out", str(stale)], now=NOW)
    assert code == 2 and not stale.exists()


def test_a_truncated_junit_writes_nothing(tmp_path):
    run = FakeRun()
    _breach(tmp_path, run, junit=run.junit()[:-60])


# --- the spec: a definition error -----------------------------------------------------------------


def _table(tmp_path: Path, change) -> Path:
    text = (ROOT / "docs" / "spec" / "decision-table.md").read_text(encoding="utf-8")
    path = tmp_path / "decision-table.md"
    path.write_text(change(text), encoding="utf-8")
    return path


def test_a_new_gap_row_is_a_definition_error(tmp_path):
    table = _table(
        tmp_path,
        lambda t: t.replace(
            "| All hosts | Text inside images",
            "| Codex | Tool calls in a new mode are not seen | Because |\n| All hosts | Text inside images",
        ),
    )
    with pytest.raises(ev.EvidenceDefinitionError, match="matches 0 rules"):
        en.spec_gaps(HOSTS, table)


def test_a_removed_gap_row_is_a_definition_error(tmp_path):
    table = _table(
        tmp_path,
        lambda t: "\n".join(line for line in t.splitlines() if "non-MCP tool output is not redacted" not in line),
    )
    with pytest.raises(ev.EvidenceDefinitionError, match="match no gap row"):
        en.spec_gaps(HOSTS, table)


def test_the_suite_disagreeing_with_the_spec_rows_is_a_definition_error(tmp_path):
    run = FakeRun()
    suite = run.suite()
    suite["coverage"]["codex"]["prompt"]["hard_gaps"] = ["the suite reads a gap the spec rows do not"]
    report = run.write(tmp_path / "e2e-report", suite=suite)
    out = ev.EVIDENCE_DIR / "enforcement.json"
    assert en.main(["--e2e-report", str(report), "--out", str(out)], now=NOW) == 3
    assert not out.exists()


# --- nothing planted reaches the evidence ---------------------------------------------------------


def test_no_name_note_or_reason_reaches_the_evidence(tmp_path):
    run = FakeRun()
    run.scenario("codex", "tool_output", status="fail")
    run.real_host("claude-code", "prompt", "pass", "pass")
    files = tmp_path / "real"
    rows = [{"channel": "tool_args", "status": "pass", "control": "pass", "name": PLANTED, "note": PLANTED}]
    _evidence_file(files, "codex", f"git:{SHA}", rows, "2026-12-04T05:00:00+00:00")
    code, evidence = produce(tmp_path, run, "--real-host-evidence", str(files))
    assert code == 1 and evidence is not None
    assert PLANTED not in json.dumps(evidence)
    assert PLANTED[4:20] not in json.dumps(evidence)


def test_the_written_evidence_scores_as_the_readiness_script_reads_it(tmp_path):
    run = FakeRun()
    for host, channel in (("claude-code", "prompt"), ("codex", "tool_args"), ("copilot", "tool_output")):
        run.real_host(host, channel, "pass", "pass")
    code, evidence = produce(tmp_path, run)
    assert code == 0
    tiers = [t for channels in evidence["metrics"]["matrix"].values() for t in channels.values()]
    expected = sum(rs.ENFORCEMENT_TIERS[t] for t in tiers) * 0.25 * 10 / len(HOSTS)
    assert abs(score(evidence) - expected) <= 0.005 + 1e-9  # rounded to two places, half either way
    report = rs.compute(
        THRESHOLDS, rs.load_toml(ROOT / "gates" / "baseline.toml"), ev.EVIDENCE_DIR, NOW.date()
    )
    dimension = next(d for d in report.dimensions if d.name == "enforcement")
    assert dimension.source == "measured" and dimension.score == score(evidence)


def test_the_fake_run_is_itself_consistent():
    run = FakeRun()
    assert copy.deepcopy(run).scenarios == run.scenarios
    assert len({f"{c[0]}::{c[1]}" for c in run.cases}) == len(run.cases)
