"""Reports: the markdown matrix, and enforcement evidence that scripts/readiness_score.py
accepts, with contract-tested and verified tiers earned the documented way only."""

from __future__ import annotations

import datetime as dt
import json
import subprocess
import sys
from pathlib import Path

from harness import REPO_ROOT, reports


def _row(host: str, channel: str, status: str, protected: bool = True, **extra) -> dict:
    return {
        "kind": "matrix",
        "host": host,
        "event": "E",
        "variant": channel,
        "channel": channel,
        "policy": "agent-default",
        "cls": "secret",
        "form": "plain",
        "expected": "blocked",
        "observed": "blocked",
        "status": status,
        "protected": protected,
        **extra,
    }


def test_markdown_shows_outcomes_gaps_and_failures() -> None:
    rows = [
        _row("claude-code", "prompt", "pass"),
        _row("copilot", "prompt", "gap", protected=False, observed="allowed"),
        _row("cursor", "tool_output", "fail", observed="allowed", note="outcome allowed"),
        {"kind": "performance", "name": "p95", "status": "pass", "note": "p95 200 ms"},
    ]
    text = reports.render_markdown(rows, {"binary": "b", "tier": "fast"})
    assert "| claude-code | E | prompt | blocked |" in text
    assert "| copilot | E | prompt | gap |" in text
    assert "| cursor | E | tool_output | FAIL |" in text
    assert "p95 200 ms" in text and "## Failures" in text


def test_fail_closed_and_robustness_failures_withdraw_a_channel(tmp_path: Path) -> None:
    rows = [_row("claude-code", "tool_output", "pass")]
    assert (
        reports.enforcement_matrix(rows, dt.date(2026, 12, 2), tmp_path)["claude-code"]["tool_output"]
        == "contract-tested"
    )
    for kind in ("fail-closed", "robustness"):
        extra = {"kind": kind, "host": "claude-code", "channel": "tool_output", "status": "fail", "name": "x"}
        tier = reports.enforcement_matrix([*rows, extra], dt.date(2026, 12, 2), tmp_path)["claude-code"]["tool_output"]
        assert tier == "none", kind


def test_enforcement_tiers(tmp_path: Path) -> None:
    rows = [
        _row("claude-code", "prompt", "pass"),
        _row("claude-code", "tool_args", "pass"),
        _row("claude-code", "tool_args", "fail"),
        _row("copilot", "prompt", "gap", protected=False),
        _row("codex", "prompt", "xfail"),
    ]
    matrix = reports.enforcement_matrix(rows, dt.date(2026, 12, 2), tmp_path)
    assert set(matrix) == {"claude-code", "codex", "copilot", "cursor"}
    assert matrix["claude-code"]["prompt"] == "contract-tested"
    assert matrix["claude-code"]["tool_args"] == "none"  # a failure anywhere in the cell
    assert matrix["copilot"]["prompt"] == "none"  # a documented gap is never a pass
    assert matrix["codex"]["prompt"] == "none"  # pending is not tested
    assert matrix["cursor"] == dict.fromkeys(reports.CHANNELS, "none")


def test_verified_only_from_fresh_controlled_evidence_for_this_build(tmp_path: Path) -> None:
    rows = [_row(c_host, c, "pass") for c_host in ("claude-code",) for c in ("prompt", "file_read", "tool_args")]
    evidence = {
        "host": "claude-code",
        "date": "2026-12-01T10:00:00+00:00",
        "binary_version": "0.3.0",
        "binary_identity": "git:1111111111111111111111111111111111111111",
        "results": [
            {"channel": "prompt", "status": "pass", "protected": True, "control": "pass"},
            {"channel": "file_read", "status": "pass", "protected": True, "control": "pass"},
            {"channel": "file_read", "status": "fail", "protected": True, "control": "pass"},
            {"channel": "tool_args", "status": "pass", "protected": True, "control": "fail"},
        ],
    }
    (tmp_path / "claude-code.json").write_text(
        json.dumps(evidence)
    )  # fs-ok: evidence planted under tmp_path, not a sandbox
    day = dt.date(2026, 12, 2)
    this_build = evidence["binary_identity"]
    matrix = reports.enforcement_matrix(rows, day, tmp_path, this_build)
    assert matrix["claude-code"]["prompt"] == "verified"
    assert matrix["claude-code"]["file_read"] == "contract-tested"  # a failure in the file
    assert matrix["claude-code"]["tool_args"] == "contract-tested"  # its control failed
    # Another build with the same version string: the evidence says nothing about it.
    other_build = "git:2222222222222222222222222222222222222222"
    assert reports.enforcement_matrix(rows, day, tmp_path, other_build)["claude-code"]["prompt"] == "contract-tested"
    assert reports.enforcement_matrix(rows, day, tmp_path, None)["claude-code"]["prompt"] == "contract-tested"
    assert (
        reports.enforcement_matrix(rows, dt.date(2027, 3, 1), tmp_path, this_build)["claude-code"]["prompt"]
        == "contract-tested"
    )
    # Acceptance C07: verified host evidence expires at 30 days.
    for today, tier in ((dt.date(2026, 12, 30), "verified"), (dt.date(2026, 12, 31), "contract-tested")):
        assert reports.enforcement_matrix(rows, today, tmp_path, this_build)["claude-code"]["prompt"] == tier
    cell = reports.coverage(rows, day, tmp_path, this_build)["claude-code"]["prompt"]
    assert cell["evidence"] == ["claude-code.json"] and cell["pass"] == 1


def test_evidence_without_a_build_identity_verifies_nothing(tmp_path: Path) -> None:
    rows = [_row("claude-code", "prompt", "pass")]
    evidence = {
        "host": "claude-code",
        "date": "2026-12-01T10:00:00+00:00",
        "binary_version": "0.3.0",
        "results": [{"channel": "prompt", "status": "pass", "protected": True, "control": "pass"}],
    }
    (tmp_path / "claude-code.json").write_text(
        json.dumps(evidence)
    )  # fs-ok: evidence planted under tmp_path, not a sandbox
    for identity in ("0.3.0", "git:1111111111111111111111111111111111111111", None):
        tier = reports.enforcement_matrix(rows, dt.date(2026, 12, 2), tmp_path, identity)["claude-code"]["prompt"]
        assert tier == "contract-tested", identity


def test_a_channel_with_an_unprotected_or_unenforced_gap_is_none(tmp_path: Path) -> None:
    holes = reports.hard_gaps()
    assert {("cursor", "tool_output"), ("copilot", "prompt")} <= set(holes)
    assert ("cursor", "file_read") not in holes
    rows = [_row(h, c, "pass") for h in ("claude-code", "codex", "copilot", "cursor") for c in reports.CHANNELS]
    cells = reports.coverage(rows, dt.date(2026, 12, 2), tmp_path)
    for (host, channel), texts in holes.items():
        assert cells[host][channel]["tier"] == "none", (host, channel)
        assert cells[host][channel]["hard_gaps"] == texts
    assert cells["claude-code"]["tool_output"]["tier"] == "contract-tested"


def test_cursor_read_requires_the_path_gate_even_with_real_evidence(tmp_path: Path) -> None:
    def tier(row):
        live = {"kind": "real-host", "host": "cursor", "channel": "file_read", "status": "pass", "control": "pass"}
        return reports.enforcement_matrix([row, live], evidence_dir=tmp_path)["cursor"]["file_read"]

    row = _row("cursor", "file_read", "pass", event="preToolUse", variant="Read", cls="sensitive_path")
    assert tier(row) == "contract-tested"
    for change in ({"event": "beforeTabFileRead"}, {"cls": "scan_error"}, {"observed": "allowed"}):
        assert tier(row | change) == "none"


def test_readiness_score_accepts_the_evidence(tmp_path: Path) -> None:
    rows = [_row(h, c, "pass") for h in ("claude-code", "codex", "copilot", "cursor") for c in reports.CHANNELS]
    rows.append(_row("cursor", "file_read", "pass", event="preToolUse", variant="Read", cls="sensitive_path"))
    evidence_dir = tmp_path / "evidence"
    real_host_dir = tmp_path / "no-real-host-evidence"  # never the checkout's e2e/evidence
    reports.write_readiness(evidence_dir / "enforcement.json", rows, {"tier": "fast", "binary": "b"}, real_host_dir)
    proc = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "scripts" / "readiness_score.py"),
            "--evidence-dir",
            str(evidence_dir),
            "--format",
            "json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    enforcement = next(d for d in json.loads(proc.stdout)["dimensions"] if d["name"] == "enforcement")
    cells = 4 * len(reports.CHANNELS)
    expected = 10 * 0.6 * (cells - len(reports.hard_gaps())) / cells
    assert enforcement["source"] == "measured" and abs(enforcement["score"] - expected) < 0.06
