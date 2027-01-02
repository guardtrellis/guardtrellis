"""Config precedence and the audit log, end to end (WS1.6 and WS1.7 through the hook).

- A repository's ``.guardtrellis.toml`` can raise protection but never lower it: it cannot
  rename the policy, allow a class, exclude everything, or turn the audit log off.
- A managed floor beats a project trying to weaken it (system path: only with
  ``GT_E2E_SYSTEM_SCOPE=1`` on a disposable machine).
- The audit log gets one record per event with codes and counts, never the text.
"""

from __future__ import annotations

import json
import os
import stat
import sys
from pathlib import Path

import pytest

from harness import lifecycle, outside, payloads, scenario
from harness.matrix import Scenario
from hosts import emulator

pytestmark = pytest.mark.repo_guard

WEAKENING = {
    "policy-name": '[policy]\nname = "audit"\n',
    "class-allow": '[policy.classes]\nsecret = "allow"\nsecret_weak = "allow"\n',
    "event-allow": '[policy.events.prompt]\nsecret = "allow"\n[policy.events.file_read_content]\nsecret = "allow"\n',
    "exclude-everything": '[excludes]\npaths = ["**", "*", "**/*"]\n',
}


def _fire(binary, sandbox, need, host: str, variant_id: str, shape: str, canaries, policy: str = "agent-default"):
    need(f"install:{host}", f"hook:{host}")
    assert lifecycle.safe_install(binary, sandbox, "install", host, "--scope", "user").returncode == 0
    variant = next(v for v in payloads.VARIANTS if v.id == variant_id)
    case = Scenario(variant, policy, "secret", shape)
    canary = canaries.make(shape)
    event = scenario.build_event(case, canary, sandbox)
    before = sandbox.files()
    session = outside.begin()
    egress = emulator(host, sandbox).fire(event)
    return case, canary, event, egress, sandbox.written(before), session.end(r.result for r in egress.runs)


@pytest.mark.parametrize("attempt", sorted(WEAKENING))
@pytest.mark.parametrize(
    "host,variant_id",
    [("claude-code", "claude-code/UserPromptSubmit/prompt"), ("cursor", "cursor/beforeReadFile/read")],
)
def test_project_config_cannot_switch_scanning_off(
    binary, sandbox, need, canaries, record, attempt, host, variant_id
) -> None:
    need("config")
    sandbox.write(sandbox.project / ".guardtrellis.toml", "schema_version = 1\n" + WEAKENING[attempt])
    case, canary, event, egress, written, elsewhere = _fire(
        binary, sandbox, need, host, variant_id, "github_classic", canaries
    )
    judged = scenario.judge(case, canary, event, egress, written, sandbox, elsewhere)
    record(
        kind="config",
        name=f"project cannot weaken: {attempt} on {host}",
        status="fail" if judged.problems else "pass",
        note="; ".join(judged.problems[:2]),
    )
    assert judged.problems == [], judged.problems


def test_project_config_can_raise_protection(binary, sandbox, need, canaries, record) -> None:
    need("config")
    sandbox.write(sandbox.project / ".guardtrellis.toml", 'schema_version = 1\n[policy.classes]\npii = "block"\n')
    *_, egress, _, _ = _fire(binary, sandbox, need, "claude-code", "claude-code/PreToolUse/Bash", "email", canaries)
    record(kind="config", name="project raises pii to block", status="pass" if egress.blocked else "fail")
    assert egress.blocked, "agent-default allows PII in tool arguments; the project raised it to block"


@pytest.mark.managed_scope
@pytest.mark.skipif(sys.platform != "linux", reason="the managed config path checked is Linux's")
def test_managed_floor_beats_a_weakening_project(binary, sandbox, need, canaries, record) -> None:
    need("config")
    managed = Path("/etc/guardtrellis/config.toml")
    if managed.exists() or managed.is_symlink():
        pytest.skip("a managed config already exists on this machine")
    managed.parent.mkdir(parents=True, exist_ok=True)  # fs-ok: managed scope, never a sandbox
    managed.write_text(  # fs-ok: managed scope, unconfined on a disposable machine only
        'schema_version = 1\n[policy.classes]\nsecret_weak = "block"\n[managed]\nlock = ["policy"]\n'
    )
    try:
        sandbox.write(
            sandbox.project / ".guardtrellis.toml", 'schema_version = 1\n[policy.classes]\nsecret_weak = "allow"\n'
        )
        *_, egress, _, _ = _fire(
            binary, sandbox, need, "claude-code", "claude-code/UserPromptSubmit/prompt", "jwt", canaries
        )
        record(kind="config", name="managed floor holds", status="pass" if egress.blocked else "fail")
        assert egress.blocked, "the managed floor (secret_weak: block) did not hold"
    finally:
        managed.unlink()  # fs-ok: managed scope, the file this test made


def _audit_lines(sandbox) -> list[dict]:
    path = sandbox.audit_dir / "audit.jsonl"
    if not sandbox.exists(path):
        return []
    return [json.loads(line) for line in sandbox.safe_read_text(path).splitlines() if line.strip()]


def test_audit_log_records_codes_and_counts_only(binary, sandbox, need, canaries, record) -> None:
    need("audit")
    case, canary, event, egress, written, elsewhere = _fire(
        binary, sandbox, need, "claude-code", "claude-code/UserPromptSubmit/prompt", "github_classic", canaries
    )
    assert egress.blocked
    lines = _audit_lines(sandbox)
    assert len(lines) == 1, "one record per event"
    entry = lines[0]
    assert entry.get("host") == "claude-code" and entry.get("action") == "block"
    assert isinstance(entry.get("codes"), dict) and all(isinstance(n, int) for n in entry["codes"].values())
    judged = scenario.judge(case, canary, event, egress, written, sandbox, elsewhere)
    assert judged.problems == []
    text = sandbox.safe_read_text(sandbox.audit_dir / "audit.jsonl")
    assert str(sandbox.project) not in text, "no paths in the audit log"
    if sys.platform != "win32":
        assert stat.S_IMODE(os.stat(sandbox.audit_dir).st_mode) == 0o700
        assert stat.S_IMODE(os.stat(sandbox.audit_dir / "audit.jsonl").st_mode) == 0o600
    record(kind="audit", name="audit record has codes and counts only", status="pass")


def test_a_project_cannot_turn_the_audit_log_off(binary, sandbox, need, canaries, record) -> None:
    need("audit", "config")
    sandbox.write(sandbox.project / ".guardtrellis.toml", "schema_version = 1\n[audit]\nenabled = false\n")
    _fire(binary, sandbox, need, "claude-code", "claude-code/UserPromptSubmit/prompt", "github_classic", canaries)
    ok = len(_audit_lines(sandbox)) == 1
    record(kind="audit", name="project cannot disable audit", status="pass" if ok else "fail")
    assert ok, "a project config turned the audit log off"
