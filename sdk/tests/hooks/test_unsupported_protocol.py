"""A hook config written for another protocol (docs/spec/hook-cli.md): the binary answers
as for a scan error and says which version to install, on every host event, including
those whose answer has no room for a message (e2e E4: a hook that answered `{}` while
stderr named nothing)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from hookutil import REPO, load_fixture

import guardtrellis

TABLE = json.loads((REPO / "docs" / "spec" / "decision-table.json").read_text())
FIXTURE_FOR = {
    (fixture.parent.name, json.loads(fixture.read_text())["event"]): fixture
    for fixture in sorted((REPO / "tests" / "fixtures" / "hosts").glob("*/*.json"))
}


# Answers that replace what the model sees; hosts read them only on exit 0.
REPLACING = {"modifiedResult", "modifiedTransformedPrompt", "updated_mcp_tool_output"}


def _run(env: dict[str, str], cwd: Path, args: list[str], payload: Any) -> Any:
    return subprocess.run(
        [sys.executable, "-m", "guardtrellis", *args],
        input=json.dumps(payload).encode(),
        capture_output=True,
        env=env,
        cwd=cwd,
        timeout=60,
    )


CASES = [(host, event) for host, events in TABLE["host_events"].items() for event in events]


@pytest.mark.parametrize("host,event", CASES, ids=[f"{h}-{e}" for h, e in CASES])
@pytest.mark.parametrize("protocol", ["99", "0", "1.1"])
def test_every_event_fails_closed_and_names_the_version_to_install(
    env, tmp_path, host, event, protocol
):
    path: Path = FIXTURE_FOR[(host, event)]
    payload = load_fixture(f"{host}/{path.name}")["payload"]
    flag = event.split(":")[0] if host == "copilot" else None
    args = ["hook", host, "--protocol", protocol, *(["--event", flag] if flag else [])]
    proc = _run(env, tmp_path, args, payload)
    answer = json.loads(proc.stdout)  # one JSON object, the host's scan-error answer
    assert isinstance(answer, dict)
    # Exit 2, except an answer that replaces tool output, which hosts read only on exit 0.
    replaces = REPLACING & set(answer) or (
        "updatedToolOutput" in answer.get("hookSpecificOutput", {})
    )
    assert proc.returncode == (0 if replaces else 2), args
    err = proc.stderr.decode()
    assert f"GuardTrellis {guardtrellis.__version__} speaks hook protocol 1" in err
    assert f"guardtrellis install {host}" in err
    # What to install is named by the protocol the hook asked for (review N3): the binary
    # cannot know which release that is, but every release says which protocols it speaks.
    wanted = protocol if protocol.isdigit() else "the hook protocol this hook names"
    named = f"hook protocol {wanted}" if protocol.isdigit() else wanted
    assert f"Install a GuardTrellis version that speaks {named}" in err


def test_a_protocol_value_is_never_echoed_raw(env, tmp_path):
    payload = load_fixture("claude-code/UserPromptSubmit.json")["payload"]
    args = ["hook", "claude-code", "--protocol", "9" * 300 + "<script>"]
    proc = _run(env, tmp_path, args, payload)
    assert proc.returncode == 2
    assert b"<script>" not in proc.stdout + proc.stderr
    assert b"9" * 40 not in proc.stdout + proc.stderr


@pytest.mark.parametrize("host,event", CASES, ids=[f"{h}-{e}" for h, e in CASES])
def test_an_unsupported_protocol_is_a_cannot_decide_case_under_audit_too(
    env, tmp_path, host, event
):
    """Integrator's decision (int-fix 1 review 2): under every policy, audit included, an
    unsupported protocol answers as when GuardTrellis cannot decide: the host's block where
    the event has one, exit 2 (0 for an answer that replaces tool output, which hosts read
    only on exit 0), and the version to install on stderr. A user config setting audit
    changes nothing either."""
    path: Path = FIXTURE_FOR[(host, event)]
    payload = load_fixture(f"{host}/{path.name}")["payload"]
    flag = event.split(":")[0] if host == "copilot" else None
    base = ["hook", host, "--protocol", "99", *(["--event", flag] if flag else [])]
    config = Path(env["XDG_CONFIG_HOME"]) / "guardtrellis" / "config.toml"
    config.parent.mkdir(parents=True, exist_ok=True)
    config.write_text('schema_version = 1\n[policy]\nname = "audit"\n')
    plain = _run(env, tmp_path, base, payload)
    audited = _run(env, tmp_path, [*base, "--policy", "audit"], payload)
    assert audited.stdout == plain.stdout and audited.returncode == plain.returncode
    assert "Install a GuardTrellis version that speaks hook protocol 99" in audited.stderr.decode()
    # And that answer is the host's block, held to the shape directly (review 3, N1): the
    # decision table's block (or output replacement) for this event, never an allow.
    answer = json.loads(audited.stdout)
    can = TABLE["host_events"][host][event].get("can", [])
    replaces = REPLACING & set(answer) or (
        "updatedToolOutput" in answer.get("hookSpecificOutput", {})
    )
    assert audited.returncode == (0 if replaces else 2)
    if "block" in can:
        assert answer and answer != {}, (host, event)
        text = json.dumps(answer)
        assert any(
            marker in text
            for marker in (
                '"deny"',
                '"block"',
                '"continue": false',
                "withheld",
                '"permission"',
                '"modifiedTransformedPrompt": "[GuardTrellis blocked this prompt',
            )
        ), (host, event, text)
