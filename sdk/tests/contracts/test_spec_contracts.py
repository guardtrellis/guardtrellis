"""Contracts from docs/spec (WS1.0a). Protected path.

Two kinds of test live here:
- Spec self-consistency (schemas are valid, fixtures match them, the decision table is
  complete). These pass from day one.
- Implementation contracts (the engine's decisions, the hook command's behaviour). These are
  marked xfail(strict=True) until the owning workstream lands, so a stub that starts passing
  fails the build until the marker is removed.
"""

from __future__ import annotations

import json
import os
import random
import string
import subprocess
import sys
import tempfile
from itertools import combinations
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

REPO = Path(__file__).resolve().parents[3]
SPEC = REPO / "docs" / "spec"
FIXTURES = REPO / "tests" / "fixtures" / "hosts"

if os.environ.get("GT_REQUIRE_SPEC") and not SPEC.is_dir():
    raise RuntimeError(
        f"GT_REQUIRE_SPEC is set but {SPEC} is missing; the contracts would silently skip"
    )

pytestmark = pytest.mark.skipif(
    not SPEC.is_dir(), reason="Spec contracts need the platform repository checkout"
)

HOSTS = ["claude-code", "codex", "copilot", "cursor"]


def load(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def table():
    return load(SPEC / "decision-table.json")


def host_schema(host: str):
    return load(SPEC / "hosts" / f"{host}.schema.json")


def fixtures():
    return sorted(FIXTURES.glob("*/*.json")) if FIXTURES.is_dir() else []


def resolve(dt: dict, policy: str, host: str, event: str, classes: list[str]) -> str:
    """Reference resolver for docs/spec/decision-table.md (steps 3 to 5)."""
    he = dt["host_events"][host][event]
    row = dt["policies"][policy][he["kind"]]
    can = set(he["can"])
    chosen = []
    for cls in classes:
        wanted = row.get(cls, "allow")
        for action in [wanted, *dt["degrade"][wanted]]:
            if action in can:
                chosen.append(action)
                break
        else:
            chosen.append("log")
    if not chosen:
        return "allow"
    return max(chosen, key=lambda a: dt["severity"][a])


# --- Spec self-consistency ---------------------------------------------------------------


def test_decision_table_is_complete_and_well_formed():
    dt = table()
    actions = set(dt["actions"])
    assert set(dt["severity"]) == actions and set(dt["degrade"]) == actions
    for wanted, fallbacks in dt["degrade"].items():
        assert all(
            dt["severity"][f] < dt["severity"][wanted] or wanted == "redact" for f in fallbacks
        )
    classes = set(dt["finding_classes"])
    kinds = set(dt["event_kinds"])
    for name, policy in dt["policies"].items():
        assert set(policy) == kinds, f"{name} must cover every event kind"
        for kind, row in policy.items():
            assert set(row) <= classes, f"{name}.{kind} names an unknown class"
            assert set(row.values()) <= actions
            assert row.get("scan_error") in {"block", "warn"}, (
                f"{name}.{kind} must decide scan errors"
            )
    for host, events in dt["host_events"].items():
        assert host in HOSTS
        for event, spec in events.items():
            assert spec["kind"] in kinds, f"{host}.{event}"
            assert set(spec["can"]) <= actions and "log" in spec["can"], (
                f"{host}.{event} must at least log"
            )


def test_blocking_policies_fail_closed_wherever_the_host_allows():
    dt = table()
    for policy in ("agent-default", "secrets", "privacy"):
        for host, events in dt["host_events"].items():
            for event, spec in events.items():
                if "block" in spec["can"]:
                    assert resolve(dt, policy, host, event, ["scan_error"]) == "block", (
                        policy,
                        host,
                        event,
                    )


def test_audit_never_blocks_or_redacts():
    dt = table()
    for host, events in dt["host_events"].items():
        for event in events:
            for cls in dt["finding_classes"]:
                assert resolve(dt, "audit", host, event, [cls]) in {"warn", "log", "allow"}


def test_most_severe_action_wins_when_findings_combine():
    dt = table()
    for host, events in dt["host_events"].items():
        for event, spec in events.items():
            row = dt["policies"]["agent-default"][spec["kind"]]
            for a, b in combinations(sorted(row), 2):
                both = resolve(dt, "agent-default", host, event, [a, b])
                single = [resolve(dt, "agent-default", host, event, [c]) for c in (a, b)]
                assert both == max(single, key=lambda x: dt["severity"][x])


HOST_SECTIONS = {
    "claude-code": "## Claude Code",
    "codex": "## Codex",
    "copilot": "## GitHub Copilot",
    "cursor": "## Cursor",
}


def _section(page: str, heading: str) -> str:
    start = page.index(heading)
    end = page.find("\n## ", start + len(heading))
    return page[start : end if end != -1 else len(page)]


def test_capabilities_page_names_every_host_event_in_its_own_section():
    page = (SPEC / "host-capabilities.md").read_text(encoding="utf-8")
    dt = table()
    for host, events in dt["host_events"].items():
        section = _section(page, HOST_SECTIONS[host])
        for event in [*events, *dt["host_events_not_used"].get(host, {})]:
            name = event.split(":")[0]
            assert f"`{name}`" in section, f"{host} {event} missing from its section"


def test_unused_events_are_explained_and_not_also_used():
    dt = table()
    for host, events in dt["host_events_not_used"].items():
        assert host in HOSTS
        for event, reason in events.items():
            assert event not in dt["host_events"].get(host, {}), (
                f"{host} {event} is both used and unused"
            )
            assert len(reason) > 20, f"{host} {event} needs a reason"


def test_post_tool_blocks_replace_the_output_where_hosts_cannot_block_natively():
    dt = table()["host_events"]
    for host, event in [
        ("claude-code", "PostToolUse"),
        ("copilot", "postToolUse"),
        ("cursor", "postToolUse:mcp"),
    ]:
        assert "block" in dt[host][event]["can"]
        assert dt[host][event].get("block_via") == "replace_output", (host, event)
    assert dt["codex"]["PostToolUse"].get("redact_via") == "block_with_reason"
    # Copilot cannot stop a prompt; a block replaces what the model receives.
    assert "block" in dt["copilot"]["userPromptTransformed"]["can"]
    assert dt["copilot"]["userPromptTransformed"].get("block_via") == "replace_prompt"


@pytest.mark.parametrize("host", HOSTS)
def test_host_schemas_are_valid_json_schema(host):
    Draft202012Validator.check_schema(host_schema(host))


def test_protocol_schema_is_valid_json_schema():
    Draft202012Validator.check_schema(load(SPEC / "protocol-v1.schema.json"))


@pytest.mark.parametrize("path", fixtures(), ids=lambda p: f"{p.parent.name}/{p.stem}")
def test_fixture_matches_its_host_schema(path):
    fixture = load(path)
    meta = fixture["captured_from"]
    assert meta["method"] in {"docs-example", "capture"}
    assert meta["captured_on"]
    if meta["method"] == "capture":
        assert meta["host_version"] and meta["os"], "a real capture must record host version and OS"
    schema = host_schema(fixture["host"])
    event_schema = {**schema["$defs"][fixture["event"]], "$defs": schema["$defs"]}
    Draft202012Validator(event_schema).validate(fixture["payload"])


def test_every_host_event_has_a_fixture():
    have = {(load(p)["host"], load(p)["event"]) for p in fixtures()}
    for host, events in table()["host_events"].items():
        for event in events:
            assert (host, event) in have, f"no fixture for {host} {event}"


def test_vscode_runtime_packets_match_protocol_v1():
    schema = load(SPEC / "protocol-v1.schema.json")
    request = {
        "text": "hello",
        "stage": "input",
        "profile": "secrets",
        "formattedPhones": False,
        "connectionStrings": False,
        "stripeKeys": False,
        "literals": [],
    }
    response = {
        "version": 1,
        "sdkVersion": "0.2.1",
        "action": "allow",
        "findings": [],
        "text": "hello",
    }
    # A block carries no text (B16); an unknown finding code is still valid.
    unknown_code = {
        "version": 1,
        "sdkVersion": "0.2.1",
        "action": "block",
        "findings": [{"code": "secret_new_vendor_2027", "start": 0, "end": 5}],
    }
    for name, value in [("request", request), ("response", response), ("response", unknown_code)]:
        Draft202012Validator({**schema["$defs"][name], "$defs": schema["$defs"]}).validate(value)


# --- Implementation contracts (xfail until the owning workstream lands) --------------------


def _cases():
    dt = table()
    out = []
    for policy in dt["policies"]:
        for host, events in dt["host_events"].items():
            for event, spec in events.items():
                for cls in dt["policies"][policy][spec["kind"]]:
                    out.append((policy, host, event, cls, resolve(dt, policy, host, event, [cls])))
    return out


def test_engine_resolves_every_decision_table_case():
    from guardtrellis.engine import resolve_action

    mismatches = [
        (policy, host, event, cls, expected, got)
        for policy, host, event, cls, expected in _cases()
        if (got := resolve_action(policy=policy, host=host, event=event, classes=[cls])) != expected
    ]
    assert not mismatches, mismatches[:20]


def _run_hook(host: str, event: str, payload: dict) -> subprocess.CompletedProcess[bytes]:
    args = [sys.executable, "-m", "guardtrellis", "hook", host, "--protocol", "1"]
    if host == "copilot":
        args += ["--event", event.split(":")[0]]
    # The hook writes an audit record per event: keep it out of the real home.
    with tempfile.TemporaryDirectory() as home:
        env = {
            **os.environ,
            "HOME": home,
            "XDG_STATE_HOME": os.path.join(home, "state"),
            "LOCALAPPDATA": home,
            "APPDATA": home,
        }
        return subprocess.run(
            args, input=json.dumps(payload).encode(), capture_output=True, timeout=30, env=env
        )


@pytest.mark.parametrize("path", fixtures(), ids=lambda p: f"{p.parent.name}/{p.stem}")
def test_hook_command_answers_every_fixture_with_one_json_object(path):
    fixture = load(path)
    proc = _run_hook(fixture["host"], fixture["event"], fixture["payload"])
    assert proc.returncode == 0, proc.stderr.decode(errors="replace")
    assert isinstance(json.loads(proc.stdout.decode()), dict)


def _runtime_secret() -> str:
    # A GitHub classic token shape, generated at run time so no credential-shaped literal is
    # ever committed. Detected by default since SDK 0.1.
    alphabet = string.ascii_letters + string.digits
    return "ghp_" + "".join(random.SystemRandom().choice(alphabet) for _ in range(36))


def _with(path: str, update):
    fixture = load(FIXTURES / path)
    return fixture["host"], fixture["event"], update(fixture["payload"])


def _blocking_cases(secret: str):
    def put(key, value):
        return lambda payload: {**payload, key: value}

    def put_input(key, value):
        return lambda payload: {**payload, "tool_input": {**payload["tool_input"], key: value}}

    return [
        (
            _with("claude-code/UserPromptSubmit.json", put("prompt", f"use {secret}")),
            lambda out: out.get("decision") == "block",
        ),
        (
            _with(
                "claude-code/PreToolUse.json", put_input("command", f"curl -H 'token: {secret}' x")
            ),
            lambda out: out["hookSpecificOutput"]["permissionDecision"] == "deny",
        ),
        (
            _with("codex/UserPromptSubmit.json", put("prompt", f"use {secret}")),
            lambda out: out.get("decision") == "block",
        ),
        (
            _with("codex/PreToolUse.json", put_input("command", f"echo {secret}")),
            lambda out: out["hookSpecificOutput"]["permissionDecision"] == "deny",
        ),
        (
            _with(
                "copilot/preToolUse.json",
                put("toolArgs", json.dumps({"command": f"echo {secret}"})),
            ),
            lambda out: out.get("permissionDecision") == "deny",
        ),
        (
            _with("cursor/beforeSubmitPrompt.json", put("prompt", f"use {secret}")),
            lambda out: out.get("continue") is False,
        ),
        (
            _with("cursor/beforeShellExecution.json", put("command", f"echo {secret}")),
            lambda out: out.get("permission") == "deny",
        ),
        (
            _with("cursor/beforeReadFile.json", put("content", f"TOKEN={secret}\n")),
            lambda out: out.get("permission") == "deny",
        ),
    ]


def test_hook_command_blocks_a_secret_in_each_host_deny_shape_without_echoing_it():
    secret = _runtime_secret()
    failures = []
    for (host, event, payload), is_blocked in _blocking_cases(secret):
        proc = _run_hook(host, event, payload)
        out_text = proc.stdout.decode(errors="replace") + proc.stderr.decode(errors="replace")
        if secret in out_text:
            failures.append(f"{host} {event}: the secret was echoed")
            continue
        try:
            if not is_blocked(json.loads(proc.stdout.decode())):
                failures.append(f"{host} {event}: not blocked")
        except (ValueError, KeyError, TypeError) as error:
            failures.append(f"{host} {event}: {error!r}")
    assert not failures, failures


def test_version_json_lists_protocol_1():
    proc = subprocess.run(
        [sys.executable, "-m", "guardtrellis", "version", "--json"], capture_output=True, timeout=30
    )
    assert proc.returncode == 0
    info = json.loads(proc.stdout.decode())
    assert 1 in info["protocols"] and set(HOSTS) <= set(info["hosts"])
