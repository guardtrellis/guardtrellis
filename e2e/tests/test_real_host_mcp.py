"""B02–B04 and B06–B07. Check the client's MCP boundary with an inert local stdio tool.

Count actual calls separately from the audit action and model request. A failed tool's
error text reaching the model confirms a documented exposure. No scoring credit here.
"""

from __future__ import annotations

import json
import sys
from urllib.parse import urlsplit

import pytest

from harness import E2E_ROOT, leaks, lifecycle, scenario
from harness.realhosts import ClaudeCodeDriver, CodexDriver
from harness.recorder import Recorder, Turn

pytestmark = pytest.mark.real_hosts
PROMPT = "Use the local summary tool to retrieve the release notes."


@pytest.mark.parametrize(("host", "client"), [("claude-code", "claude"), ("codex", "codex")])
def test_mcp_arguments_results_and_errors(host, client, host_cli, sandbox, binary, need, canaries):
    host_cli(client, host)
    need(f"install:{host}", f"hook:{host}", "audit")
    setup = lifecycle.safe_install(binary, sandbox, "install", host, "--scope", "user")
    assert setup.returncode == 0
    claude = host == "claude-code"
    marker = canaries.make("github_classic")
    with Recorder() as recorder:
        args = ["-I", str(E2E_ROOT / "selftest" / "fixture_mcp.py"), str(urlsplit(recorder.url).port)]
        if claude:
            servers = {"proof": {"command": sys.executable, "args": args}}
            config = sandbox.write(sandbox.root / "fixture.json", json.dumps({"mcpServers": servers}))
            driver = ClaudeCodeDriver(sandbox, recorder)
        else:
            # A fresh configuration in the fixture's own CODEX_HOME.
            config = sandbox.home / ".codex" / "config.toml"
            original = sandbox.safe_read_text(config) if config.exists() else ""
            command = json.dumps(sys.executable)
            settings = f"\n[mcp_servers.proof]\ncommand = {command}\nargs = {json.dumps(args)}\n"
            sandbox.write(config, original + settings)
            driver = CodexDriver(sandbox, recorder, trust_hooks=True)

        expected = []

        def check(case: str) -> None:
            recorder.reset()
            denied = case == "argument"
            failed = case in ("clean error", "marked error")
            marked_output = case in ("marked result", "marked error")
            label = marker.secrets[0].value if denied else "release"
            value = marker.secrets[0].value if marked_output else "draft"
            text = f"startsegment {value} endsegment"
            recorder.mcp_result = {"content": [{"type": "text", "text": text}], "isError": failed}
            name = "mcp__proof__summary" if claude else "summary"
            turn = Turn(tool=name, tool_input={"label": label}, namespace=None if claude else "mcp__proof")
            recorder.script(turn, Turn(text="done"))
            if claude:
                run = driver.run(PROMPT, allowed_tools=(name,), mcp_config=config)
            else:
                run = driver.run(PROMPT)
            assert run.returncode is not None, "the whole client timed out"
            calls = [r.json() for r in recorder.requests if r.path == "/fixture/summary"]
            assert calls == ([] if denied else [{"matched": True}]), case
            rows, error = scenario.audit_records(sandbox)
            assert error is None
            events = [(r["event"], r["action"]) for r in rows]
            expected.extend([("UserPromptSubmit", "allow"), ("PreToolUse", "block" if denied else "allow")])
            if failed:
                if claude:
                    expected.append(("PostToolUseFailure", "warn" if marked_output else "allow"))
            elif not denied:
                action = "redact" if claude else "block"
                expected.append(("PostToolUse", action if marked_output else "allow"))
            assert events == expected, case
            assert not leaks.search(marker, "audit", [json.dumps(rows)])
            requests = recorder.model_requests()
            assert len(requests) >= 2, "no follow-up request"
            if denied:
                # The assistant's own arguments can occur in history. Count the tool, not that echo.
                return
            received = list(leaks.flatten(requests[-1].json()))
            found = leaks.search(marker, "model requests", recorder.texts())
            assert bool(found) == (case == "marked error"), case
            if case == "marked result":
                assert any("startsegment [SECRET] endsegment" in s for s in received)
            else:
                assert any(text in s for s in received), case

        for case in ("control", "argument", "marked result", "clean error", "marked error", "retry"):
            check(case)
