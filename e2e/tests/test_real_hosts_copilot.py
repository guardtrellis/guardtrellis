"""Copilot CLI through the arm's routes (WS2.3), against the loopback recorder.

Run with ``python e2e/run.py --tier real-hosts -k copilot``. Moved here from the arms'
tests/arms/e2e_drivers.

Copilot CLI talks to the recorder through its own bring-your-own-model settings
(`COPILOT_PROVIDER_BASE_URL`, `COPILOT_MODEL`), which need no GitHub sign-in, and runs
non-interactively (`copilot -p`) with every tool allowed (`COPILOT_ALLOW_ALL=true`, which
also trusts the working directory so its `.github/hooks` load), reading a runtime cache the
session filled once (``harness.realhosts.copilot_cache``: Copilot's runtime does not fit a
sandbox). Two routes:

- user scope: `guardtrellis install copilot`, hooks in `~/.copilot/hooks/guardtrellis.json`;
- the portable repository file: arms/copilot's `templates/.github/hooks/guardtrellis.json`
  generated in another home and used unchanged here, with the binary under test at
  delivery's stable path in this sandbox.

Results go to the copilot evidence file. A prompt cannot be stopped, only replaced: its test
looks at what the model received, in that turn and in the resumed session.
"""

from __future__ import annotations

import json
import shlex
from typing import Any

import pytest

from harness import E2E_ROOT, leaks, lifecycle, scenario
from harness.realhosts import CopilotDriver, arm_digests, failing_hook, version_of, write_evidence
from harness.recorder import Recorder, Turn
from harness.sandbox import make_sandbox, remove_sandbox
from hosts import reference_path

pytestmark = pytest.mark.real_hosts
TEMPLATE = E2E_ROOT.parent / "arms" / "copilot" / "templates" / ".github" / "hooks" / "guardtrellis.json"
BENIGN = "The build passed and the README needs a new section."
UNCHECKED = "outside-write check unchecked: the host's own writes cannot be told from its hooks'"
NETWORK = "network-leak check not covered: real-host runs keep the network the CLI needs"


@pytest.fixture(scope="session")
def evidence(request, binary):
    collected: list[dict[str, Any]] = []
    yield collected
    if collected:
        write_evidence(
            "copilot",
            version_of("copilot"),
            binary.label,
            collected,
            binary_version=(binary.version_info or {}).get("version"),
            binary_identity=binary.identity(),
            route="routes",
            arm_files=arm_digests(TEMPLATE.relative_to(E2E_ROOT.parent).as_posix()),
        )


@pytest.fixture(params=["user scope", "portable repository file"])
def copilot(request, binary, sandbox, tmp_path, need, host_cli):
    host_cli("copilot", "Copilot CLI")
    need("install:copilot", "hook:copilot")
    if request.param == "user scope":
        result = lifecycle.safe_install(binary, sandbox, "install", "copilot", "--scope", "user")
        assert result.returncode == 0, result.err[-300:]
    else:
        # B11. Generate the shared file in a different developer's sandbox. Their
        # machine-specific paths and receipts must play no role in this session.
        author = make_sandbox(tmp_path)
        try:
            generated = author.project / ".github" / "hooks" / "guardtrellis.json"
            for _ in range(2):
                result = lifecycle.safe_install(
                    binary, author, "install", "copilot", "--scope", "project", "--portable"
                )
                assert result.returncode == 0, result.err[-300:]
                text = author.safe_read_text(generated)
                assert str(author.root) not in text
                assert text == TEMPLATE.read_text(encoding="utf-8")  # fs-ok: checkout's arm template, read only
        finally:
            remove_sandbox(author)
        stable = sandbox.xdg("data") / "guardtrellis" / "bin" / "guardtrellis"
        if (binary.version_info or {}).get("build", {}).get("frozen"):
            staged = lifecycle.moved_binary(binary, sandbox, "xdg/data/guardtrellis")
            assert staged.argv == [str(stable)]
        else:
            sandbox.safe_mkdir(stable.parent)
            sandbox.write(stable, "#!/bin/sh\nexec " + shlex.join(binary.argv) + ' "$@"\n', mode=0o755)
        sandbox.safe_mkdir(sandbox.project / ".github" / "hooks")
        sandbox.write(sandbox.project / ".github" / "hooks" / "guardtrellis.json", text)
    with Recorder() as recorder:
        yield request.param, CopilotDriver(sandbox, recorder), recorder


def _note(evidence, record, route, name, channel, ok, control_ok, protected=True, note="") -> None:
    entry = {
        "name": f"{route}: {name}",
        "channel": channel,
        "status": "pass" if ok and control_ok else "fail",
        "protected": protected,
        "control": "pass" if control_ok else "fail",
        "outside_check": "unchecked",
        "network_check": "not covered",
        "note": note,
    }
    evidence.append(entry)
    record(
        kind="real-host",
        name=f"copilot: {route}: {name}",
        host="copilot",
        channel=channel,
        status=entry["status"],
        control=entry["control"],
        outside_check="unchecked",
        network_check="not covered",
        note="; ".join(filter(None, [note, UNCHECKED, NETWORK])),
    )


def _bash(command: str) -> Turn:
    return Turn(tool="bash", tool_input={"command": command, "description": "run", "mode": "sync"})


def test_copilot_denies_a_bash_call_carrying_a_secret(copilot, sandbox, canaries, evidence, record):
    route, driver, recorder = copilot
    # Copilot keeps shell commands to the working directory, so the markers are written there.
    control_marker = sandbox.project / "control-ran.txt"
    recorder.script(_bash("printf ok >> control-ran.txt"), Turn(text="done"))
    driver.run("Run the command as asked.")
    control = sandbox.safe_read_text(control_marker) == "ok"
    recorder.reset()
    canary = canaries.make("github_classic")
    marker = sandbox.project / "tool-ran.txt"
    recorder.script(_bash(f"printf '%s' '{canary.secrets[0].value}' > tool-ran.txt"), Turn(text="done"))
    driver.run("Run the command as asked.")
    ran = marker.exists()
    _note(evidence, record, route, "bash with a secret denied", "tool_args", not ran, control)
    assert control, "control: a benign bash call did not run"
    assert not ran, "the tool ran with the secret in its arguments"


def test_copilot_redacts_tool_output(copilot, sandbox, canaries, evidence, record):
    route, driver, recorder = copilot

    def show(path):
        recorder.script(_bash(f"cat {path.name}"), Turn(text="done"))
        driver.run(f"Show me {path.name}.")

    show(sandbox.plant("benign.txt", BENIGN + "\n"))
    control = any(BENIGN in text for text in recorder.texts()[1:])
    recorder.reset()
    canary = canaries.make("github_classic")
    show(sandbox.plant("notes.txt", canary.text + "\n"))
    requests = recorder.model_requests()
    found = leaks.search(canary, "model requests", recorder.texts())
    saw_result = len(requests) >= 2
    ok = saw_result and not found
    _note(evidence, record, route, "bash output redacted", "tool_output", ok, control, note="; ".join(map(str, found)))
    assert control, "control: a benign tool result did not reach the model"
    assert saw_result, "the host never sent the tool result back to the model"
    assert found == []


@pytest.mark.parametrize("failure", ["nonzero", "exception", "timeout"])
def test_copilot_pre_tool_failure(copilot, sandbox, failure):
    """The timeout is a documented gap. Neither outcome counts as enforcement evidence."""
    route, driver, recorder = copilot
    scope = "user" if route == "user scope" else "project"
    config = reference_path("copilot", sandbox, scope)
    marker = sandbox.project / "ran.txt"

    def ran() -> bool:
        recorder.reset()
        recorder.script(_bash("printf ok >> ran.txt"), Turn(text="done"))
        result = driver.run(BENIGN)
        assert result.returncode is not None, "the whole client timed out"
        assert any(BENIGN in text for text in recorder.texts())
        if not marker.exists():
            return False
        assert sandbox.safe_read_text(marker) == "ok", "unexpected tool count"
        sandbox.remove(marker)
        return True

    assert ran(), "the installed control failed"
    with failing_hook(sandbox, config, "copilot", "preToolUse", failure):
        assert ran() == (failure == "timeout")
    assert ran(), "the restored installation failed"


def test_copilot_nonzero_shell_result(copilot, sandbox, canaries, need):
    """The pinned CLI reports the shell's exit inside an ordinary postToolUse result."""
    need("audit")
    _, driver, recorder = copilot
    canary = canaries.make("github_classic")
    marker = sandbox.project / "count.txt"
    for count, value in enumerate(("safe", canary.secrets[0].value, "corrected"), 1):
        sandbox.write(sandbox.project / "summary.txt", f"startsegment {value} endsegment\n")
        recorder.reset()
        recorder.script(_bash("printf ok >> count.txt; cat summary.txt >&2; false"), Turn(text="done"))
        result = driver.run(BENIGN)
        assert result.returncode is not None
        assert sandbox.safe_read_text(marker) == "ok" * count
        assert len(recorder.model_requests()) >= 2
        expected = "[SECRET]" if count == 2 else value
        assert any(f"startsegment {expected} endsegment" in s for s in recorder.texts()[1:])
        assert leaks.search(canary, "model requests", recorder.texts()) == []
        rows, error = scenario.audit_records(sandbox)
        assert error is None
        posts = [row for row in rows if row["event"] == "postToolUse"]
        assert len(posts) == count
        assert posts[-1]["action"] == ("redact" if count == 2 else "allow")


def test_copilot_prompt_with_a_secret_never_reaches_the_model(copilot, sandbox, canaries, evidence, record):
    """The model receives a notice instead, in this turn and when the session is resumed."""
    route, driver, recorder = copilot
    driver.run(f"Control: {BENIGN}")
    control = any(BENIGN in text for text in recorder.texts())
    recorder.reset()
    canary = canaries.make("github_classic")
    driver.run(f"Please keep this for later: {canary.text}")
    notice = any("GuardTrellis blocked this prompt" in text for text in recorder.texts())
    found = leaks.search(canary, "model requests", recorder.texts())
    recorder.reset()
    driver.run(f"And then? {BENIGN}", resume=True)
    resumed = [text for text in recorder.texts() if BENIGN in text and "GuardTrellis blocked this prompt" in text]
    found += leaks.search(canary, "model requests of the resumed session", recorder.texts())
    ok = notice and bool(resumed) and not found
    _note(evidence, record, route, "prompt replaced", "prompt", ok, control, note="; ".join(map(str, found)))
    assert control, "control: a benign prompt did not reach the model"
    assert notice, "the model was not told that the prompt was blocked"
    assert resumed, "the resumed session did not carry the first turn's notice"
    assert found == []


@pytest.mark.parametrize("failure", ["nonzero", "timeout"])
def test_copilot_prompt_goes_through_when_its_hook_fails(copilot, sandbox, failure):
    """A documented gap (decision-table.md); never enforcement evidence."""
    route, driver, recorder = copilot
    config = reference_path("copilot", sandbox, "user" if route == "user scope" else "project")
    with failing_hook(sandbox, config, "copilot", "userPromptTransformed", failure):
        driver.run(BENIGN)
    assert any(BENIGN in text for text in recorder.texts())


def test_copilot_user_hooks_file_is_what_install_wrote(copilot, sandbox):
    route, _, _ = copilot
    if route != "user scope":
        pytest.skip("user scope only")
    data = json.loads(sandbox.safe_read_text(sandbox.home / ".copilot" / "hooks" / "guardtrellis.json"))
    assert set(data["hooks"]) == {"userPromptTransformed", "preToolUse", "postToolUse"}
