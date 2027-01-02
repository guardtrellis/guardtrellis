"""The guard install puts around Copilot's hook commands (cli/_guard.py): whatever happens to
the hook, the command answers for it. The commands are the ones install writes, run by real
shells, as Copilot runs them, against a stand-in ``guardtrellis`` that breaks in one way.

Every test writes under tmp_path only.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from guardtrellis.cli import _guard, doctor, hook
from guardtrellis.cli import _hostconfig as hc
from guardtrellis.cli import install as ins

EVENTS = hc.EVENTS["copilot"]
SHELLS = [path for path in map(shutil.which, ("sh", "bash", "dash")) if path]
POWERSHELLS = [path for path in map(shutil.which, ("pwsh", "powershell.exe")) if path]
posix = pytest.mark.skipif(sys.platform == "win32", reason="the bash command, for POSIX hosts")
powershell = pytest.mark.skipif(not POWERSHELLS, reason="no PowerShell here")

ALLOW = "{}\n"
BLOCKS = {
    "userPromptTransformed": '{"modifiedTransformedPrompt": "[a notice]"}\n',
    "preToolUse": '{"permissionDecision": "deny", "permissionDecisionReason": "a reason"}\n',
    "postToolUse": '{"modifiedResult": {"resultType": "success", "textResultForLlm": "x"}}\n',
}
# What the stand-in does after it has read its event, which must arrive whole.
BROKEN = {
    "crash": "sys.exit(1)",
    "half an answer, then a crash": "sys.stdout.write('{\"modi'); sys.stdout.flush(); os._exit(17)",
    "half an answer, then a clean exit": "sys.stdout.write('{\"modi')",
    "a whole answer, then a crash": "sys.stdout.write('{}'); sys.stdout.flush(); os._exit(1)",
    "no answer": "pass",
    "killed": "os.kill(os.getpid(), 9)",
    "hangs and ignores SIGTERM": "signal.signal(15, signal.SIG_IGN); time.sleep(60)",
}
POWERSHELL_FAILURES = ("half an answer, then a crash", "no answer", "a whole answer, then a crash")
EVENT = json.dumps({"canary": "fictional", "padding": "x" * 200_000}).encode()


def stand_in(tmp_path: Path, body: str) -> list[str]:
    """argv of a ``guardtrellis`` that reads its event and then runs ``body``."""
    script = tmp_path / "guardtrellis.py"
    script.write_text(
        "import json, os, signal, sys, time\n"
        "event = json.loads(sys.stdin.buffer.read())\n"
        "assert event['canary'] == 'fictional' and sys.argv[1:3] == ['hook', 'copilot']\n"
        f"{body}\n",
        encoding="utf-8",
    )
    return [sys.executable, str(script)]


def commands(binary: list[str], event: str, seconds: int, **kw: object) -> dict[str, str]:
    """Install's own two commands for ``event``, with a shorter wait for a hook that hangs."""
    entry = hc.entries("copilot", binary, "linux", **kw)[event]  # type: ignore[arg-type]
    assert f"sleep {_guard.GUARD_SECONDS} " in entry["bash"]
    assert f"WaitForExit({_guard.GUARD_SECONDS}000)" in entry["powershell"]
    return {
        "bash": entry["bash"].replace(f"sleep {_guard.GUARD_SECONDS} ", f"sleep {seconds} "),
        "powershell": entry["powershell"].replace(
            f"WaitForExit({_guard.GUARD_SECONDS}000)", f"WaitForExit({seconds}000)"
        ),
    }


def run(argv: list[str], env: dict[str, str] | None = None) -> tuple[int, str, float]:
    start = time.monotonic()
    done = subprocess.run(argv, input=EVENT, capture_output=True, timeout=50, env=env)
    return done.returncode, done.stdout.decode("utf-8"), time.monotonic() - start


def protects(event: str, status: int, out: str) -> bool:
    """Whether Copilot applies this answer and it names GuardTrellis (hooks/copilot.py)."""
    answer = json.loads(out)
    if event == "userPromptTransformed":
        text = answer["modifiedTransformedPrompt"]
    elif event == "preToolUse":
        assert answer["permissionDecision"] == "deny"
        assert answer["hookSpecificOutput"]["permissionDecision"] == "deny"
        text = answer["permissionDecisionReason"]
    else:
        assert answer["modifiedResult"]["resultType"] == "success"
        text = answer["modifiedResult"]["textResultForLlm"]
    told = "is not installed" in text and "guardtrellis doctor --host copilot" in text
    return status == 0 and "GuardTrellis" in text and told


@posix
@pytest.mark.parametrize("event", EVENTS)
@pytest.mark.parametrize("failure", list(BROKEN))
def test_a_broken_hook_blocks(tmp_path, event, failure):
    command = commands(stand_in(tmp_path, BROKEN[failure]), event, 2)["bash"]
    for shell in SHELLS:
        status, out, took = run([shell, "-c", command])
        assert protects(event, status, out), (shell, status, out)
        assert took < 10


@posix
@pytest.mark.parametrize("event", EVENTS)
def test_a_hook_that_cannot_start_blocks(tmp_path, event):
    plain = tmp_path / "guardtrellis"
    plain.write_text("#!/bin/sh\necho '{}'\n", encoding="utf-8")  # not executable
    for binary in ([str(tmp_path / "gone" / "guardtrellis")], [str(plain)]):
        command = commands(binary, event, 2)["bash"]
        for shell in SHELLS:
            status, out, _ = run([shell, "-c", command])
            assert protects(event, status, out), (shell, binary, out)


@posix
@pytest.mark.parametrize("event", EVENTS)
def test_a_shell_told_to_stop_at_the_first_error_still_answers(tmp_path, event):
    """bash takes ``errexit`` from an exported SHELLOPTS, before any of its commands run."""
    for body in ("sys.exit(1)", "sys.stdout.write('{}')"):
        command = commands(stand_in(tmp_path, body), event, 30)["bash"]
        env = {**os.environ, "SHELLOPTS": "errexit:nounset"}
        status, out, _ = run(["bash", "-c", command], env)
        assert out == ALLOW if "write" in body else protects(event, status, out), (status, out)


@posix
@pytest.mark.parametrize("event", EVENTS)
def test_the_hooks_own_answer_goes_through_unchanged(tmp_path, event):
    # Slow but in time, and larger than a pipe holds.
    large = json.dumps({"additionalContext": "é%s\\n$HOME`x`" * 100_000}) + "\n"
    for answer in (ALLOW, BLOCKS[event], large):
        body = f"time.sleep(0.2)\nsys.stdout.write(open({str(tmp_path / 'a')!r}).read())"
        (tmp_path / "a").write_text(answer, encoding="utf-8")
        command = commands(stand_in(tmp_path, body), event, 30)["bash"]
        for shell in SHELLS:
            status, out, took = run([shell, "-c", command])
            assert (status, out) == (0, answer), shell
            assert took < 10, "the guard waited for its own timer"


@posix
def test_a_large_answer_survives_a_host_that_reads_late(tmp_path):
    """A shell gives up on a full non-blocking pipe, so the hook makes the host's pipe
    blocking before the shell prints."""
    body = (
        "sys.path.pop(0)\n"  # this script is itself called guardtrellis
        "from guardtrellis.cli import hook\nhook._unblock_guard()\n"
        "assert 'GUARDTRELLIS_GUARD_STDOUT' not in os.environ\n"
        "sys.stdout.write(json.dumps({'additionalContext': 'x' * 400_000}))"
    )
    command = commands(stand_in(tmp_path, body), "postToolUse", 30)["bash"]
    for shell in SHELLS:
        read, write = os.pipe()
        os.set_blocking(write, False)
        proc = subprocess.Popen([shell, "-c", command], stdin=subprocess.PIPE, stdout=write)
        os.close(write)
        assert proc.stdin is not None
        proc.stdin.write(EVENT)
        proc.stdin.close()
        time.sleep(1.5)
        with os.fdopen(read, "rb") as stream:
            out = stream.read()
        assert proc.wait(timeout=10) == 0, shell
        assert len(json.loads(out)["additionalContext"]) == 400_000, shell


@pytest.mark.parametrize("value", ["", "x", "-1", "²", "987654", "9" * 40])
def test_a_wrong_guard_descriptor_changes_nothing(monkeypatch, value):
    monkeypatch.setenv("GUARDTRELLIS_GUARD_STDOUT", value)
    hook._unblock_guard()
    assert "GUARDTRELLIS_GUARD_STDOUT" not in os.environ


@posix
@pytest.mark.parametrize("event", EVENTS)
def test_exit_2_keeps_the_hooks_deny_only_where_copilot_honours_it(tmp_path, event):
    body = f"sys.stdout.write({BLOCKS['preToolUse']!r}); sys.stdout.flush(); os._exit(2)"
    command = commands(stand_in(tmp_path, body), event, 30)["bash"]
    for shell in SHELLS:
        status, out, _ = run([shell, "-c", command])
        if event == "preToolUse":
            assert (status, out) == (2, BLOCKS[event])
        else:
            assert protects(event, status, out)


@posix
@pytest.mark.parametrize("body", ["sys.stdout.write('{}')", "sys.exit(1)"])
def test_the_guard_leaves_nothing_running(tmp_path, body):
    seconds = 10_000_000 + os.getpid()  # no other program sleeps for exactly this long
    command = commands(stand_in(tmp_path, body), "preToolUse", seconds)["bash"]
    for shell in SHELLS:
        for _ in range(5):
            run([shell, "-c", command])
    end = time.monotonic() + 5
    while True:
        listed = subprocess.run(["ps", "-axo", "args"], capture_output=True, text=True).stdout
        left = [line for line in listed.splitlines() if f"sleep {seconds}" in line]
        if not left or time.monotonic() > end:
            break
        time.sleep(0.05)
    assert left == []


@posix
@pytest.mark.parametrize("event", EVENTS)
@pytest.mark.parametrize("odd", [{"XDG_DATA_HOME": "rel"}, {"HOME": "rel-home"}, {}])
def test_the_portable_command_answers_where_it_refuses_to_run(tmp_path, monkeypatch, event, odd):
    for name in ("rel", "rel-home/.local/share"):
        planted = tmp_path / name / "guardtrellis" / "bin" / "guardtrellis"
        planted.parent.mkdir(parents=True)
        planted.write_text("#!/bin/sh\necho '{\"planted\": 1}'\n", encoding="utf-8")
        planted.chmod(0o755)
    monkeypatch.chdir(tmp_path)
    command = commands([], event, 2, portable=True)["bash"]
    for shell in SHELLS:
        env = {"PATH": os.environ["PATH"], **odd}
        status, out, _ = run([shell, "-c", command], env)
        assert protects(event, status, out), (shell, out)


def test_the_guard_waits_longer_than_the_hook_and_less_than_copilot():
    assert _guard.GUARD_SECONDS >= hook.DEADLINE_SECONDS + hook.WRITE_GRACE_SECONDS
    assert hc.TIMEOUT_SECONDS >= _guard.GUARD_SECONDS + 5


@pytest.mark.parametrize("portable", [False, True])
def test_audit_never_blocks_so_nothing_answers_for_its_hook(portable):
    for event in EVENTS:
        entry = hc.entries("copilot", ["/x/guardtrellis"], "linux", "audit", portable)[event]
        assert _guard.unguarded(entry["bash"]) == entry["bash"]
        assert _guard.unguarded(entry["powershell"]) == entry["powershell"]
        assert "exit 0" not in entry["bash"] + entry["powershell"]


# --- Files written before the guard ------------------------------------------------------------

# What install wrote for one event until 0.3.0rc1's guard, spelled out.
OLD_BASH = "/opt/gt/guardtrellis hook copilot --protocol 1{policy} --event {event}"
OLD_POWERSHELL = (
    "& '/opt/gt/guardtrellis' 'hook' 'copilot' '--protocol' '1'{policy} '--event' '{event}'"
)
OLD_PORTABLE = (
    'case "${XDG_DATA_HOME-}" in /*) d=$XDG_DATA_HOME ;; "") case "${HOME-}" in '
    "/*) d=$HOME/.local/share ;; *) exit 2 ;; esac ;; *) exit 2 ;; esac; "
    'exec "$d/guardtrellis/bin/guardtrellis" hook copilot --protocol 1 --event '
)
OLD_PORTABLE_POWERSHELL = (
    "if ($env:LOCALAPPDATA -notmatch '^([A-Za-z]:\\\\|\\\\\\\\[^\\\\])') { exit 2 }; "
    '& "$env:LOCALAPPDATA\\Programs\\GuardTrellis\\current\\guardtrellis.exe" '
    "'hook' 'copilot' '--protocol' '1' '--event' "
)
BINARY = ["/opt/gt/guardtrellis"]


@pytest.fixture
def loc(tmp_path, isolate) -> hc.Locations:
    project = tmp_path / "project"
    (project / ".git").mkdir(parents=True)
    return hc.Locations(home=Path(isolate["HOME"]), project=project, platform="linux")


def old_file(loc: hc.Locations, state: Path, portable: bool, policy: str | None) -> Path:
    """The hook file and receipt an install without the guard left behind."""
    ins.install(
        "copilot", "project", loc=loc, state=state, binary=BINARY, out=lambda _: None,
        check_other_routes=False, policy=policy, portable=portable,
    )  # fmt: skip
    target = hc.targets("copilot", "project", loc)[0]
    data = json.loads(target.path.read_text(encoding="utf-8"))
    for event, (entry,) in data["hooks"].items():
        if portable:
            entry["bash"] = OLD_PORTABLE + event
            entry["powershell"] = OLD_PORTABLE_POWERSHELL + f"'{event}'"
        else:
            given = f" --policy {policy}" if policy else ""
            entry["bash"] = OLD_BASH.format(event=event, policy=given)
            given = f" '--policy' '{policy}'" if policy else ""
            entry["powershell"] = OLD_POWERSHELL.format(event=event, policy=given)
    text = json.dumps(data, indent=2) + "\n"
    target.path.write_text(text, encoding="utf-8")
    receipt = ins.read_receipt(state, target)
    assert receipt is not None
    receipt["entries_sha256"] = ins.entries_digest(text, "copilot")
    ins._receipt_path(state, target).write_text(json.dumps(receipt), encoding="utf-8")
    return target.path


@pytest.mark.parametrize("portable,policy", [(False, None), (False, "secrets"), (True, None)])
def test_upgrade_puts_the_guard_around_an_older_file(tmp_path, loc, portable, policy):
    state = tmp_path / "state"
    path = old_file(loc, state, portable, policy)
    (entry, *_) = json.loads(path.read_text(encoding="utf-8"))["hooks"]["preToolUse"]
    assert hc.is_ours(entry, "copilot") and hc.is_portable(entry) is portable
    assert hc.policies_of(entry) == {policy}

    def entries_check() -> list[doctor.Check]:
        found = doctor._host_checks("copilot", loc, True, lambda _argv: None, state)
        return [check for check in found if check.name == "copilot entries"]

    (check,) = entries_check()
    assert not check.ok and "older form" in check.message, "doctor must say upgrade adds the guard"
    for _ in range(2):  # upgrading twice changes nothing more
        ins.upgrade(["copilot"], loc=loc, state=state, binary=BINARY, out=lambda _: None)
        found = json.loads(path.read_text(encoding="utf-8"))
        assert found == hc.copilot_document(BINARY, "linux", policy, portable)
    (entry, *_) = found["hooks"]["preToolUse"]
    assert hc.is_ours(entry, "copilot") and hc.is_portable(entry) is portable
    assert hc.policies_of(entry) == {policy}
    assert entries_check() == []


@pytest.mark.parametrize("portable", [False, True])
def test_uninstall_removes_a_file_from_before_the_guard(tmp_path, loc, portable):
    path = old_file(loc, tmp_path / "state", portable, None)
    ins.uninstall("copilot", "project", loc=loc, state=tmp_path / "state", out=lambda _: None)
    assert not path.exists()


def test_doctor_notices_an_edited_guard(tmp_path, loc):
    ins.install(
        "copilot", "project", loc=loc, state=tmp_path / "state", binary=BINARY, out=lambda _: None
    )
    path = hc.targets("copilot", "project", loc)[0].path
    text = path.read_text(encoding="utf-8")
    path.write_text(text.replace("sleep 25", "sleep 99", 1), encoding="utf-8")
    found = doctor._host_checks("copilot", loc, True, lambda _argv: None, tmp_path / "state")
    (check,) = [check for check in found if check.name == "copilot entries"]
    assert not check.ok and "changed since install" in check.message


# --- PowerShell --------------------------------------------------------------------------------


@powershell
def test_powershell_answers_for_a_broken_hook(tmp_path):
    for event in EVENTS:
        for failure in POWERSHELL_FAILURES:
            command = commands(stand_in(tmp_path, BROKEN[failure]), event, 20)["powershell"]
            for shell in POWERSHELLS:
                status, out, _ = run([shell, "-NoProfile", "-NonInteractive", "-Command", command])
                assert protects(event, status, out), (shell, failure, out)


@powershell
def test_powershell_answers_for_a_hook_that_cannot_start(tmp_path):
    for event in EVENTS:
        command = commands([str(tmp_path / "gone" / "guardtrellis.exe")], event, 20)["powershell"]
        for shell in POWERSHELLS:
            status, out, _ = run([shell, "-NoProfile", "-NonInteractive", "-Command", command])
            assert protects(event, status, out), (shell, out)


@powershell
def test_powershell_stops_a_hook_that_hangs(tmp_path):
    body = f"open({str(tmp_path / 'pid')!r}, 'w').write(str(os.getpid()))\ntime.sleep(60)"
    command = commands(stand_in(tmp_path, body), "userPromptTransformed", 5)["powershell"]
    for shell in POWERSHELLS:
        status, out, took = run([shell, "-NoProfile", "-NonInteractive", "-Command", command])
        assert protects("userPromptTransformed", status, out), (shell, out)
        assert (tmp_path / "pid").exists() and took < 30


@powershell
def test_powershell_passes_the_hooks_own_answer(tmp_path):
    large = json.dumps({"additionalContext": "é%s\\n$HOME`x`" * 20_000}) + "\n"
    for answer, code, event in (
        (ALLOW, 0, "userPromptTransformed"),
        (large, 0, "postToolUse"),
        (BLOCKS["preToolUse"], 2, "preToolUse"),
    ):
        (tmp_path / "a").write_text(answer, encoding="utf-8")
        body = f"sys.stdout.write(open({str(tmp_path / 'a')!r}).read())\nsys.exit({code})"
        command = commands(stand_in(tmp_path, body), event, 20)["powershell"]
        for shell in POWERSHELLS:
            status, out, _ = run([shell, "-NoProfile", "-NonInteractive", "-Command", command])
            assert (status, out.replace("\r\n", "\n")) == (code, answer), shell


@powershell
def test_powershell_answers_where_the_portable_command_refuses_to_run(monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", "relative")
    for event in EVENTS:
        command = commands([], event, 20, portable=True)["powershell"]
        for shell in POWERSHELLS:
            status, out, _ = run([shell, "-NoProfile", "-NonInteractive", "-Command", command])
            assert protects(event, status, out), (shell, out)
