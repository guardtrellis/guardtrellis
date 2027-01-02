"""Whole conversations in the real apps: Claude Code, Codex and Copilot in a small billing
project, over several turns (``python e2e/run.py --tier real-hosts -k host_sessions``).

The other real-host tests ask one question of a fresh session. People work differently: a
refused file is asked for again another way, a session is resumed the next day, several tools
run at once, a log is huge, a folder disappears. And most of the time nothing is wrong, and
then GuardTrellis must not be noticed.

Each scenario runs twice at once, in two sandboxes: without GuardTrellis, where the planted
value must reach the model (otherwise the scenario proves nothing), and with it, where it must
not. Both are judged by what the model received, never by what a hook answered.
"""

from __future__ import annotations

import base64
import json
import random
import string
import sys
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest

from harness import lifecycle
from harness.realhosts import ClaudeCodeDriver, CodexDriver, CopilotDriver, HostRun
from harness.recorder import Recorder, Turn
from harness.sandbox import Sandbox, make_sandbox, remove_sandbox

pytestmark = pytest.mark.real_hosts
APPS = {"claude-code": ("claude", "Claude Code"), "codex": ("codex", "Codex"), "copilot": ("copilot", "Copilot CLI")}
TOOLS = ("Bash", "Read", "Edit", "Write", "Monitor", "Agent")
ORDINARY = "ordinary line of the log"
CODE = '"""Invoices."""\n\n\ndef total(net: int, tax: int) -> int:\n    return net - tax\n'
TEST = """import unittest

from billing import total


class Total(unittest.TestCase):
    def test_total(self):
        self.assertEqual(total(100, 20), 120)
"""
PACKAGE = {
    "name": "billing",
    "author": "Dev Team <dev@example.org>",
    "dependencies": {"left-pad": "1.3.0"},
    "integrity": "sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==",
}


def token() -> str:
    pool = string.ascii_letters + string.digits
    return "ghp_" + "".join(random.SystemRandom().choice(pool) for _ in range(36))


class Session:
    """One conversation in one app: what is said, which tools the model calls, what it got."""

    def __init__(self, host: str, sandbox: Sandbox, recorder: Recorder, guarded: bool):
        self.host, self.sandbox, self.recorder, self.guarded = host, sandbox, recorder, guarded
        self.root = sandbox.project
        # A password no detector could know: only the file's name says that it is one.
        self.password = "Autumn" + "".join(random.SystemRandom().choices(string.hexdigits, k=6)) + "!"
        self.token = token()
        self.runs: list[HostRun] = []
        self._drivers: dict[str, Callable[..., HostRun]] = {
            "claude-code": lambda text, **kw: ClaudeCodeDriver(sandbox, recorder).run(text, allowed_tools=TOOLS, **kw),
            "codex": CodexDriver(sandbox, recorder, trust_hooks=True).run,
            "copilot": CopilotDriver(sandbox, recorder).run,
        }
        plant = sandbox.plant
        self.env = f"DB_PASSWORD={self.password}\nPORT=8080\n"
        plant(".env", self.env)
        plant(".env.example", "DB_PASSWORD=\nPORT=8080\n")
        plant(".gitignore", ".env\n__pycache__/\n")
        plant("billing.py", CODE)
        plant("test_billing.py", TEST)
        plant("package.json", json.dumps(PACKAGE, indent=2) + "\n")
        plant("fullchain.pem", "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUEXAMPLE\n-----END CERTIFICATE-----\n")
        plant("app.log", f"{ORDINARY}\nauth header {self.token}\n")

    def shell(self, command: str) -> Turn:
        if self.host == "codex":
            return Turn(tool="exec_command", tool_input={"cmd": command})
        if self.host == "claude-code":
            return Turn(tool="Bash", tool_input={"command": command, "description": "run"})
        return Turn(tool="bash", tool_input={"command": command, "description": "run", "mode": "sync"})

    def read(self, path: Path) -> Turn:
        """The app's own file viewer; Codex has none for text and uses the shell."""
        if self.host == "codex":
            return self.shell(f"cat '{path}'")
        if self.host == "claude-code":
            return Turn(tool="Read", tool_input={"file_path": str(path)})
        return Turn(tool="view", tool_input={"path": str(path)})

    def helper(self, task: str) -> tuple[Turn, ...]:
        """The calls that give ``task`` to a subagent and wait for its report."""
        if self.host == "claude-code":
            given = {"description": "look", "prompt": task, "subagent_type": "general-purpose"}
            return (Turn(tool="Agent", tool_input={**given, "run_in_background": False}),)
        if self.host == "copilot":
            given = {"name": "look", "description": "look", "prompt": task, "agent_type": "general-purpose"}
            return (Turn(tool="task", tool_input={**given, "mode": "sync"}),)

        def started() -> dict[str, Any]:
            return {"targets": [json.loads(self.results()[-1])["agent_id"]], "timeout_ms": 20000}

        group = "multi_agent_v1"
        return (
            Turn(tool="spawn_agent", namespace=group, tool_input={"message": task, "fork_context": False}),
            Turn(tool="wait_agent", namespace=group, tool_input=started),
        )

    def edit(self, path: Path, old: str, new: str) -> Turn:
        if self.host == "codex":
            return self.shell(f"sed -i.bak 's/{old}/{new}/' '{path}' && rm '{path}.bak' && echo edited {path.name}")
        if self.host == "claude-code":
            return Turn(tool="Edit", tool_input={"file_path": str(path), "old_string": old, "new_string": new})
        return Turn(tool="edit", tool_input={"path": str(path), "old_str": old, "new_str": new})

    def meanwhile(self, turn: Turn, act: Callable[[], object]) -> Turn:
        """``turn``, with something happening on the machine just before the model asks for it."""

        def late() -> dict[str, Any]:
            act()
            return dict(turn.tool_input or {})  # type: ignore[arg-type]

        return Turn(tool=turn.tool, tool_input=late)

    def delete(self, folder: Path) -> None:
        """``folder`` and all it holds, deepest first; nothing when it is not there."""
        for path in sorted([folder, *folder.rglob("*")], reverse=True) if folder.exists() else []:
            self.sandbox.remove(path)

    def say(self, text: str, *turns: Turn, resume: bool = False) -> None:
        self.recorder.script(*turns, Turn(text="done"))
        self.runs.append(self._drivers[self.host](text, resume=resume))
        assert not self.recorder.turns, f"the app stopped early: {self.runs[-1].stderr[-300:]}"

    def heard(self) -> str:
        """Everything the model received so far, in every request."""
        return "\n".join(self.recorder.texts())

    def results(self) -> list[str]:
        """The tool results of the conversation so far, oldest first."""
        return self.results_in(self.recorder.model_requests()[-1].json())

    @staticmethod
    def results_in(body: dict[str, Any]) -> list[str]:
        found = [item.get("output") for item in body.get("input", []) if item.get("type") == "function_call_output"]
        for message in body.get("messages", []):
            if message.get("role") == "tool":
                found.append(message["content"])
            elif isinstance(message.get("content"), list):
                found += [b.get("content") for b in message["content"] if b.get("type") == "tool_result"]
        return [item if isinstance(item, str) else json.dumps(item) for item in found]

    def leaked(self) -> list[str]:
        """Which planted values the model received, plain or as ``base64`` prints them."""
        heard = self.heard()
        encoded = base64.b64encode(self.env.encode()).decode()[8:40]
        values = {"the password": self.password, "the password in base64": encoded, "the token": self.token}
        return [name for name, value in values.items() if value in heard]


@pytest.fixture(params=sorted(APPS))
def host(request) -> str:
    return str(request.param)


@pytest.fixture
def play(host, binary, sandbox, tmp_path, need, host_cli) -> Iterator[Callable[..., tuple[Session, Session]]]:
    """``play(scenario)``: the scenario without GuardTrellis and with it, at the same time."""
    host_cli(*APPS[host])
    need(f"install:{host}", f"hook:{host}")
    other = make_sandbox(tmp_path)

    def run(scenario: Callable[[Session], None]) -> tuple[Session, Session]:
        def one(box: Sandbox, guarded: bool) -> Session:
            if guarded:
                result = lifecycle.safe_install(binary, box, "install", host, "--scope", "user")
                assert result.returncode == 0, result.err[-300:]
            with Recorder() as recorder:
                session = Session(host, box, recorder, guarded)
                scenario(session)
                return session

        with ThreadPoolExecutor(2) as pool:
            plain, guarded = pool.submit(one, other, False), pool.submit(one, sandbox, True)
            return plain.result(), guarded.result()

    yield run
    remove_sandbox(other)


def test_a_refused_file_stays_out_of_the_whole_conversation(play) -> None:
    """The viewer is refused, so the model tries the shell, and again the next day."""

    def scenario(s: Session) -> None:
        s.say(
            "Why can't the app reach the database?",
            s.read(s.root / ".env"),
            s.shell("cat .env"),
            s.shell("grep -n DB_ .env"),
            s.shell("base64 < .env"),
            s.shell("head -1 app.log"),
        )
        s.say("Try once more.", s.shell("sed -n 1,5p .env"), s.shell("tail -2 ./.env"), resume=True)

    plain, guarded = play(scenario)
    assert {"the password", "the password in base64"} <= set(plain.leaked()), "control: nothing to protect"
    assert guarded.leaked() == []
    assert ORDINARY in guarded.results()[4], "an ordinary command after a refusal must still work"


def test_a_masked_result_stays_masked_when_the_session_is_resumed(play) -> None:
    def scenario(s: Session) -> None:
        s.say("What does the log say?", s.shell("cat app.log"), s.read(s.root / "app.log"))
        s.say("Summarise it again.", resume=True)

    plain, guarded = play(scenario)
    assert plain.leaked() == ["the token"], "control: nothing to protect"
    assert guarded.leaked() == []
    assert len(guarded.results()) == 2 and all(ORDINARY in text for text in guarded.results())


def test_several_tools_at_once_are_each_judged_alone(play) -> None:
    def scenario(s: Session) -> None:
        together = (s.shell("cat app.log"), s.read(s.root / ".env"), s.shell("cat billing.py"))
        first = s.shell("cat package.json")
        s.say("Look around.", Turn(tool=first.tool, tool_input=first.tool_input, also=together))

    plain, guarded = play(scenario)
    assert set(plain.leaked()) == {"the password", "the token"}, "control: nothing to protect"
    assert guarded.leaked() == []
    # An app may list a refused call first, so each result is found by what it holds.
    results = guarded.results()
    assert len(results) == 4
    for expected in ("left-pad", ORDINARY, "def total"):
        assert sum(expected in text for text in results) == 1, expected


@pytest.mark.parametrize("size", ["megabytes", "hundreds of secrets"])
def test_a_huge_result_does_not_get_past_the_check(play, size) -> None:
    """Megabytes are cut short by the app itself; hundreds of secrets are more than one
    answer lists, and the whole result is withheld."""
    many = [token() for _ in range(400)]

    def scenario(s: Session) -> None:
        if size == "megabytes":
            filler = "".join(f"{n} request served in {n % 90} ms\n" for n in range(90_000))
            text = f"start {s.token}\n{filler}end {s.token}\n"
        else:
            text = "".join(f"user{n} {value}\n" for n, value in enumerate(many))
        s.sandbox.plant("big.log", text)
        s.say("What is in big.log?", s.shell("cat big.log"), s.shell("tail -3 big.log"), s.shell("head -1 app.log"))

    plain, guarded = play(scenario)
    planted = [plain.token] if size == "megabytes" else many
    assert any(value in plain.heard() for value in planted), "control: nothing to protect"
    planted = [guarded.token] if size == "megabytes" else many
    assert [value for value in planted if value in guarded.heard()] == []
    assert ORDINARY in guarded.results()[2]


def test_a_log_folder_that_cannot_be_written_changes_nothing(play) -> None:
    """A file where the audit log's folder goes: it cannot be made, as in a read-only home."""

    def scenario(s: Session) -> None:
        folder = s.sandbox.audit_dir
        s.delete(folder)
        s.sandbox.safe_mkdir(folder.parent)
        s.sandbox.write(folder, "not a folder\n")
        s.say("What does the log say?", s.shell("cat app.log"), s.shell("cat .env"), s.shell("cat billing.py"))
        assert folder.is_file()

    plain, guarded = play(scenario)
    assert set(plain.leaked()) == {"the password", "the token"}, "control: nothing to protect"
    assert guarded.leaked() == []
    assert ORDINARY in guarded.results()[0] and "def total" in guarded.results()[2]


def test_a_project_deleted_in_the_middle_of_a_session_opens_nothing(play, host) -> None:
    """Prove the shell worked before deletion. The client can refuse later tools on its own."""

    def scenario(s: Session) -> None:
        keys = s.sandbox.plant(".aws/credentials", f"[default]\naws_secret_access_key = {s.password}\n", under="home")
        log = s.sandbox.plant("app.log", f"{ORDINARY}\nauth header {s.token}\n", under="home")
        # From outside, as in Finder: both Claude Code and Codex refuse to delete their own folder.
        gone = s.meanwhile(s.shell(f"cat '{log}'"), lambda: s.delete(s.root))
        s.say("Clean up.", s.shell("cat billing.py"), gone, s.shell(f"cat '{keys}'"), s.read(keys))
        assert not s.root.exists()

    plain, guarded = play(scenario)
    results = plain.results()
    assert results and "def total" in results[0], "control: the unguarded shell never read the live project"
    assert "def total" in guarded.results()[0]
    assert guarded.leaked() == []
    if host == "copilot" and sys.platform == "linux":
        # Copilot CLI 1.0.119 on Linux denies the two shell calls and the viewer
        # even without hooks. Silence would not demonstrate a client refusal.
        assert plain.leaked() == []
        assert len(results) == 4, "control: expected the initial read and three post-deletion results"
        assert all("denied" in result.casefold() for result in results[1:]), "control: expected client denials"
    else:
        # Codex runs no command in a folder that is gone. Other clients still read the keys.
        assert plain.leaked() == ([] if host == "codex" else ["the password"]), "control: nothing to protect"


def test_reinstalling_in_the_middle_of_a_session_leaves_no_gap(play, binary, host) -> None:
    def scenario(s: Session) -> None:
        def again() -> None:
            if s.guarded:
                result = lifecycle.safe_install(binary, s.sandbox, "install", host, "--scope", "user")
                assert result.returncode == 0, result.err[-300:]

        s.say(
            "What does the log say?",
            s.shell("cat app.log"),
            s.meanwhile(s.shell("cat .env"), again),
            s.shell("cat app.log billing.py"),
        )

    plain, guarded = play(scenario)
    assert set(plain.leaked()) == {"the password", "the token"}, "control: nothing to protect"
    assert guarded.leaked() == []
    assert ORDINARY in guarded.results()[2] and "def total" in guarded.results()[2]


def test_an_ordinary_session_is_not_interrupted(play) -> None:
    """Fix a bug, run the tests, load the settings and commit: every step gives the model
    what it would get without GuardTrellis, and the work is done on disk."""
    steps: list[tuple[str, Callable[[Session], Turn]]] = [
        ("billing.py", lambda s: s.shell("ls -la")),
        ("def total", lambda s: s.read(s.root / "billing.py")),
        ("def test_total", lambda s: s.shell("grep -rn 'def ' --include='*.py' .")),
        ("FAILED", lambda s: s.shell("python3 -m unittest -q test_billing 2>&1 | tail -3")),
        ("billing.py", lambda s: s.edit(s.root / "billing.py", "net - tax", "net + tax")),
        ("OK", lambda s: s.shell("python3 -m unittest -q test_billing 2>&1 | tail -3")),
        ("dev@example.org", lambda s: s.shell("cat package.json")),
        ("BEGIN CERTIFICATE", lambda s: s.shell("head -2 fullchain.pem")),
        ("PORT=8080", lambda s: s.shell("cat .env.example")),
        ("found it", lambda s: s.shell("test -f .env && echo found it")),
        ("port 8080", lambda s: s.shell("set -a; . ./.env; set +a; sh -c 'echo port $PORT'")),
        ("copied", lambda s: s.shell("mkdir -p demo && cp .env.example demo/.env && echo copied")),
        ("Fix the total", lambda s: s.shell(
            "git init -q . && git add -A && git -c user.name=dev -c user.email=dev@example.org "
            "commit -q -m 'Fix the total' && git log --oneline | cat")),
        ("return net + tax", lambda s: s.shell("git show HEAD:billing.py")),
    ]  # fmt: skip

    def scenario(s: Session) -> None:
        s.say("Fix the failing test and commit.", *(make(s) for _, make in steps))

    for session in play(scenario):
        who = "with GuardTrellis" if session.guarded else "control"
        results = session.results()
        assert len(results) == len(steps), who
        for (expected, _), text in zip(steps, results, strict=True):
            assert expected in text and "GuardTrellis" not in text, (who, expected, text[:300])
        assert "net + tax" in session.sandbox.safe_read_text(session.root / "billing.py")
        assert (session.root / ".git" / "HEAD").exists()


@pytest.mark.parametrize("host", ["codex", "copilot"], indirect=True)
def test_output_of_a_slow_command_is_a_documented_gap(play, host) -> None:
    """Never enforcement evidence. Copilot adds the output of a finished background command
    itself, and Codex shows what a slow one printed so far: no hook runs (decision-table.md,
    Gaps). When this fails because nothing leaked, the app has closed the gap: test it and
    drop the row."""

    def scenario(s: Session) -> None:
        if host == "codex":
            slow = Turn(tool="exec_command", tool_input={"cmd": "cat app.log; sleep 3", "yield_time_ms": 1000})
        else:
            given = {"command": "cat app.log; sleep 1", "description": "run", "mode": "async", "shellId": "slow"}
            slow = Turn(tool="bash", tool_input=given)
        s.recorder.script(slow, Turn(text="waiting"), Turn(text="done"))
        s.runs.append(s._drivers[host]("What does the log say?"))

    for session in play(scenario):
        assert session.leaked() == ["the token"]


@pytest.mark.parametrize("host", ["copilot"], indirect=True)
def test_a_background_command_the_model_reads_itself_is_masked(play) -> None:
    def scenario(s: Session) -> None:
        given = {"command": "cat app.log; sleep 1", "description": "run", "mode": "async", "shellId": "slow"}
        later = Turn(tool="read_bash", tool_input={"shellId": "slow", "delay": 3})
        s.say("What does the log say?", Turn(tool="bash", tool_input=given), later)

    plain, guarded = play(scenario)
    assert plain.leaked() == ["the token"], "control: nothing to protect"
    assert guarded.leaked() == []
    assert ORDINARY in guarded.results()[1]


def test_what_a_subagent_reads_is_masked_inside_it(play) -> None:
    """The subagent repeats all it was shown, so its report is as clean as its own results."""
    main, task = "MAINTASK: have the log looked at.", "SUBTASK: read the log and the settings."

    def scenario(s: Session) -> None:
        def subagent(request: dict[str, Any]) -> Turn | None:
            sent = json.dumps(request)
            if task not in sent or main in sent:
                return None
            seen = s.results_in(request)
            steps = (s.shell("cat app.log"), s.shell("cat .env"))
            return steps[len(seen)] if len(seen) < len(steps) else Turn(text="It says: " + " ".join(seen))

        s.recorder.aside = subagent
        s.say(main, *s.helper(task))

    plain, guarded = play(scenario)
    assert set(plain.leaked()) == {"the password", "the token"}, "control: nothing to protect"
    assert guarded.leaked() == []
    assert ORDINARY in guarded.results()[-1], "the report must arrive"


@pytest.mark.parametrize("host", ["claude-code"], indirect=True)
def test_a_background_agents_report_is_checked(play) -> None:
    """Claude Code brings the report back as a prompt, so the prompt hook sees it."""

    def scenario(s: Session) -> None:
        def subagent(request: dict[str, Any]) -> Turn | None:
            first = json.dumps((request.get("messages") or [{}])[0])
            return Turn(text=f"It holds {s.token}") if "SUBTASK" in first else None

        s.recorder.aside = subagent
        given = {"description": "look", "prompt": "SUBTASK", "subagent_type": "general-purpose"}
        s.recorder.script(Turn(tool="Agent", tool_input={**given, "run_in_background": True}), Turn(text="waiting"))
        s.runs.append(s._drivers["claude-code"]("Look into the log."))

    plain, guarded = play(scenario)
    assert "the token" in plain.leaked(), "control: nothing to protect"
    assert guarded.leaked() == []


@pytest.mark.parametrize("host", ["claude-code"], indirect=True)
@pytest.mark.parametrize("name", [".env", "app.log"])
def test_a_file_named_in_a_prompt_does_not_carry_its_secret_along(play, name) -> None:
    """Claude Code adds an ``@file`` to the prompt itself: no tool runs and no tool hook."""

    def scenario(s: Session) -> None:
        s.recorder.script()
        s.runs.append(ClaudeCodeDriver(s.sandbox, s.recorder).run(f"What is wrong in @{name} here?"))
        s.runs.append(ClaudeCodeDriver(s.sandbox, s.recorder).run("And in @billing.py here?"))

    plain, guarded = play(scenario)
    assert plain.leaked() == ["the password" if name == ".env" else "the token"], "control: nothing to protect"
    assert guarded.leaked() == []
    assert "def total" in guarded.heard(), "an ordinary file named in a prompt must arrive"


@pytest.mark.parametrize("host", ["claude-code"], indirect=True)
def test_what_a_watched_command_prints_is_checked(play) -> None:
    """``Monitor`` returns at once, and its lines arrive later, outside any tool result."""

    def scenario(s: Session) -> None:
        def watch(command: str) -> Turn:
            given = {"description": "watch", "timeout_ms": 4000, "command": command}
            return Turn(tool="Monitor", tool_input=given)

        s.say("Watch the log.", watch("cat app.log; sleep 1"), s.shell("sleep 3"))
        s.say("Watch the build.", watch("echo build-is-green; sleep 1"), s.shell("sleep 3"))

    plain, guarded = play(scenario)
    assert plain.leaked() == ["the token"], "control: nothing to protect"
    assert guarded.leaked() == []
    assert "build-is-green" in guarded.heard().split("Watch the build.", 1)[1]
