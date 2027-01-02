#!/usr/bin/env python3
"""GuardTrellis conformance suite: hold a `guardtrellis` binary to docs/spec.

Every arm, and any third-party integration, runs this against the binary it ships or
calls; Wave 2 arms must pass it.

    python tests/conformance/run.py --binary path/to/guardtrellis --report conformance.json
    python tests/conformance/run.py --command "python -m guardtrellis"

What it checks, each as a named case:

- ``version``: ``version --json`` (docs/spec/hook-cli.md) and ``--version``;
- ``exit``: the exit-code rules of ``hook`` (0 whenever a decision was written; 2 with the
  host's block when none could be made) and of ``check`` (0 accepted, 1 blocked, 2 invalid);
- ``protocol``: ``check --protocol 1`` requests and responses
  (docs/spec/protocol-v1.schema.json), decided as the hooks decide a file read's content,
  the v1 text limits, offsets in UTF-16 code units, unknown keys, malformed
  requests and an unsupported protocol;
- ``hook``: every host event fixture (tests/fixtures/hosts, shapes in docs/spec/hosts) gets
  exactly one JSON object on stdout; with a credential planted where the event carries
  text, the response is the decision table's action for agent-default
  (docs/spec/decision-table.json) in that host's own format; ``--policy audit`` never
  blocks; and the credential never appears on stdout or stderr.

Each run plants a credential generated at run time; nothing credential-shaped is stored
here. The report names cases and reasons only, never event text.

Exit status: 0 when every case passes, 1 when a case fails, 2 when the suite cannot run
(no binary, no spec). The schema checks need the ``jsonschema`` package; without it those
cases fail unless ``--allow-skips`` is given. Python 3.11 or later, nothing else.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import random
import re
import shlex
import string
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
SPEC = REPO / "docs" / "spec"
FIXTURES = REPO / "tests" / "fixtures" / "hosts"
REPORT_SCHEMA = 1
HOSTS = ("claude-code", "codex", "copilot", "cursor")
SEMVER = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+([.+-][0-9A-Za-z.+-]+)?")
TIMEOUT = 60


class Failure(Exception):
    """A case did not hold; the message is the reason (never event text)."""


class Skipped(Exception):
    """A case could not be checked here (the reason says why)."""


@dataclass
class Outcome:
    id: str
    group: str
    status: str  # passed | failed | skipped
    reason: str = ""
    seconds: float = 0.0


@dataclass
class Run:
    exit: int
    stdout: bytes
    stderr: bytes

    def lines(self) -> list[str]:
        return self.stdout.decode("utf-8", errors="replace").splitlines()

    def json_line(self) -> Any:
        """The one JSON value on stdout: one line, ending in a newline, nothing else."""
        if not self.stdout.endswith(b"\n") or self.stdout.count(b"\n") != 1:
            lines = self.stdout.count(b"\n")
            raise Failure(f"stdout is not exactly one line ({lines} newlines)")
        try:
            return json.loads(self.stdout)
        except ValueError:
            raise Failure("stdout is not JSON") from None


@dataclass
class Suite:
    command: list[str]
    home: Path
    secret: str
    table: dict[str, Any]
    validator: Callable[[str, str, Any], None] | None
    cases: list[tuple[str, str, Callable[[], None]]] = field(default_factory=list)

    def env(self) -> dict[str, str]:
        values = {
            key: value
            for key, value in os.environ.items()
            if not key.startswith(("GUARDTRELLIS", "PYTHON"))
        }
        home = str(self.home)
        values.update(
            HOME=home,
            USERPROFILE=home,
            XDG_CONFIG_HOME=os.path.join(home, ".config"),
            XDG_STATE_HOME=os.path.join(home, ".local", "state"),
            XDG_DATA_HOME=os.path.join(home, ".local", "share"),
            XDG_CACHE_HOME=os.path.join(home, ".cache"),
            APPDATA=os.path.join(home, "AppData", "Roaming"),
            LOCALAPPDATA=os.path.join(home, "AppData", "Local"),
        )
        return values

    def run(self, args: list[str], stdin: bytes = b"") -> Run:
        proc = subprocess.run(
            [*self.command, *args],
            input=stdin,
            capture_output=True,
            env=self.env(),
            cwd=self.home,
            timeout=TIMEOUT,
        )
        return Run(proc.returncode, proc.stdout, proc.stderr)

    def case(self, group: str, name: str) -> Callable[[Callable[[], None]], Callable[[], None]]:
        def register(function: Callable[[], None]) -> Callable[[], None]:
            self.cases.append((f"{group}.{name}", group, function))
            return function

        return register

    def no_leak(self, run: Run, *planted: str) -> None:
        output = run.stdout + run.stderr
        for value in (self.secret, *planted):
            if value.encode() in output:
                raise Failure("planted text appears in the output")

    def valid(self, schema: str, definition: str, value: Any) -> None:
        if self.validator is None:
            raise Skipped("jsonschema is not installed")
        self.validator(schema, definition, value)


def _secret() -> str:
    # A GitHub classic token shape (detected by default since SDK 0.1), made at run time.
    alphabet = string.ascii_letters + string.digits
    return "ghp_" + "".join(random.SystemRandom().choice(alphabet) for _ in range(36))


def _validator() -> Callable[[str, str, Any], None] | None:
    try:
        from jsonschema import Draft202012Validator
    except ImportError:
        return None
    schemas: dict[str, Any] = {}

    def validate(schema: str, definition: str, value: Any) -> None:
        if schema not in schemas:
            schemas[schema] = json.loads((SPEC / schema).read_text(encoding="utf-8"))
        document = schemas[schema]
        target = {**document["$defs"][definition], "$defs": document["$defs"]}
        errors = sorted(Draft202012Validator(target).iter_errors(value), key=str)
        if errors:
            where = "/".join(str(part) for part in errors[0].absolute_path) or "(root)"
            raise Failure(f"{schema} {definition}: invalid at {where}: {errors[0].validator}")

    return validate


# --- The decision table, as docs/spec/decision-table.md defines it -------------------------


def resolve(table: Mapping[str, Any], policy: str, host: str, event: str, cls: str) -> str:
    spec = table["host_events"][host][event]
    wanted = table["policies"][policy][spec["kind"]].get(cls, "allow")
    for action in (wanted, *table["degrade"][wanted]):
        if action in spec["can"]:
            return str(action)
    return "log"


# --- Each host's response for each action (docs/spec/host-capabilities.md) ------------------

Shape = Callable[[Any], bool]


def _specific(out: Any) -> dict[str, Any]:
    value = out.get("hookSpecificOutput") if isinstance(out, dict) else None
    return value if isinstance(value, dict) else {}


def _key(name: str) -> Shape:
    def shape(out: Any) -> bool:
        return isinstance(out, dict) and name in out

    return shape


def _equals(key: str, value: Any) -> Shape:
    def shape(out: Any) -> bool:
        return isinstance(out, dict) and key in out and out[key] == value

    return shape


def _nested(key: str) -> Shape:
    def shape(out: Any) -> bool:
        return key in _specific(out)

    return shape


def _empty(out: Any) -> bool:
    return out == {}


DECISION_BLOCK = _equals("decision", "block")
CLAUDE_DENY: Shape = lambda out: _specific(out).get("permissionDecision") == "deny"  # noqa: E731
CLAUDE_REPLACE = _nested("updatedToolOutput")
CLAUDE_WARN = _nested("additionalContext")
COPILOT_DENY = _equals("permissionDecision", "deny")
CURSOR_DENY = _equals("permission", "deny")
CURSOR_STOP = _equals("continue", False)


def _redacted_reason(out: Any) -> bool:
    return DECISION_BLOCK(out) and "[SECRET]" in str(out.get("reason", ""))


def _copilot_replace(out: Any) -> bool:
    result = out.get("modifiedResult") if isinstance(out, dict) else None
    return isinstance(result, dict) and result.get("resultType") == "success"


def _cursor_warn(out: Any) -> bool:
    return _equals("permission", "allow")(out) and "agent_message" in out


# host -> event -> action -> the response that carries it. "allow" lists the exact answers
# that let the event through unchanged.
SHAPES: dict[str, dict[str, dict[str, Any]]] = {
    "claude-code": {
        "UserPromptSubmit": {"block": DECISION_BLOCK, "warn": CLAUDE_WARN, "allow": [{}]},
        "UserPromptSubmit:file": {"block": DECISION_BLOCK, "warn": CLAUDE_WARN, "allow": [{}]},
        "PreToolUse": {"block": CLAUDE_DENY, "warn": CLAUDE_WARN, "allow": [{}]},
        "PreToolUse:Read": {"block": CLAUDE_DENY, "warn": CLAUDE_WARN, "allow": [{}]},
        "PostToolUse": {
            "block": CLAUDE_REPLACE,
            "redact": CLAUDE_REPLACE,
            "warn": CLAUDE_WARN,
            "allow": [{}],
        },
        "PostToolUseFailure": {"warn": CLAUDE_WARN, "allow": [{}]},
    },
    "codex": {
        "UserPromptSubmit": {"block": DECISION_BLOCK, "warn": CLAUDE_WARN, "allow": [{}]},
        "PreToolUse:view_image": {"block": CLAUDE_DENY, "warn": _key("systemMessage"), "allow": [{}]},
        "PreToolUse": {"block": CLAUDE_DENY, "warn": _key("systemMessage"), "allow": [{}]},
        # Codex cannot replace output: a redaction is a block whose reason is the masked copy.
        "PostToolUse": {
            "block": DECISION_BLOCK,
            "redact": _redacted_reason,
            "warn": _key("systemMessage"),
            "allow": [{}],
        },
    },
    "copilot": {
        "userPromptTransformed": {"block": _key("modifiedTransformedPrompt"), "allow": [{}]},
        "preToolUse": {"block": COPILOT_DENY, "allow": [{}]},
        "preToolUse:view": {"block": COPILOT_DENY, "allow": [{}]},
        "postToolUse": {
            # Copilot replaces the result only with resultType "success"; a warning goes in
            # additionalContext, appended after the output (Copilot CLI hooks reference).
            "block": _copilot_replace,
            "redact": _copilot_replace,
            "warn": _key("additionalContext"),
            "allow": [{}],
        },
    },
    "cursor": {
        "beforeSubmitPrompt": {"block": CURSOR_STOP, "allow": [{"continue": True}]},
        "preToolUse": {"block": CURSOR_DENY, "allow": [{"permission": "allow"}]},
        "beforeReadFile": {"block": CURSOR_DENY, "allow": [{"permission": "allow"}]},
        "beforeTabFileRead": {"block": CURSOR_DENY, "allow": [{"permission": "allow"}]},
        "beforeShellExecution": {
            "block": CURSOR_DENY,
            "warn": _cursor_warn,
            "allow": [{"permission": "allow"}],
        },
        "beforeMCPExecution": {
            "block": CURSOR_DENY,
            "warn": _cursor_warn,
            "allow": [{"permission": "allow"}],
        },
        "postToolUse:mcp": {
            "block": _key("updated_mcp_tool_output"),
            "redact": _key("updated_mcp_tool_output"),
            "warn": _key("additional_context"),
            "allow": [{}],
        },
        "postToolUse": {"warn": _key("additional_context"), "allow": [{}]},
        "afterShellExecution": {"allow": [{}]},
    },
}


def expect(shapes: Mapping[str, Any], action: str, out: Any) -> None:
    if action in ("log", "allow"):
        if out not in shapes["allow"]:
            raise Failure(f"expected the host's allow answer for {action}")
        return
    shape = shapes.get(action)
    if shape is None:
        raise Failure(f"the decision table asks for {action}, which this host event cannot carry")
    if not shape(out):
        raise Failure(f"expected the host's {action} answer")


# Where each fixture's event carries text to scan, and what to put there. ``s`` is the
# planted credential. PreToolUse:Read is judged on its path, before anything is read.
def _plants(s: str, home: Path) -> dict[tuple[str, str], Callable[[dict[str, Any]], dict[str, Any]]]:
    def put(**values: Any) -> Callable[[dict[str, Any]], dict[str, Any]]:
        return lambda payload: {**payload, **values}

    def put_input(**values: Any) -> Callable[[dict[str, Any]], dict[str, Any]]:
        return lambda payload: {**payload, "tool_input": {**payload["tool_input"], **values}}

    def copilot_pre(payload: dict[str, Any]) -> dict[str, Any]:
        command = f"echo {s}"
        if "tool_input" in payload:
            return put_input(command=command)(payload)
        # The CLI sends an object. Also exercise the documented JSON string form.
        original = payload["toolArgs"]
        args = json.loads(original) if isinstance(original, str) else original
        planted = {**args, "command": command}
        return {
            **payload,
            "toolArgs": json.dumps(planted) if isinstance(original, str) else planted,
        }

    def copilot_view(payload: dict[str, Any]) -> dict[str, Any]:
        key = "tool_input" if "tool_input" in payload else "toolArgs"
        return {**payload, key: {"path": "/home/user/project/.env"}}

    def copilot_post(payload: dict[str, Any]) -> dict[str, Any]:
        key, text = ("toolResult", "textResultForLlm")
        if "tool_result" in payload:
            key, text = "tool_result", "text_result_for_llm"
        return {**payload, key: {**payload[key], text: f"TOKEN={s}"}}

    def mention(payload: dict[str, Any]) -> dict[str, Any]:
        """A prompt naming a file that holds the credential: the host reads it itself."""
        path = home / "mentioned.txt"
        path.write_text(f"TOKEN={s}\n", encoding="utf-8")
        return {**payload, "prompt": f'explain @"{path}"'}

    return {
        ("claude-code", "UserPromptSubmit"): put(prompt=f"deploy with {s}"),
        ("claude-code", "UserPromptSubmit:file"): mention,
        ("claude-code", "PreToolUse"): put_input(command=f"curl -H 'token: {s}' x"),
        ("claude-code", "PreToolUse:Read"): put_input(file_path="/home/user/project/.env"),
        ("claude-code", "PostToolUse"): put(
            tool_name="Bash",
            tool_response={"stdout": f"TOKEN={s}", "stderr": "", "interrupted": False},
        ),
        ("claude-code", "PostToolUseFailure"): put(error=f"push failed for {s}"),
        ("codex", "UserPromptSubmit"): put(prompt=f"deploy with {s}"),
        ("codex", "PreToolUse:view_image"): put_input(path="/home/user/project/.azure/control.png"),
        ("codex", "PreToolUse"): put_input(command=f"echo {s}"),
        ("codex", "PostToolUse"): put(tool_response=f"TOKEN={s}\nok"),
        ("copilot", "userPromptTransformed"): put(transformedPrompt=f"deploy with {s}"),
        ("copilot", "preToolUse"): copilot_pre,
        ("copilot", "preToolUse:view"): copilot_view,
        ("copilot", "postToolUse"): copilot_post,
        ("cursor", "beforeSubmitPrompt"): put(prompt=f"deploy with {s}"),
        ("cursor", "preToolUse"): put_input(file_path="/home/user/project/.env"),
        ("cursor", "beforeReadFile"): put(content=f"TOKEN={s}\n"),
        ("cursor", "beforeTabFileRead"): put(content=f"export const t = '{s}';\n"),
        ("cursor", "beforeShellExecution"): put(command=f"echo {s}"),
        ("cursor", "beforeMCPExecution"): put(tool_input=json.dumps({"query": s})),
        ("cursor", "postToolUse:mcp"): put(tool_output=json.dumps({"content": f"TOKEN={s}"})),
        ("cursor", "postToolUse"): put(tool_output=json.dumps({"stdout": f"TOKEN={s}"})),
        ("cursor", "afterShellExecution"): put(output=f"TOKEN={s}\n"),
    }


def _hook_args(host: str, event: str, *extra: str) -> list[str]:
    args = ["hook", host, "--protocol", "1", *extra]
    if host == "copilot":  # Copilot's camelCase payloads do not name their event
        args += ["--event", event.split(":")[0]]
    return args


def _fixtures() -> Iterator[tuple[Path, dict[str, Any]]]:
    for path in sorted(FIXTURES.glob("*/*.json")):
        yield path, json.loads(path.read_text(encoding="utf-8"))


# --- The cases -------------------------------------------------------------------------------


def define(suite: Suite) -> None:  # noqa: C901 - one flat list of cases reads best
    table = suite.table
    s = suite.secret

    @suite.case("version", "json")
    def _() -> None:
        run = suite.run(["version", "--json"])
        if run.exit != 0:
            raise Failure(f"exit {run.exit}, expected 0")
        info = run.json_line()
        if not isinstance(info, dict):
            raise Failure("not a JSON object")
        if not isinstance(info.get("version"), str) or not SEMVER.fullmatch(info["version"]):
            raise Failure("version is not a release version")
        protocols = info.get("protocols")
        if not isinstance(protocols, list) or 1 not in protocols:
            raise Failure("protocols does not list 1")
        if not isinstance(info.get("hosts"), list) or not set(HOSTS) <= set(info["hosts"]):
            raise Failure("hosts does not list every supported host")
        if not set(table["policies"]) <= set(info.get("policies") or []):
            raise Failure("policies does not list every decision-table policy")
        build = info.get("build")
        if not (
            isinstance(build, dict)
            and isinstance(build.get("frozen"), bool)
            and isinstance(build.get("python"), str)
            and isinstance(build.get("platform"), str)
        ):
            raise Failure("build must give frozen, python and platform")

    @suite.case("version", "flag-agrees-with-json")
    def _() -> None:
        flag = suite.run(["--version"])
        info = suite.run(["version", "--json"]).json_line()
        if flag.exit != 0 or flag.stdout.decode().strip() != f"guardtrellis {info['version']}":
            raise Failure("--version does not print 'guardtrellis <version>' with exit 0")

    @suite.case("exit", "version-unknown-option-is-2")
    def _() -> None:
        run = suite.run(["version", "--yaml"])
        if run.exit != 2:
            raise Failure(f"exit {run.exit}, expected 2")

    # The 0.2.1 check command: 0 accepted, 1 blocked, 2 invalid configuration or input.
    check = ["check", "--stdin", "--stage", "input", "--policy", "secrets", "--format", "json"]

    @suite.case("exit", "check-accepts-with-0")
    def _() -> None:
        run = suite.run(check, b"nothing to see here\n")
        if run.exit != 0 or run.json_line()["result"]["action"] != "allow":
            raise Failure(f"exit {run.exit}, expected 0 and allow")

    @suite.case("exit", "check-blocks-with-1")
    def _() -> None:
        run = suite.run(check, f"export TOKEN={s}\n".encode())
        suite.no_leak(run)
        if run.exit != 1 or run.json_line()["result"]["action"] != "block":
            raise Failure(f"exit {run.exit}, expected 1 and block")

    @suite.case("exit", "check-invalid-is-2")
    def _() -> None:
        run = suite.run(["check", "--stdin", "--stage", "nowhere", "--policy", "secrets"])
        if run.exit != 2:
            raise Failure(f"exit {run.exit}, expected 2")

    # hook: a decision is exit 0; no decision is the host's block and exit 2.
    def undecided(name: str, args: list[str], stdin: bytes, *planted: str) -> None:
        @suite.case("exit", name)
        def _() -> None:
            run = suite.run(args, stdin)
            suite.no_leak(run, *planted)
            if run.exit != 2:
                raise Failure(f"exit {run.exit}, expected 2")
            out = run.json_line()
            if not isinstance(out, dict) or not out:
                raise Failure("expected the host's block or deny answer on stdout")

    marker = "conformance-marker-" + "".join(
        random.choice(string.ascii_lowercase) for _ in range(12)
    )
    prompt = json.dumps(
        {
            "session_id": "s",
            "transcript_path": "/t",
            "cwd": "/w",
            "hook_event_name": "UserPromptSubmit",
            "prompt": marker,
        }
    ).encode()
    undecided("hook-unknown-host-is-2", ["hook", "nohost", "--protocol", "1"], prompt, marker)
    undecided("hook-without-protocol-is-2", ["hook", "claude-code"], prompt, marker)
    undecided(
        "hook-unsupported-protocol-is-2",
        ["hook", "claude-code", "--protocol", "999"],
        prompt,
        marker,
    )
    undecided(
        "hook-unknown-policy-is-2",
        ["hook", "claude-code", "--protocol", "1", "--policy", "nopolicy"],
        prompt,
        marker,
    )
    for host in HOSTS:
        event = {"copilot": "preToolUse"}.get(host)
        args = _hook_args(host, event or "")
        if event is None:
            args = ["hook", host, "--protocol", "1"]
        broken = {
            "invalid-json": b'{"prompt": "' + marker.encode() + b'"',
            "not-an-object": json.dumps([marker]).encode(),
            "empty": b"",
            "invalid-utf8": b'{"prompt": "\xff\xfe' + marker.encode() + b'"}',
        }
        for kind, stdin in broken.items():
            undecided(f"hook-{host}-{kind}-is-2", args, stdin, marker)

    # Every fixture: one JSON object; a planted credential gets the table's action in the
    # host's format; --policy audit never blocks.
    plants = _plants(s, suite.home)
    for path, fixture in _fixtures():
        host, event, stem = fixture["host"], fixture["event"], path.stem
        shapes = SHAPES[host][event]
        payload = fixture["payload"]

        def answers(host: str = host, event: str = event, payload: Any = payload) -> None:
            run = suite.run(_hook_args(host, event), json.dumps(payload).encode())
            if run.exit != 0:
                raise Failure(f"exit {run.exit}, expected 0")
            if not isinstance(run.json_line(), dict):
                raise Failure("stdout is not a JSON object")

        suite.cases.append((f"hook.{host}.{stem}.answers", "hook", answers))
        # Filenames distinguish versions and variants. Every event needs a decision test.
        planted = plants[host, event](payload)
        cls = "sensitive_path" if table["host_events"][host][event]["kind"] == "file_read_pre" else "secret"

        def enforced(
            host: str = host,
            event: str = event,
            planted: Any = planted,
            shapes: Any = shapes,
            cls: str = cls,
        ) -> None:
            run = suite.run(_hook_args(host, event), json.dumps(planted).encode())
            suite.no_leak(run)
            if run.exit != 0:
                raise Failure(f"exit {run.exit}, expected 0")
            expect(shapes, resolve(table, "agent-default", host, event, cls), run.json_line())

        suite.cases.append((f"hook.{host}.{stem}.planted", "hook", enforced))

        def audited(
            host: str = host,
            event: str = event,
            planted: Any = planted,
            shapes: Any = shapes,
            cls: str = cls,
        ) -> None:
            run = suite.run(
                _hook_args(host, event, "--policy", "audit"), json.dumps(planted).encode()
            )
            suite.no_leak(run)
            if run.exit != 0:
                raise Failure(f"exit {run.exit}, expected 0")
            expect(shapes, resolve(table, "audit", host, event, cls), run.json_line())

        suite.cases.append((f"hook.{host}.{stem}.audit-never-blocks", "hook", audited))

    # Editor protocol v1.
    def request(**changes: Any) -> dict[str, Any]:
        base = {
            "text": "hello",
            "stage": "input",
            "profile": "secrets",
            "formattedPhones": False,
            "connectionStrings": False,
            "stripeKeys": False,
            "literals": [],
        }
        return {**base, **changes}

    def exchange(value: Any, *args: str) -> tuple[Run, Any]:
        stdin = value if isinstance(value, bytes) else json.dumps(value).encode()
        run = suite.run(["check", *(args or ("--protocol", "1"))], stdin)
        suite.no_leak(run)
        return run, None if run.exit != 0 and not run.stdout else run.json_line()

    def answered(run: Run, response: Any) -> dict[str, Any]:
        if run.exit != 0:
            raise Failure(f"exit {run.exit}, expected 0")
        suite.valid("protocol-v1.schema.json", "response", response)
        # What JSON.stringify writes: compact, non-ASCII characters as they are.
        line = json.dumps(response, separators=(",", ":"), ensure_ascii=False)
        if not run.stdout.decode().rstrip("\n") == line:
            raise Failure("the response line is not compact JSON")
        return dict(response)

    @suite.case("protocol", "request-schema-is-what-this-suite-sends")
    def _() -> None:
        suite.valid("protocol-v1.schema.json", "request", request())

    @suite.case("protocol", "clean-text-is-allowed-and-returned")
    def _() -> None:
        response = answered(*exchange(request()))
        if response["action"] != "allow" or response.get("text") != "hello":
            raise Failure("expected allow with the text")

    @suite.case("protocol", "secret-is-blocked-at-utf16-offsets")
    def _() -> None:
        # An astral character first: offsets count UTF-16 code units, as VS Code ranges do.
        text = chr(0x1F600) + " key " + s
        response = answered(*exchange(request(text=text, stage="retrieval")))
        findings = response["findings"]
        if response["action"] != "block" or "text" in response:
            raise Failure("expected block without text")
        spans = [(f["start"], f["end"]) for f in findings if f["code"] == "secret_github_classic"]
        if spans != [(7, 7 + len(s))]:
            raise Failure("the finding is not at its UTF-16 offsets")

    @suite.case("protocol", "privacy-blocks-personal-details")
    def _() -> None:
        # Decided as the hooks decide a file read's content: privacy blocks personal details.
        text = "mail mira@example.org"
        response = answered(*exchange(request(text=text, profile="privacy", stage="retrieval")))
        codes = [(f["code"], f["start"], f["end"]) for f in response["findings"]]
        if response["action"] != "block" or "text" in response:
            raise Failure("expected block without text")
        if codes != [("pii_email", 5, 21)]:
            raise Failure("expected one pii_email finding at its offsets")

    @suite.case("protocol", "a-draft-is-masked")
    def _() -> None:
        # Stage input is a draft about to be sent: judged like tool output, so it comes back
        # masked, the address replaced, before it leaves the editor.
        text = "mail mira@example.org"
        response = answered(*exchange(request(text=text, profile="privacy", stage="input")))
        if response["action"] != "redact" or response.get("text") != "mail [PII]":
            raise Failure("expected redact with the address masked")

    @suite.case("protocol", "text-past-the-limit-is-an-error")
    def _() -> None:
        # The v1 limits: 100,000 characters and 400,000 UTF-8 bytes; past them, no text.
        response = answered(*exchange(request(text="x" * 100_001)))
        codes = [f["code"] for f in response["findings"]]
        if response["action"] != "error" or codes != ["text_limit_exceeded"] or "text" in response:
            raise Failure("expected error with text_limit_exceeded and no text")

    @suite.case("protocol", "unknown-key-is-named")
    def _() -> None:
        response = answered(*exchange(request(futureOption=True)))
        codes = [f["code"] for f in response["findings"]]
        if response["action"] != "error" or codes != ["unknown_request_key_future_option"]:
            raise Failure("expected action error naming the unknown key")

    @suite.case("protocol", "malformed-request-is-2-and-silent")
    def _() -> None:
        run = suite.run(["check", "--protocol", "1"], b"{not json")
        if run.exit != 2 or run.stdout:
            raise Failure(f"exit {run.exit} and {len(run.stdout)} bytes, expected 2 and nothing")

    @suite.case("protocol", "unsupported-protocol-is-2-with-an-error-response")
    def _() -> None:
        run = suite.run(["check", "--protocol", "999"], json.dumps(request()).encode())
        if run.exit != 2:
            raise Failure(f"exit {run.exit}, expected 2")
        response = run.json_line()
        suite.valid("protocol-v1.schema.json", "response", response)
        if (
            response["action"] != "error"
            or response["findings"][0]["code"] != "unsupported_protocol"
        ):
            raise Failure("expected action error with code unsupported_protocol")


# --- Running ---------------------------------------------------------------------------------


def execute(suite: Suite, only: str | None = None) -> list[Outcome]:
    outcomes = []
    for case_id, group, function in suite.cases:
        if only and not re.search(only, case_id):
            continue
        started = time.perf_counter()
        try:
            function()
            status, reason = "passed", ""
        except Failure as failure:
            status, reason = "failed", str(failure)
        except Skipped as skipped:
            status, reason = "skipped", str(skipped)
        except subprocess.TimeoutExpired:
            status, reason = "failed", f"the binary did not answer within {TIMEOUT} s"
        except Exception as error:  # a crash in a case is a failure, never a pass
            status, reason = "failed", f"{type(error).__name__} while checking"
        outcomes.append(Outcome(case_id, group, status, reason, time.perf_counter() - started))
    return outcomes


def report(command: list[str], version: str | None, outcomes: list[Outcome]) -> dict[str, Any]:
    counts = {
        status: sum(o.status == status for o in outcomes)
        for status in ("passed", "failed", "skipped")
    }
    return {
        "schema": REPORT_SCHEMA,
        "suite": "guardtrellis-conformance",
        "binary": command[0] if len(command) == 1 else " ".join(command),
        "binary_version": version,
        "runner": {"python": platform.python_version(), "platform": sys.platform},
        "counts": counts,
        "cases": [
            {
                "id": o.id,
                "group": o.group,
                "status": o.status,
                "reason": o.reason,
                "seconds": round(o.seconds, 3),
            }
            for o in outcomes
        ],
    }


def _write_report(path: Path, text: str) -> None:
    """Replace ``path`` with ``text`` by a temporary file renamed into place, never writing
    through a link at the path or its directory (review nit 5)."""
    if path.is_symlink() or path.parent.is_symlink():
        raise OSError(f"{path} or its directory is a symbolic link; refusing to write")
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            if hasattr(os, "fchmod"):
                os.fchmod(handle.fileno(), 0o644)  # mkstemp makes it 0600
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Hold a guardtrellis binary to docs/spec.")
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--binary", type=Path, help="the guardtrellis executable")
    target.add_argument(
        "--command", help='a command line that starts it, e.g. "python -m guardtrellis"'
    )
    parser.add_argument("--report", type=Path, help="write the JSON report here")
    parser.add_argument("--only", help="run the cases whose id matches this regular expression")
    parser.add_argument(
        "--allow-skips", action="store_true", help="skipped cases do not fail the run"
    )
    args = parser.parse_args(argv)
    if args.binary is not None:
        if not args.binary.is_file():
            print(f"conformance: no binary at {args.binary}", file=sys.stderr)
            return 2
        command = [str(args.binary.resolve())]
    else:
        command = shlex.split(args.command)
    if not (SPEC / "decision-table.json").is_file() or not FIXTURES.is_dir():
        print("conformance: run from a checkout with docs/spec and tests/fixtures", file=sys.stderr)
        return 2
    table = json.loads((SPEC / "decision-table.json").read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory(prefix="gt-conformance-") as home:
        suite = Suite(command, Path(home), _secret(), table, _validator())
        define(suite)
        outcomes = execute(suite, args.only)
        try:
            version = suite.run(["version", "--json"]).json_line().get("version")
        except Exception:
            version = None
    result = report(command, version, outcomes)
    for outcome in outcomes:
        if outcome.status != "passed":
            print(f"{outcome.status.upper()}: {outcome.id}: {outcome.reason}")
    counts = result["counts"]
    summary = ", ".join(f"{counts[status]} {status}" for status in ("passed", "failed", "skipped"))
    print(f"conformance: {summary}")
    if args.report is not None:
        try:
            _write_report(args.report, json.dumps(result, indent=2) + "\n")
        except OSError as error:
            print(f"conformance: {error}", file=sys.stderr)
            return 2
    failed = counts["failed"] or (counts["skipped"] and not args.allow_skips)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
