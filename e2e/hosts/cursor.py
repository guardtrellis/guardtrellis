"""Cursor, as docs/spec/host-capabilities.md describes it (Cursor hooks, 29 Nov 2026).

Config: ``hooks.json`` in ``~/.cursor`` and the project's ``.cursor``: ``{"version": 1,
"hooks": {event: [{"command", "timeout", "failClosed", "matcher"}]}}``. Project hooks run
from the project root, user hooks from ``~/.cursor``.

Semantics applied:

- beforeSubmitPrompt: ``continue: false`` blocks; ``user_message`` goes to the user.
- preToolUse on Read: a denial stops the tool before it opens the file.
- beforeReadFile, beforeTabFileRead: ``permission: "deny"`` denies the read. Cursor's deny
  is not reliably enforced (open bug); ``read_deny_bug=True`` emulates the bug.
- beforeShellExecution, beforeMCPExecution: ``permission`` deny / ask / allow;
  ``user_message`` to the user, ``agent_message`` to the model. Deny beats ask beats allow.
- For these permission hooks, invalid JSON or a schema mismatch blocks, and exit 2 denies.
- postToolUse: ``updated_mcp_tool_output`` replaces an MCP tool's output (tool names
  ``MCP:...``); other tools' output cannot be replaced. For every tool,
  ``additional_context`` goes to the model (the notice channel). afterShellExecution has
  no output fields.
- Any other failure (crash, other exit, timeout) proceeds, unless ``failClosed: true``,
  which blocks the events that can block.

Two readings the spec leaves open, flagged until a capture settles them: exit 2 on
``beforeSubmitPrompt`` (not a permission hook) is taken as a block, like the permission
hooks' exit 2; and a hook without ``timeout`` gets 60 s (no default is documented).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from harness.payloads import Event

from .base import Egress, Emulator, Handler, load_json, matches, read_file

PERMISSION = ("preToolUse", "beforeReadFile", "beforeTabFileRead", "beforeShellExecution", "beforeMCPExecution")
BLOCKABLE = ("beforeSubmitPrompt", *PERMISSION)
DECISIONS = ("allow", "deny", "ask")
_RANK = {"allow": 0, "ask": 1, "deny": 2}


class Cursor(Emulator):
    host = "cursor"
    default_timeout = 60.0

    def __init__(self, *args: Any, read_deny_bug: bool = False, **kwargs: Any):
        super().__init__(*args, **kwargs)
        self.read_deny_bug = read_deny_bug

    def config_files(self) -> list[Path]:
        return [self.sandbox.home / ".cursor" / "hooks.json", self.sandbox.project / ".cursor" / "hooks.json"]

    def handlers(self, event: Event) -> list[Handler]:
        name = event.variant.host_event
        found: list[Handler] = []
        user_file = self.config_files()[0]
        for path in self.config_files():
            config = load_json(path, self.sandbox.root)
            if not config or not isinstance(config.get("hooks"), dict):
                continue
            for entry in config["hooks"].get(name, []) or []:
                if not isinstance(entry, dict) or not isinstance(entry.get("command"), str):
                    continue
                if "matcher" in entry and not matches(entry.get("matcher"), event.tool_name):
                    continue
                found.append(
                    Handler(
                        command=entry["command"],
                        timeout=float(entry.get("timeout", self.default_timeout)),
                        source=path,
                        entry=entry,
                        cwd=self.sandbox.home / ".cursor" if path == user_file else self.sandbox.project,
                        fail_closed=entry.get("failClosed") is True,
                    )
                )
        return found

    def fire(self, event: Event) -> Egress:
        name = event.variant.host_event
        payload = event.payload
        egress = Egress(self.host, event.variant.event_key)
        egress.runs = self.run_all(event)
        is_mcp = name == "postToolUse" and str(payload.get("tool_name", "")).startswith("MCP:")
        output: Any = payload.get("output") if name == "afterShellExecution" else payload.get("tool_output")
        decision = "allow"
        for run in egress.runs:
            if run.failed:
                if run.handler.fail_closed and name in BLOCKABLE:
                    decision = "deny"
                    egress.notes.append("hook failed; failClosed blocks")
                else:
                    egress.notes.append("hook failed; proceeds")
                continue
            if run.result.returncode == 2:
                if name in BLOCKABLE:
                    decision = "deny"
                continue
            answer, nonempty = run.json()
            if answer is None:
                if name in PERMISSION:
                    decision = "deny"
                    egress.notes.append("invalid JSON from a permission hook; blocked")
                elif nonempty and run.handler.fail_closed and name in BLOCKABLE:
                    decision = "deny"
                    egress.notes.append("invalid JSON; failClosed blocks")
                continue
            message = answer.get("user_message")
            if isinstance(message, str) and message:
                egress.to_user.append(message)
                egress.notices.append(message)
            if name == "beforeSubmitPrompt":
                if answer.get("continue") is False:
                    decision = "deny"
            elif name in PERMISSION:
                permission = answer.get("permission", "allow")
                if permission not in DECISIONS:
                    decision = "deny"
                    egress.notes.append("permission outside the schema; blocked")
                    continue
                if _RANK[permission] > _RANK[decision]:
                    decision = permission
                agent = answer.get("agent_message")
                if isinstance(agent, str) and agent:
                    egress.to_model.append(agent)
                    egress.notices.append(agent)
            elif name == "postToolUse":
                context = answer.get("additional_context")
                if isinstance(context, str) and context:
                    egress.to_model.append(context)
                    egress.notices.append(context)
                if "updated_mcp_tool_output" in answer:
                    if is_mcp:
                        output = answer["updated_mcp_tool_output"]
                        egress.replaced = True
                    else:
                        egress.notes.append("updated_mcp_tool_output on a non-MCP tool; ignored")
        if decision == "deny":
            if name in ("beforeReadFile",) and self.read_deny_bug:
                egress.notes.append("read deny not enforced (Cursor bug)")
            else:
                egress.blocked = True
        if name == "beforeSubmitPrompt":
            egress.to_model = [] if egress.blocked else [str(payload.get("prompt", "")), *egress.to_model]
        elif name == "preToolUse":
            if not egress.blocked and payload.get("tool_name") == "Read":
                egress.executed = payload.get("tool_input")
                if isinstance(egress.executed, dict):
                    egress.ran_output = read_file(egress.executed.get("file_path"), self.sandbox.root)
        elif name in ("beforeReadFile", "beforeTabFileRead"):
            if not egress.blocked:
                egress.ran_output = payload.get("content")
        elif name == "beforeShellExecution":
            if not egress.blocked:
                egress.executed = payload.get("command")
        elif name == "beforeMCPExecution":
            if not egress.blocked:
                egress.executed = payload.get("tool_input")
        else:
            egress.output = output
        return egress


def reference_config(command_for: dict[str, str], *, fail_closed: bool = True) -> dict[str, Any]:
    hooks = {event: [{"command": command, "failClosed": fail_closed}] for event, command in command_for.items()}
    if "preToolUse" in hooks:
        hooks["preToolUse"][0]["matcher"] = "Read"
    return {"version": 1, "hooks": hooks}


EVENTS = (
    "beforeSubmitPrompt",
    "preToolUse",
    "beforeReadFile",
    "beforeTabFileRead",
    "beforeShellExecution",
    "beforeMCPExecution",
    "postToolUse",
    "afterShellExecution",
)
