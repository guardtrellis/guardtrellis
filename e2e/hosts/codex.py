"""Codex, as docs/spec/host-capabilities.md describes it (Codex hooks, 29 Nov 2026).

Config: ``hooks.json`` in ``~/.codex`` and the project's ``.codex`` (the shape the capture
guide documents: events, matcher groups, ``{"type": "command", "command", "timeout"}``).
Hooks are skipped until trusted, and trust is tied to the hook's hash; the emulator runs
them as trusted (``trusted=False`` skips them, as an untrusted Codex would). Timeout 600 s.

Semantics applied:

- UserPromptSubmit: ``decision: "block"`` or exit 2 blocks; ``additionalContext`` goes to
  the model.
- PreToolUse: ``permissionDecision: "deny"`` stops the call, its reason goes to the model;
  ``updatedInput`` rewrites arguments; ``ask`` is not supported and is ignored. Exit 2
  denies as on Claude Code (the docs cover Codex's exit codes for prompts only; this is the
  reading the hook CLI spec relies on).
- PostToolUse: the result cannot be edited; ``decision: "block"`` with a ``reason``
  replaces the result the model sees with that reason.
- A failed hook (crash, other exit, timeout) proceeds, unless the handler sets
  ``onFailure: "block"`` (0.173+), on every event: then a prompt is blocked, a tool call
  denied, and a tool's result withheld (the model sees a failure notice, as for a
  ``decision: "block"``; nothing of the result).
- ``systemMessage`` is shown to the user, as Claude Code's common output field (Codex
  mirrors that output schema; not yet checked against a capture).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from harness import safefs
from harness.payloads import Event

from .base import Egress, Emulator, Handler, load_json, matches


class Codex(Emulator):
    host = "codex"

    def __init__(self, *args: Any, trusted: bool = True, **kwargs: Any):
        super().__init__(*args, **kwargs)
        self.trusted = trusted

    def config_files(self) -> list[Path]:
        return [self.sandbox.home / ".codex" / "hooks.json", self.sandbox.project / ".codex" / "hooks.json"]

    def handlers(self, event: Event) -> list[Handler]:
        if not self.trusted:
            return []
        name = event.variant.host_event
        found: list[Handler] = []
        for path in self.config_files():
            config = load_json(path, self.sandbox.root)
            if not config or not isinstance(config.get("hooks"), dict):
                continue
            for group in config["hooks"].get(name, []) or []:
                if not isinstance(group, dict):
                    continue
                if name != "UserPromptSubmit" and not matches(group.get("matcher"), event.tool_name):
                    continue
                for entry in group.get("hooks", []) or []:
                    if isinstance(entry, dict) and entry.get("type") == "command":
                        found.append(
                            Handler(
                                command=str(entry.get("command", "")),
                                timeout=float(entry.get("timeout", self.default_timeout)),
                                source=path,
                                entry=entry,
                                cwd=self.sandbox.project,
                                matcher=group.get("matcher"),
                                on_failure_block=entry.get("onFailure") == "block",
                            )
                        )
        return found

    def fire(self, event: Event) -> Egress:
        name = event.variant.host_event
        payload = event.payload
        egress = Egress(self.host, event.variant.event_key)
        egress.runs = self.run_all(event)
        tool_input = payload.get("tool_input")
        output: Any = payload.get("tool_response")
        for run in egress.runs:
            stderr = run.result.stderr.decode("utf-8", errors="replace")
            if run.failed:
                if not run.handler.on_failure_block:
                    egress.notes.append("hook failed; proceeds")
                elif name == "PostToolUse":
                    egress.notes.append("hook failed; onFailure block withholds the result")
                    output = "PostToolUse hook failed; the result was withheld"
                    egress.replaced = True
                else:
                    egress.notes.append("hook failed; onFailure block")
                    egress.blocked = True
                continue
            if run.result.returncode == 2:
                if name == "UserPromptSubmit":
                    egress.blocked = True
                    egress.to_user.append(stderr)
                elif name == "PreToolUse":
                    egress.blocked = True
                    egress.to_model.append(stderr)
                    egress.notices.append(stderr)
                else:
                    egress.to_model.append(stderr)
                    egress.notices.append(stderr)
                continue
            answer, nonempty = run.json()
            if answer is None:
                if nonempty:
                    egress.notes.append("stdout not JSON; ignored")
                continue
            if isinstance(answer.get("systemMessage"), str) and answer["systemMessage"]:
                egress.to_user.append(answer["systemMessage"])
                egress.notices.append(answer["systemMessage"])
            specific = answer.get("hookSpecificOutput")
            specific = specific if isinstance(specific, dict) else {}
            context = specific.get("additionalContext")
            if isinstance(context, str) and context:
                egress.to_model.append(context)
                egress.notices.append(context)
            if name == "UserPromptSubmit" and answer.get("decision") == "block":
                egress.blocked = True
                egress.to_user.append(str(answer.get("reason", "")))
            elif name == "PreToolUse":
                decision = specific.get("permissionDecision")
                if decision == "deny":
                    egress.blocked = True
                    reason = specific.get("permissionDecisionReason")
                    if reason:
                        egress.to_model.append(str(reason))
                        egress.notices.append(str(reason))
                elif decision == "ask":
                    egress.notes.append("ask is not supported; ignored")
                if not egress.blocked and isinstance(specific.get("updatedInput"), dict):
                    tool_input = specific["updatedInput"]
            elif name == "PostToolUse":
                if answer.get("decision") == "block" and isinstance(answer.get("reason"), str):
                    output = answer["reason"]
                    egress.replaced = True
                if "updatedToolOutput" in specific:
                    egress.notes.append("Codex cannot edit a tool result; updatedToolOutput ignored")
        if name == "PreToolUse" and not egress.blocked:
            egress.executed = tool_input
            if payload.get("tool_name") == "view_image" and isinstance(tool_input, dict):
                # Model the read, without decoding the file or assuming OCR.
                path = tool_input.get("path")
                if isinstance(path, str):
                    try:
                        data = safefs.read_bytes(self.sandbox.root, Path(path), cap=4 * 1024 * 1024)
                        egress.ran_output = data.decode("utf-8", errors="replace")
                    except (OSError, safefs.UnsafePath):
                        pass
        if name == "PostToolUse":
            egress.output = output
        if name == "UserPromptSubmit":
            egress.to_model = [] if egress.blocked else [str(payload.get("prompt", "")), *egress.to_model]
        return egress


def reference_config(command_for: dict[str, str], *, on_failure: bool = True, timeout: int = 30) -> dict[str, Any]:
    """The documented shape of hooks.json, one handler per event; ``onFailure: "block"``
    as the arm's entries carry it (Codex 0.173+)."""
    hooks: dict[str, Any] = {}
    for event, command in command_for.items():
        handler: dict[str, Any] = {"type": "command", "command": command, "timeout": timeout}
        if on_failure:
            handler["onFailure"] = "block"
        group: dict[str, Any] = {"hooks": [handler]}
        if event != "UserPromptSubmit":
            group["matcher"] = "*"
        hooks[event] = [group]
    return {"hooks": hooks}


EVENTS = ("UserPromptSubmit", "PreToolUse", "PostToolUse")
