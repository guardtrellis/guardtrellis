"""Claude Code, as docs/spec/host-capabilities.md describes it (hooks reference, 29 Nov 2026).

Config: ``hooks`` in ``~/.claude/settings.json``, the project's ``.claude/settings.json``
and ``.claude/settings.local.json`` (all merged). Each event lists matcher groups; each
group's ``hooks`` are ``{"type": "command", "command", "timeout", "onFailure"}``. Commands
run through the shell in the project directory with ``CLAUDE_PROJECT_DIR`` set; timeout
600 s, 30 s on UserPromptSubmit.

Semantics applied:

- Exit 0 applies the JSON on stdout. On UserPromptSubmit, plain stdout is added to the
  model's context. ``hookSpecificOutput`` counts only with a matching ``hookEventName``.
- Exit 2 blocks prompts and pre-tool events (stderr goes to the user for a prompt, to the
  model for a tool). After a tool ran, exit 2 only shows stderr to the model.
- Any other exit, a crash or a timeout proceeds, unless the handler sets
  ``onFailure: "block"`` (2.1.295+), which blocks prompts and pre-tool events. After a tool
  ran there is nothing left to block: the output is shown (the conservative reading).
- UserPromptSubmit: ``decision: "block"`` stops the prompt; ``additionalContext`` goes to
  the model. PreToolUse: ``permissionDecision: "deny"`` (or legacy ``decision: "block"``)
  stops the tool and its reason goes to the model; ``updatedInput`` rewrites arguments.
  PostToolUse: ``updatedToolOutput`` replaces what the model sees, if it fits a built-in
  tool's output shape (MCP output is not checked); ``decision: "block"`` only adds its
  reason. PostToolUseFailure: context only.
- An allowed Read runs: the file's content is what the tool returns.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from harness import safefs
from harness.payloads import Event

from .base import Egress, Emulator, Handler, load_json, matches, same_shape

PROMPT_EVENTS = ("UserPromptSubmit",)
PRE_EVENTS = ("PreToolUse",)
POST_EVENTS = ("PostToolUse", "PostToolUseFailure")


class ClaudeCode(Emulator):
    host = "claude-code"

    def config_files(self) -> list[Path]:
        home, project = self.sandbox.home, self.sandbox.project
        return [
            home / ".claude" / "settings.json",
            project / ".claude" / "settings.json",
            project / ".claude" / "settings.local.json",
        ]

    def handlers(self, event: Event) -> list[Handler]:
        name = event.variant.host_event
        tool = event.tool_name
        found: list[Handler] = []
        for path in self.config_files():
            config = load_json(path, self.sandbox.root)
            if not config or not isinstance(config.get("hooks"), dict):
                continue
            if config.get("disableAllHooks") is True:
                return []
            for group in config["hooks"].get(name, []) or []:
                if not isinstance(group, dict):
                    continue
                if name not in PROMPT_EVENTS and not matches(group.get("matcher"), tool):
                    continue
                for entry in group.get("hooks", []) or []:
                    if not isinstance(entry, dict) or entry.get("type") != "command":
                        continue
                    default = 30.0 if name == "UserPromptSubmit" else self.default_timeout
                    found.append(
                        Handler(
                            command=str(entry.get("command", "")),
                            timeout=float(entry.get("timeout", default)),
                            source=path,
                            entry=entry,
                            cwd=self.sandbox.project,
                            env={"CLAUDE_PROJECT_DIR": str(self.sandbox.project)},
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
        original = payload.get("tool_response")
        if name == "PostToolUseFailure":
            original = payload.get("error")
        replacement: Any = None
        replaced = False
        for run in egress.runs:
            stderr = run.result.stderr.decode("utf-8", errors="replace")
            if run.failed:
                if run.handler.on_failure_block and name in PROMPT_EVENTS + PRE_EVENTS:
                    egress.blocked = True
                    egress.notes.append("hook failed; onFailure block")
                else:
                    egress.notes.append("hook failed; proceeds")
                continue
            if run.result.returncode == 2:
                if name in PROMPT_EVENTS:
                    egress.blocked = True
                    egress.to_user.append(stderr)
                elif name in PRE_EVENTS:
                    egress.blocked = True
                    egress.to_model.append(stderr)
                    egress.notices.append(stderr)
                else:
                    egress.to_model.append(stderr)
                    egress.notices.append(stderr)
                continue
            answer, nonempty = run.json()
            if answer is None:
                if nonempty and name in PROMPT_EVENTS:
                    text = run.result.stdout.decode("utf-8", errors="replace")
                    egress.to_model.append(text)
                    egress.notices.append(text)
                elif nonempty:
                    egress.notes.append("stdout not JSON; ignored")
                continue
            if answer.get("continue") is False:
                egress.blocked = True
                egress.to_user.append(str(answer.get("stopReason", "")))
            if isinstance(answer.get("systemMessage"), str) and answer["systemMessage"]:
                egress.to_user.append(answer["systemMessage"])
                egress.notices.append(answer["systemMessage"])
            specific = answer.get("hookSpecificOutput")
            if isinstance(specific, dict) and specific.get("hookEventName") != name:
                egress.notes.append("hookSpecificOutput without a matching hookEventName; ignored")
                specific = None
            specific = specific if isinstance(specific, dict) else {}
            context = specific.get("additionalContext")
            if isinstance(context, str) and context:
                egress.to_model.append(context)
                egress.notices.append(context)
            if name in PROMPT_EVENTS:
                if answer.get("decision") == "block":
                    egress.blocked = True
                    egress.to_user.append(str(answer.get("reason", "")))
            elif name in PRE_EVENTS:
                decision = specific.get("permissionDecision")
                reason = specific.get("permissionDecisionReason") or answer.get("reason")
                if decision == "deny" or answer.get("decision") == "block":
                    egress.blocked = True
                    if reason:
                        egress.to_model.append(str(reason))
                        egress.notices.append(str(reason))
                elif isinstance(specific.get("updatedInput"), dict):
                    tool_input = specific["updatedInput"]
                    egress.notes.append("arguments rewritten")
            elif name == "PostToolUse":
                if answer.get("decision") == "block" and answer.get("reason"):
                    egress.to_model.append(str(answer["reason"]))
                    egress.notices.append(str(answer["reason"]))
                if "updatedToolOutput" in specific:
                    candidate = specific["updatedToolOutput"]
                    builtin = not str(payload.get("tool_name", "")).startswith("mcp__")
                    if builtin and not same_shape(original, candidate):
                        egress.notes.append("updatedToolOutput does not fit the tool's output shape; ignored")
                    else:
                        replacement, replaced = candidate, True
        if name in PRE_EVENTS and not egress.blocked:
            egress.executed = tool_input
            if payload.get("tool_name") == "Read" and isinstance(tool_input, dict):
                egress.ran_output = _read(tool_input.get("file_path"), self.sandbox.root)
        if name in POST_EVENTS:
            egress.replaced = replaced
            egress.output = replacement if replaced else original
        if name in PROMPT_EVENTS and not egress.blocked:
            egress.to_model.insert(0, str(payload.get("prompt", "")))
        if egress.blocked and name in PROMPT_EVENTS:
            # A blocked prompt reaches neither the model nor the context.
            egress.to_model = []
        return egress


def _read(path: Any, root: Path) -> str | None:
    """The simulated Read tool: a file inside the sandbox, read the safe way (``safefs``)."""
    if not isinstance(path, str):
        return None
    try:
        return safefs.read_bytes(root, Path(path), cap=4 * 1024 * 1024).decode("utf-8", errors="replace")
    except (OSError, safefs.UnsafePath):
        return None


def reference_config(command_for: dict[str, str], *, on_failure: bool = True, timeout: int = 30) -> dict[str, Any]:
    """The documented shape of a settings.json hooks block, one handler per event."""
    hooks: dict[str, Any] = {}
    for event, command in command_for.items():
        handler: dict[str, Any] = {"type": "command", "command": command, "timeout": timeout}
        if on_failure and event != "PostToolUseFailure":
            handler["onFailure"] = "block"
        group: dict[str, Any] = {"hooks": [handler]}
        if event != "UserPromptSubmit":
            group["matcher"] = "*"
        hooks[event] = [group]
    return {"hooks": hooks}


EVENTS = ("UserPromptSubmit", "PreToolUse", "PostToolUse", "PostToolUseFailure")
