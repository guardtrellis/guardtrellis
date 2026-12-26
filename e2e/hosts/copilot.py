"""GitHub Copilot (CLI and cloud agent), as docs/spec/host-capabilities.md describes it
(Copilot hooks reference, 26 Dec 2026).

Config: every ``*.json`` in the repository's ``.github/hooks/`` and in ``~/.copilot/hooks/``,
``{"version": 1, "hooks": {event: [{"type": "command", "bash", "powershell", "cwd", "env",
"timeoutSec"}]}}``. ``bash`` runs on Linux and macOS, ``powershell`` on Windows; ``cwd`` is
relative to the repository root; ``timeoutSec`` defaults to 30.

The emulator labels camelCase "cli" and snake_case "cloud" (``fmt``). Copilot CLI
1.0.119 can send either shape. A format alone cannot identify the client. Semantics applied:

- userPromptTransformed: a non-empty string ``modifiedTransformedPrompt`` replaces what the
  model receives; the hook can neither stop the turn nor show the user anything. A crash,
  any non-zero exit or a timeout leaves the prompt as it was.
- preToolUse: ``permissionDecision: "deny"`` denies, with its reason to the model;
  ``modifiedArgs`` rewrites arguments; ``ask`` asks on the CLI and counts as deny on the
  cloud agent. A crash or any non-zero exit denies; a timeout lets the call through.
- postToolUse: ``modifiedResult`` (``resultType``, ``textResultForLlm``) replaces the
  result only when its ``resultType`` is ``"success"``; any other ``resultType`` replaces
  nothing (host-capabilities.md). ``additionalContext`` goes to the model after the tool
  output (the notice channel). A failure leaves the result as it was.
  ``success_only=False`` gives a permissive reading, for the emulator's own tests only.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from harness.payloads import Event

from .base import Egress, Emulator, Handler, load_json, read_file


class Copilot(Emulator):
    host = "copilot"
    default_timeout = 30.0

    def __init__(self, *args: Any, success_only: bool = True, **kwargs: Any):
        super().__init__(*args, **kwargs)
        self.success_only = success_only

    def config_files(self) -> list[Path]:
        found: list[Path] = []
        for directory in (self.sandbox.home / ".copilot" / "hooks", self.sandbox.project / ".github" / "hooks"):
            if directory.is_dir():
                found += sorted(p for p in directory.glob("*.json") if p.is_file())
        return found

    def handlers(self, event: Event) -> list[Handler]:
        name = event.variant.host_event
        powershell = sys.platform == "win32"
        found: list[Handler] = []
        for path in self.config_files():
            config = load_json(path, self.sandbox.root)
            if not config or config.get("version") != 1 or not isinstance(config.get("hooks"), dict):
                continue
            for entry in config["hooks"].get(name, []) or []:
                if not isinstance(entry, dict):
                    continue
                command = entry.get("powershell" if powershell else "bash")
                if not isinstance(command, str):
                    continue
                cwd = self.sandbox.project / str(entry.get("cwd", "."))
                env = {str(k): str(v) for k, v in (entry.get("env") or {}).items()}
                found.append(
                    Handler(
                        command=command,
                        timeout=float(entry.get("timeoutSec", self.default_timeout)),
                        source=path,
                        entry=entry,
                        cwd=cwd,
                        env=env,
                        shell="powershell" if powershell else "bash",
                    )
                )
        return found

    def fire(self, event: Event) -> Egress:
        name = event.variant.host_event
        cloud = event.variant.copilot_format == "cloud"
        payload = event.payload
        egress = Egress(self.host, event.variant.event_key)
        egress.runs = self.run_all(event)
        if name == "userPromptTransformed":
            prompt = str(payload.get("transformedPrompt", ""))
            for run in egress.runs:
                if run.failed or run.result.returncode != 0:
                    egress.notes.append("hook failed; the prompt goes as it was")
                    continue
                answer, _ = run.json()
                modified = answer.get("modifiedTransformedPrompt") if answer else None
                if isinstance(modified, str) and modified:
                    prompt, egress.replaced = modified, True
            egress.to_model = [prompt]
            return egress
        args: Any = payload.get("tool_input") if cloud else payload.get("toolArgs")
        if isinstance(args, str):
            try:
                args = json.loads(args)
            except json.JSONDecodeError:
                pass
        result = payload.get("tool_result") if cloud else payload.get("toolResult")
        text_key = "text_result_for_llm" if cloud else "textResultForLlm"
        output: Any = result.get(text_key) if isinstance(result, dict) else None
        for run in egress.runs:
            if name == "preToolUse":
                if run.result.timed_out:
                    egress.notes.append("hook timed out; the call goes through")
                    continue
                if run.result.spawn_error is not None or run.result.returncode != 0:
                    egress.blocked = True
                    egress.notes.append("hook crashed or exited non-zero; denied")
                    stderr = run.result.stderr.decode("utf-8", errors="replace")
                    if stderr:
                        egress.to_model.append(stderr)
                    continue
                answer, _ = run.json()
                if answer is None:
                    egress.notes.append("stdout not a JSON object; ignored")
                    continue
                decision = answer.get("permissionDecision")
                if decision == "deny" or (decision == "ask" and cloud):
                    egress.blocked = True
                    reason = answer.get("permissionDecisionReason")
                    if isinstance(reason, str) and reason:
                        egress.to_model.append(reason)
                        egress.notices.append(reason)
                elif "modifiedArgs" in answer:
                    args = answer["modifiedArgs"]
            elif name == "postToolUse":
                if run.failed or run.result.returncode != 0:
                    egress.notes.append("hook failed; the result stands")
                    continue
                answer, _ = run.json()
                context = answer.get("additionalContext") if answer else None
                if isinstance(context, str) and context:
                    egress.to_model.append(context)
                    egress.notices.append(context)
                modified = answer.get("modifiedResult") if answer else None
                if isinstance(modified, dict) and isinstance(modified.get("textResultForLlm"), str):
                    if modified.get("resultType") == "success" or not self.success_only:
                        output = modified["textResultForLlm"]
                        egress.replaced = True
                    else:
                        egress.notes.append("modifiedResult without resultType success; ignored (success_only)")
                elif answer:
                    egress.notes.append("no modifiedResult; the result stands")
        if name == "preToolUse" and not egress.blocked:
            egress.executed = args
            if payload.get("toolName", payload.get("tool_name")) in ("view", "Read") and isinstance(args, dict):
                egress.ran_output = read_file(args.get("path"), self.sandbox.root)
        if name == "postToolUse":
            egress.output = output
        return egress


def reference_config(command_for: dict[str, str], *, timeout: int = 30) -> dict[str, Any]:
    hooks = {
        event: [{"type": "command", "bash": command, "powershell": command, "timeoutSec": timeout}]
        for event, command in command_for.items()
    }
    return {"version": 1, "hooks": hooks}


EVENTS = ("userPromptTransformed", "preToolUse", "postToolUse")
