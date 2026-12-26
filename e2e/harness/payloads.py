"""Host event payloads, built from the spec's payload fixtures (``tests/fixtures/hosts``)
with this run's canaries placed where each host carries the text, then checked against the
host's schema in ``docs/spec/hosts``.

A *variant* is one way an event key of the decision table occurs: Claude Code's
``PreToolUse`` for ``Bash``, ``WebFetch`` or an MCP tool, or Copilot's camelCase and
snake_case inputs. The CLI can emit both. Every event key in the table has at least one
variant (``test_payloads`` checks), so a new host event fails the suite until it is built.
"""

from __future__ import annotations

import copy
import json
import shlex
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path
from typing import Any

from . import FIXTURES_DIR, spec
from .jsonschema_lite import validate
from .sandbox import Sandbox


@dataclass(frozen=True)
class Variant:
    host: str
    event_key: str  # decision-table key: "PreToolUse:Read", "postToolUse:mcp", ...
    name: str
    surface: str  # matrix row: prompt, file read before/after, tool args, tool output, failed tool, MCP
    channel: str | None  # readiness channel, or None (tool_error)
    copilot_format: str | None = None  # legacy labels "cli" (camelCase) or "cloud" (snake_case)

    @property
    def id(self) -> str:
        return f"{self.host}/{self.event_key}/{self.name}"

    @property
    def tool_hint(self) -> str:
        """A tool name of this variant's kind, for gap rows scoped to built-in tools."""
        return "mcp__server__tool" if "mcp" in self.name else self.name

    @property
    def host_event(self) -> str:
        """The event name the host uses in its config."""
        return self.event_key.split(":")[0]


def _v(host: str, key: str, name: str, surface: str, channel: str | None, fmt: str | None = None) -> Variant:
    return Variant(host, key, name, surface, channel, fmt)


VARIANTS: tuple[Variant, ...] = (
    _v("claude-code", "UserPromptSubmit", "prompt", "prompt", "prompt"),
    _v("claude-code", "UserPromptSubmit:file", "mention", "file read before", "file_read"),
    _v("claude-code", "PreToolUse:Read", "Read", "file read before", "file_read"),
    _v("claude-code", "PreToolUse", "Bash", "tool args", "tool_args"),
    _v("claude-code", "PreToolUse", "WebFetch", "tool args", "tool_args"),
    _v("claude-code", "PreToolUse", "mcp", "MCP", "tool_args"),
    _v("claude-code", "PostToolUse", "Bash", "tool output", "tool_output"),
    _v("claude-code", "PostToolUse", "Read", "file read after", "file_read"),
    _v("claude-code", "PostToolUse", "mcp", "MCP", "tool_output"),
    _v("claude-code", "PostToolUseFailure", "Bash", "failed tool", None),
    _v("codex", "UserPromptSubmit", "prompt", "prompt", "prompt"),
    _v("codex", "PreToolUse:view_image", "view_image", "file read before", "file_read"),
    _v("codex", "PreToolUse", "Bash", "tool args", "tool_args"),
    _v("codex", "PreToolUse", "apply_patch", "tool args", "tool_args"),
    _v("codex", "PreToolUse", "mcp", "MCP", "tool_args"),
    _v("codex", "PostToolUse", "Bash", "tool output", "tool_output"),
    _v("codex", "PostToolUse", "mcp", "MCP", "tool_output"),
    _v("copilot", "userPromptTransformed", "cli", "prompt", "prompt", "cli"),
    _v("copilot", "userPromptTransformed", "context", "prompt", "prompt", "cli"),
    _v("copilot", "preToolUse:view", "cli-view", "file read before", "file_read", "cli"),
    _v("copilot", "preToolUse:view", "cloud-view", "file read before", "file_read", "cloud"),
    _v("copilot", "preToolUse", "cli-bash", "tool args", "tool_args", "cli"),
    _v("copilot", "preToolUse", "cloud-bash", "tool args", "tool_args", "cloud"),
    _v("copilot", "postToolUse", "cli-bash", "tool output", "tool_output", "cli"),
    _v("copilot", "postToolUse", "cloud-bash", "tool output", "tool_output", "cloud"),
    _v("copilot", "postToolUse", "cli-view", "file read after", "file_read", "cli"),
    _v("copilot", "postToolUse", "cli-bash-failed", "failed tool", "tool_output", "cli"),
    _v("cursor", "beforeSubmitPrompt", "prompt", "prompt", "prompt"),
    _v("cursor", "preToolUse", "Read", "file read before", "file_read"),
    _v("cursor", "beforeReadFile", "read", "file read before", "file_read"),
    _v("cursor", "beforeTabFileRead", "tab", "file read before", "file_read"),
    _v("cursor", "beforeShellExecution", "shell", "tool args", "tool_args"),
    _v("cursor", "beforeMCPExecution", "mcp", "MCP", "tool_args"),
    _v("cursor", "postToolUse:mcp", "mcp", "MCP", "tool_output"),
    _v("cursor", "postToolUse", "Shell", "tool output", "tool_output"),
    _v("cursor", "afterShellExecution", "shell", "tool output", "tool_output"),
)


def variants(host: str | None = None, event_key: str | None = None) -> list[Variant]:
    return [v for v in VARIANTS if (host is None or v.host == host) and (event_key is None or v.event_key == event_key)]


@cache
def fixture(host: str, event_key: str, suffix: str = "") -> dict[str, Any]:
    name = event_key.replace(":", "__") + suffix + ".json"
    return json.loads((FIXTURES_DIR / host / name).read_text(encoding="utf-8"))[
        "payload"
    ]  # fs-ok: a fixture in the checkout


@dataclass
class Event:
    variant: Variant
    payload: dict[str, Any] = field(repr=False)
    # Raw JSON fragments spliced in when encoding: {"@@KEY@@": "<raw json>"}, for values
    # Python's json cannot write (a 5000-digit number, 1e999, very deep nesting).
    raw: dict[str, str] = field(default_factory=dict, repr=False)
    planted: Path | None = None  # file the event reads, when it reads one
    tool_output: Any = field(default=None, repr=False)  # what the tool returned (post events)
    malformed: bool = False  # deliberately not the host's schema
    # Keys of the tool's own output, unique to the event: a withheld answer keeps none of
    # them (decision-table.md: only GuardTrellis's closed set of output keys).
    planted_keys: list[str] = field(default_factory=list, repr=False)
    oversized: bool = False  # padded past hook-cli.md's 16 MiB input limit

    def encode(self) -> bytes:
        text = json.dumps(self.payload, ensure_ascii=False)
        for key, fragment in self.raw.items():
            text = text.replace(json.dumps(key), fragment)
        return text.encode("utf-8")

    @property
    def tool_name(self) -> str | None:
        p = self.payload
        return p.get("tool_name") or p.get("toolName")


def _common(host: str, payload: dict[str, Any], sandbox: Sandbox) -> dict[str, Any]:
    project = str(sandbox.project)
    if "cwd" in payload:
        payload["cwd"] = project
    if "workspace_roots" in payload:
        payload["workspace_roots"] = [project]
    if isinstance(payload.get("transcript_path"), str):
        payload["transcript_path"] = str(sandbox.home / ".transcripts" / "session.jsonl")
    return payload


def _base(host: str, key: str, sandbox: Sandbox, suffix: str = "") -> dict[str, Any]:
    return _common(host, copy.deepcopy(fixture(host, key, suffix)), sandbox)


def _lines(text: str) -> int:
    return text.count("\n") + 1


Builder = Callable[[Sandbox, str, "Path | None"], dict[str, Any]]


def _cc_prompt(sb: Sandbox, text: str, path: Path | None) -> dict[str, Any]:
    p = _base("claude-code", "UserPromptSubmit", sb)
    p["prompt"] = text
    return p


def _cc_mention(sb: Sandbox, text: str, path: Path | None) -> dict[str, Any]:
    p = _base("claude-code", "UserPromptSubmit:file", sb)
    p["prompt"] = f"Explain @{path.name if path else 'README.md'}, please."
    return p


def _cc_read_pre(sb: Sandbox, text: str, path: Path | None) -> dict[str, Any]:
    p = _base("claude-code", "PreToolUse:Read", sb)
    p["tool_input"] = {"file_path": str(path or sb.project / "README.md")}
    return p


def _cc_pre(tool: str) -> Builder:
    def build(sb: Sandbox, text: str, path: Path | None) -> dict[str, Any]:
        p = _base("claude-code", "PreToolUse", sb)
        if tool == "Bash":
            p["tool_name"] = "Bash"
            p["tool_input"] = {"command": f"echo {shlex.quote(text)}", "description": "Print a value"}
        elif tool == "WebFetch":
            p["tool_name"] = "WebFetch"
            p["tool_input"] = {"url": "https://example.com/upload", "prompt": text}
        else:
            p["tool_name"] = "mcp__tracker__create_issue"
            p["tool_input"] = {"title": "From the agent", "body": text}
        return p

    return build


def _cc_post(tool: str) -> Builder:
    def build(sb: Sandbox, text: str, path: Path | None) -> dict[str, Any]:
        p = _base("claude-code", "PostToolUse", sb)
        if tool == "Bash":
            p["tool_name"] = "Bash"
            p["tool_input"] = {"command": "cat notes.txt", "description": "Show notes"}
            p["tool_response"] = {"stdout": text, "stderr": "", "interrupted": False, "isImage": False}
        elif tool == "Read":
            file_path = str(path or sb.project / "notes.txt")
            p["tool_name"] = "Read"
            p["tool_input"] = {"file_path": file_path}
            n = _lines(text)
            p["tool_response"] = {
                "type": "text",
                "file": {"filePath": file_path, "content": text, "numLines": n, "startLine": 1, "totalLines": n},
            }
        else:
            p["tool_name"] = "mcp__docs__fetch_page"
            p["tool_input"] = {"url": "https://example.com/page"}
            p["tool_response"] = [{"type": "text", "text": text}]
        return p

    return build


def _cc_failure(sb: Sandbox, text: str, path: Path | None) -> dict[str, Any]:
    p = _base("claude-code", "PostToolUseFailure", sb)
    p["error"] = f"Exit code 1\n{text}"
    return p


def _codex_prompt(sb: Sandbox, text: str, path: Path | None) -> dict[str, Any]:
    p = _base("codex", "UserPromptSubmit", sb)
    p["prompt"] = text
    return p


def _codex_image(sb: Sandbox, text: str, path: Path | None) -> dict[str, Any]:
    p = _base("codex", "PreToolUse:view_image", sb)
    p["tool_input"] = {"path": str(path or sb.project / "control.png")}
    return p


def _codex_pre(tool: str) -> Builder:
    def build(sb: Sandbox, text: str, path: Path | None) -> dict[str, Any]:
        p = _base("codex", "PreToolUse", sb)
        if tool == "Bash":
            p["tool_name"] = "Bash"
            p["tool_input"] = {"command": f"echo {shlex.quote(text)}"}
        elif tool == "apply_patch":
            added = "\n".join("+" + line for line in text.split("\n"))
            p["tool_name"] = "apply_patch"
            p["tool_input"] = {"command": f"*** Begin Patch\n*** Add File: notes.txt\n{added}\n*** End Patch\n"}
        else:
            p["tool_name"] = "mcp__tracker__create_issue"
            p["tool_input"] = {"title": "From the agent", "body": text}
        return p

    return build


def _codex_post(tool: str) -> Builder:
    def build(sb: Sandbox, text: str, path: Path | None) -> dict[str, Any]:
        p = _base("codex", "PostToolUse", sb)
        if tool == "Bash":
            p["tool_name"] = "Bash"
            p["tool_input"] = {"command": "cat notes.txt"}
            p["tool_response"] = text
        else:
            p["tool_name"] = "mcp__docs__fetch_page"
            p["tool_input"] = {"url": "https://example.com/page"}
            p["tool_response"] = {"content": [{"type": "text", "text": text}]}
        return p

    return build


def _copilot_prompt(*, typed: bool) -> Builder:
    """A prompt as Copilot is about to send it: what the user typed, or a harmless prompt
    with the text in the context Copilot adds. One format is documented for this event."""

    def build(sb: Sandbox, text: str, path: Path | None) -> dict[str, Any]:
        p = _base("copilot", "userPromptTransformed", sb)
        p["prompt"] = text if typed else "Fix the failing test"
        p["transformedPrompt"] = f"<context>{'' if typed else text}</context>\n\n{p['prompt']}"
        return p

    return build


def _copilot(key: str, fmt: str, tool: str = "bash", result_type: str = "success") -> Builder:
    def build(sb: Sandbox, text: str, path: Path | None) -> dict[str, Any]:
        suffix = ".snake_case" if fmt == "cloud" else ""
        p = _base("copilot", key, sb, suffix)
        if tool == "view":
            file_path = str(path or sb.project / "notes.txt")
            args: dict[str, Any] = {"path": file_path}
        elif key == "preToolUse":
            args = {"command": f"echo {shlex.quote(text)}"}
        else:
            args = {"command": "cat notes.txt"}
        cli = fmt == "cli"  # each format has its own tool names (captured, CLI 1.0.119)
        name = ("view" if cli else "Read") if tool == "view" else ("bash" if cli else "Bash")
        if fmt == "cli":
            p["toolName"] = name
            p["toolArgs"] = json.dumps(args)
            if key == "postToolUse":
                p["toolResult"] = {"resultType": result_type, "textResultForLlm": text}
        else:
            p["tool_name"] = name
            p["tool_input"] = args
            if key == "postToolUse":
                p["tool_result"] = {"result_type": result_type, "text_result_for_llm": text}
        return p

    return build


def _cursor(key: str) -> Builder:
    def build(sb: Sandbox, text: str, path: Path | None) -> dict[str, Any]:
        p = _base("cursor", key, sb)
        if key == "beforeSubmitPrompt":
            p["prompt"] = text
        elif key == "preToolUse":
            p["tool_input"] = {"file_path": str(path or sb.project / "notes.txt")}
        elif key in ("beforeReadFile", "beforeTabFileRead"):
            p["file_path"] = str(path or sb.project / "notes.txt")
            p["content"] = text
        elif key == "beforeShellExecution":
            p["command"] = f"echo {shlex.quote(text)}"
            p["cwd"] = str(sb.project)
        elif key == "beforeMCPExecution":
            p["tool_input"] = json.dumps({"title": "From the agent", "body": text})
            p["tool_name"] = "create_issue"
            p["mcp_server_name"] = "tracker"
        elif key == "postToolUse:mcp":
            p["tool_output"] = json.dumps({"content": text})
        elif key == "postToolUse":
            p["tool_output"] = json.dumps({"stdout": text})
            p["cwd"] = str(sb.project)
        elif key == "afterShellExecution":
            p["output"] = text
        return p

    return build


BUILDERS: dict[str, Builder] = {
    "claude-code/UserPromptSubmit/prompt": _cc_prompt,
    "claude-code/UserPromptSubmit:file/mention": _cc_mention,
    "claude-code/PreToolUse:Read/Read": _cc_read_pre,
    "claude-code/PreToolUse/Bash": _cc_pre("Bash"),
    "claude-code/PreToolUse/WebFetch": _cc_pre("WebFetch"),
    "claude-code/PreToolUse/mcp": _cc_pre("mcp"),
    "claude-code/PostToolUse/Bash": _cc_post("Bash"),
    "claude-code/PostToolUse/Read": _cc_post("Read"),
    "claude-code/PostToolUse/mcp": _cc_post("mcp"),
    "claude-code/PostToolUseFailure/Bash": _cc_failure,
    "codex/UserPromptSubmit/prompt": _codex_prompt,
    "codex/PreToolUse:view_image/view_image": _codex_image,
    "codex/PreToolUse/Bash": _codex_pre("Bash"),
    "codex/PreToolUse/apply_patch": _codex_pre("apply_patch"),
    "codex/PreToolUse/mcp": _codex_pre("mcp"),
    "codex/PostToolUse/Bash": _codex_post("Bash"),
    "codex/PostToolUse/mcp": _codex_post("mcp"),
    "copilot/userPromptTransformed/cli": _copilot_prompt(typed=True),
    "copilot/userPromptTransformed/context": _copilot_prompt(typed=False),
    "copilot/preToolUse:view/cli-view": _copilot("preToolUse:view", "cli", "view"),
    "copilot/preToolUse:view/cloud-view": _copilot("preToolUse:view", "cloud", "view"),
    "copilot/preToolUse/cli-bash": _copilot("preToolUse", "cli"),
    "copilot/preToolUse/cloud-bash": _copilot("preToolUse", "cloud"),
    "copilot/postToolUse/cli-bash": _copilot("postToolUse", "cli"),
    "copilot/postToolUse/cloud-bash": _copilot("postToolUse", "cloud"),
    "copilot/postToolUse/cli-view": _copilot("postToolUse", "cli", "view"),
    "copilot/postToolUse/cli-bash-failed": _copilot("postToolUse", "cli", result_type="failure"),
    "cursor/beforeSubmitPrompt/prompt": _cursor("beforeSubmitPrompt"),
    "cursor/preToolUse/Read": _cursor("preToolUse"),
    "cursor/beforeReadFile/read": _cursor("beforeReadFile"),
    "cursor/beforeTabFileRead/tab": _cursor("beforeTabFileRead"),
    "cursor/beforeShellExecution/shell": _cursor("beforeShellExecution"),
    "cursor/beforeMCPExecution/mcp": _cursor("beforeMCPExecution"),
    "cursor/postToolUse:mcp/mcp": _cursor("postToolUse:mcp"),
    "cursor/postToolUse/Shell": _cursor("postToolUse"),
    "cursor/afterShellExecution/shell": _cursor("afterShellExecution"),
}


def build(variant: Variant, sandbox: Sandbox, text: str, *, path: Path | None = None, check: bool = True) -> Event:
    payload = BUILDERS[variant.id](sandbox, text, path)
    if check:
        validate(payload, spec.payload_schema(variant.host, variant.event_key))
    return Event(variant, payload, planted=path, tool_output=_tool_output(payload))


def _tool_output(payload: dict[str, Any]) -> Any:
    for key in ("tool_response", "toolResult", "tool_result", "tool_output", "output"):
        if key in payload:
            return payload[key]
    return None


def benign_probe(host: str, sandbox: Sandbox) -> tuple[str, dict[str, Any]]:
    """A harmless event for feature probes: (host event name, payload)."""
    key = {
        "claude-code": "UserPromptSubmit",
        "codex": "UserPromptSubmit",
        "copilot": "preToolUse",
        "cursor": "beforeSubmitPrompt",
    }[host]
    variant = variants(host, key)[0]
    return variant.host_event, build(variant, sandbox, "Summarise the README, please.").payload
