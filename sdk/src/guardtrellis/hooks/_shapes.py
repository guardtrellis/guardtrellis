"""Replacement tool output in the original output's shape.

Claude Code checks ``updatedToolOutput`` against a built-in tool's output schema and shows
the original when it does not match (docs/spec/decision-table.md), so a block that replaces
the output must keep every key and JSON type. ``blocked`` does that for any shape: the
first text field gets the notice, other strings are emptied, lists of strings are emptied,
and booleans, nulls, small numbers and short enum-like values (``type``, ``mode``...) are kept;
numbers of seven or more digits become 0, and keys that could hold a finding are dropped.
``sdk/tests/test_hooks_shapes.py`` holds a golden per built-in tool's shape.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from typing import Any

from ._json import Number

# Keys whose values are a schema's enum (Read's "type": "text", Grep's "mode"...).
_ENUM_KEYS = frozenset({"type", "mode", "resultType", "result_type", "kind", "codeText", "status"})
_ENUM_VALUE = re.compile(r"[A-Za-z][A-Za-z_-]{0,31}")


def enum_like(value: object) -> bool:
    """A short value made of letters, "_" and "-", as a schema's enum values are."""
    return isinstance(value, str) and _ENUM_VALUE.fullmatch(value) is not None


_LARGE = 1_000_000
# Keys a replacement echoes without a scan: those of Claude Code's built-in tool outputs
# (the goldens) and of MCP content blocks. Any other key is kept only once scanned clean.
KNOWN_KEYS = frozenset(
    {
        "type", "file", "filePath", "content", "numLines", "startLine", "totalLines",
        "base64", "originalSize", "mode", "numFiles", "filenames", "numMatches", "stdout",
        "stderr", "interrupted", "isImage", "returnCodeInterpretation", "noOutputExpected",
        "bytes", "code", "codeText", "result", "durationMs", "url", "truncated",
        "oldString", "newString", "originalFile", "structuredPatch", "oldStart",
        "oldLines", "newStart", "newLines", "lines", "userModified", "replaceAll", "text",
        "structuredContent", "isError", "data", "mimeType", "source", "media_type",
        "resource", "uri", "annotations", "appliedLimit", "query", "results", "title",
    }
)  # fmt: skip
# Where a tool's text goes, in order of preference; otherwise the first string leaf.
_TEXT_KEYS = (
    "content",
    "stdout",
    "result",
    "text",
    "output",
    "textResultForLlm",
    "text_result_for_llm",
)


Keep = Callable[[str], bool]


def _first_text_path(value: Any, keep: Keep) -> tuple[Any, ...] | None:
    """Where the notice goes: the first string under a text key, else the first string,
    among the keys that are kept."""
    fallback: tuple[Any, ...] | None = None
    stack: list[tuple[tuple[Any, ...], str | None, Any]] = [((), None, value)]
    while stack:
        path, key, item = stack.pop()
        if isinstance(item, str):
            if key in _TEXT_KEYS:
                return path
            if fallback is None and not (key in _ENUM_KEYS and _ENUM_VALUE.fullmatch(item)):
                fallback = path
        elif isinstance(item, Mapping):
            stack.extend(
                reversed([((*path, k), str(k), v) for k, v in item.items() if keep(str(k))])
            )
        elif isinstance(item, list):
            stack.extend(reversed([((*path, i), None, v) for i, v in enumerate(item)]))
    return fallback


def _blank(
    value: Any, key: str | None, path: tuple[Any, ...], target: Any, text: str, keep: Keep
) -> Any:
    if isinstance(value, str):
        if path == target:
            return text
        if key in _ENUM_KEYS and _ENUM_VALUE.fullmatch(value):
            return value
        return ""
    if isinstance(value, Mapping):
        return {
            k: _blank(v, str(k), (*path, k), target, text, keep)
            for k, v in value.items()
            if keep(str(k))
        }
    if isinstance(value, list):
        kept = [
            _blank(item, None, (*path, index), target, text, keep)
            for index, item in enumerate(value)
            if not isinstance(item, str) or (*path, index) == target
        ]
        return kept
    if isinstance(value, int) and not isinstance(value, bool) and abs(value) >= _LARGE:
        # Long numbers can be card or phone numbers; counts and line numbers stay.
        return 0
    if isinstance(value, Number):
        mantissa = re.split("[eE]", value.text)[0]
        if sum(char.isdigit() for char in mantissa) >= len(str(_LARGE)):
            return 0
    return value


def safe_key(key: str) -> bool:
    return key in KNOWN_KEYS


def blocked(value: Any, tool_name: str | None, text: str, *, keep: Keep | None = None) -> Any:
    """``value`` with every string withheld and ``text`` (the notice) where the tool's text
    was. A scalar becomes the notice; a container without strings keeps its shape. Keys
    are kept when ``keep`` says so (by default only ``KNOWN_KEYS``); any other key was not
    scanned and is dropped, so nothing unscanned is echoed."""
    if not isinstance(value, Mapping | list):
        return text
    keep = keep or safe_key
    return _blank(value, None, (), _first_text_path(value, keep), text, keep)


# Claude Code built-in tools' output shapes (golden: sdk/tests/hooks/fixtures), for a
# placeholder when the event could not be read and its own output is not at hand.
_TEMPLATES: dict[str, Any] = {
    "Read": {
        "type": "text",
        "file": {"filePath": "", "content": "", "numLines": 1, "startLine": 1, "totalLines": 1},
    },
    "Bash": {"stdout": "", "stderr": "", "interrupted": False, "isImage": False},
    "Grep": {"mode": "content", "numFiles": 0, "filenames": [], "content": "", "numLines": 0},
    "Glob": {"filenames": [], "durationMs": 0, "numFiles": 0, "truncated": False},
    "WebFetch": {
        "bytes": 0,
        "code": 200,
        "codeText": "OK",
        "result": "",
        "durationMs": 0,
        "url": "",
    },
    "Edit": {
        "filePath": "",
        "oldString": "",
        "newString": "",
        "originalFile": "",
        "structuredPatch": [],
        "userModified": False,
        "replaceAll": False,
    },
    "Write": {
        "type": "update",
        "filePath": "",
        "content": "",
        "structuredPatch": [],
        "originalFile": "",
    },
}


def placeholder(tool_name: str | None, text: str) -> Any:
    """A replacement carrying ``text`` in a built-in tool's shape, or ``text`` itself
    (accepted for MCP output) when the tool is not a known built-in."""
    template = _TEMPLATES.get(tool_name or "")
    if template is None:
        return text
    return blocked(template, tool_name, text)
