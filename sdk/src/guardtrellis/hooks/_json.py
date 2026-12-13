"""JSON in and out of the hook, so that no content can stop a decision.

- **In:** numbers are kept as their text (``Number``): a 5,000-digit integer cannot hit
  Python's digit limit, and ``1e999`` never becomes ``inf``. ``NaN`` and ``Infinity``
  tokens are not JSON and are refused.
- **Depth:** at most ``MAX_DEPTH`` levels of objects and arrays, the outermost value
  counting as one. The text's brackets outside strings are counted first, without
  recursion, and anything deeper is refused (``JSONTooDeep``) before the parser sees it,
  so the answer does not depend on the Python version, the platform or the stack in use.
  Up to the limit every event parses and every walk over it (the parser, the hook's
  redaction and the answer's encoder recurse once per level) stays far inside the
  recursion limits of Python 3.11 to 3.14, Windows' smaller C stack and 3.12's C
  recursion limit (1,500) included. The hook reports a deeper event as the scan error
  ``event_too_deep``; JSON text inside a string is only text, and is scanned as such.
- **Out:** strict JSON only, ASCII, compact: a ``Number`` is written exactly as it came, a
  float must be finite, and anything else unexpected raises, so the caller can send its
  fail-closed placeholder instead.

A refusal raises ``JSONError``; the caller treats it as an event it cannot read.
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass
from itertools import accumulate
from typing import Any

__all__ = ["MAX_DEPTH", "JSONError", "JSONTooDeep", "Number", "depth", "dumps", "loads"]

# The one limit on nesting (int fix 3, D); docs/spec/hook-cli.md names it.
MAX_DEPTH = 200
_NUMBER = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?\Z")
_encode_string = json.encoder.encode_basestring_ascii


class JSONError(ValueError):
    """Not JSON GuardTrellis will act on. Carries no event text."""


class JSONTooDeep(JSONError):
    """Nested deeper than MAX_DEPTH. Carries no event text."""


# A JSON string, escapes included; one left open runs to the end of the text. The
# quantifiers are possessive (Python 3.11+): nothing is kept for backtracking, so memory
# does not grow with the number of escapes (a million escaped characters took 200 MB).
_STRING = re.compile(r'"[^"\\]*+(?:\\.[^"\\]*+)*+"?', re.DOTALL)
_NOT_BRACKET = re.compile(r"[^\[\]{}]+")
_STEP = {"[": 1, "{": 1, "]": -1, "}": -1}


def text_depth(text: str) -> int:
    """How deep the brackets of JSON ``text`` nest outside strings: what ``depth`` gives
    for the parsed value when the text is valid. Regular expressions and running sums, no
    recursion, so it is the same on every Python, platform and stack."""
    brackets = _NOT_BRACKET.sub("", _STRING.sub("", text))
    return max(accumulate(map(_STEP.__getitem__, brackets)), default=0)


@dataclass(frozen=True)
class Number:
    """A JSON number, kept as the text it was written with."""

    text: str

    def __str__(self) -> str:
        return self.text


def _reject(_: str) -> Any:
    raise JSONError("non-standard constant")


def depth(value: Any, limit: int = MAX_DEPTH) -> int:
    """The nesting depth of ``value``, counted without recursion; stops past ``limit``."""
    deepest = 0
    stack: list[tuple[Any, int]] = [(value, 1)]
    while stack:
        item, level = stack.pop()
        if isinstance(item, dict | list):
            deepest = max(deepest, level)
            if deepest > limit:
                return deepest
            children = item.values() if isinstance(item, dict) else item
            stack.extend((child, level + 1) for child in children)
    return deepest


def loads(text: str) -> Any:
    """Parse ``text``: numbers kept as text, standard JSON only, at most MAX_DEPTH deep.
    ``JSONTooDeep`` for deeper text, valid or not, before it is parsed; ``JSONError`` for
    anything else that is not JSON."""
    if text_depth(text) > MAX_DEPTH:
        raise JSONTooDeep("nested too deeply")
    try:
        value = json.loads(text, parse_int=Number, parse_float=Number, parse_constant=_reject)
    except (ValueError, RecursionError, MemoryError):
        raise JSONError("invalid JSON") from None
    if depth(value) > MAX_DEPTH:  # Not reached: text_depth counts the same levels.
        raise JSONTooDeep("nested too deeply")
    return value


def _encode(value: Any, parts: list[str], level: int) -> None:
    if level > MAX_DEPTH + 16:
        raise ValueError("nested too deeply")
    if isinstance(value, str):
        parts.append(_encode_string(value))
    elif value is None:
        parts.append("null")
    elif value is True:
        parts.append("true")
    elif value is False:
        parts.append("false")
    elif isinstance(value, Number):
        if not _NUMBER.match(value.text):
            raise ValueError("not a JSON number")
        parts.append(value.text)
    elif isinstance(value, int):
        parts.append(int.__repr__(value))
    elif isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("non-finite number")
        parts.append(float.__repr__(value))
    elif isinstance(value, dict):
        parts.append("{")
        for index, (key, item) in enumerate(value.items()):
            if not isinstance(key, str):
                raise ValueError("non-string key")
            if index:
                parts.append(",")
            parts.append(_encode_string(key))
            parts.append(":")
            _encode(item, parts, level + 1)
        parts.append("}")
    elif isinstance(value, list | tuple):
        parts.append("[")
        for index, item in enumerate(value):
            if index:
                parts.append(",")
            _encode(item, parts, level + 1)
        parts.append("]")
    else:
        raise ValueError("not JSON")


def dumps(value: Any) -> str:
    """Strict, compact, ASCII JSON for ``value``. ValueError when it cannot be."""
    parts: list[str] = []
    _encode(value, parts, 0)
    return "".join(parts)
