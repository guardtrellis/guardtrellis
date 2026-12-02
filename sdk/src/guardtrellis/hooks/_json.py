"""JSON in and out of the hook, so that no content can stop a decision.

- **In:** numbers are kept as their text (``Number``): a 5,000-digit integer cannot hit
  Python's digit limit, and ``1e999`` never becomes ``inf``. ``NaN`` and ``Infinity``
  tokens are not JSON and are refused. Nesting deeper than ``MAX_DEPTH`` is refused, so
  every walk over an event stays far inside the recursion limit.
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
from typing import Any

__all__ = ["MAX_DEPTH", "JSONError", "Number", "depth", "dumps", "loads"]

MAX_DEPTH = 200
_NUMBER = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?\Z")
_encode_string = json.encoder.encode_basestring_ascii


class JSONError(ValueError):
    """Not JSON GuardTrellis will act on. Carries no event text."""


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
    """Parse ``text``: numbers kept as text, standard JSON only, at most MAX_DEPTH deep."""
    try:
        value = json.loads(text, parse_int=Number, parse_float=Number, parse_constant=_reject)
    except (ValueError, RecursionError, MemoryError):
        raise JSONError("invalid JSON") from None
    if depth(value) > MAX_DEPTH:
        raise JSONError("nested too deeply")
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
