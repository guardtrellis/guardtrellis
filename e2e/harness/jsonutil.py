"""JSON as a host reads it: numbers too big for an exact integer (a 5000-digit integer,
``1e999``) become floats, as in JavaScript, instead of failing; nesting is limited only by a generous
recursion limit. Invalid JSON still raises ``ValueError``."""

from __future__ import annotations

import json
import sys
from typing import Any

MAX_DEPTH_LIMIT = 10_000
MAX_INT_DIGITS = 4000  # below Python's int-from-string limit


def _number(text: str) -> int | float:
    return int(text) if len(text) <= MAX_INT_DIGITS else float(text)


def loads(text: str | bytes) -> Any:
    if isinstance(text, bytes):
        text = text.decode("utf-8")
    limit = sys.getrecursionlimit()
    try:
        sys.setrecursionlimit(max(limit, MAX_DEPTH_LIMIT))
        return json.loads(text, parse_int=_number)
    except RecursionError:
        raise ValueError("nested too deeply") from None
    finally:
        sys.setrecursionlimit(limit)
