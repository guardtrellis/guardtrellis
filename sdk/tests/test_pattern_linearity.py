"""Every detector pattern takes time linear in its input (detection boost review 1, B1).

Python's re holds the GIL for a whole call, so the hook's deadline cannot interrupt a
pattern that backtracks: a few tens of kilobytes that make one call quadratic stall the
hook past the host's timeout, and on Copilot a timeout lets the call through. Each compiled
pattern of the detector modules runs over adversarial texts of 6,250, 25,000 and 100,000
characters; four times the text may cost at most GROWTH times as long (linear is 4,
quadratic 16), and no call more than CEILING_S.
"""

from __future__ import annotations

import importlib
import re
import time
from typing import Any

import pytest

from guardtrellis import _secret_formats as formats
from guardtrellis.detectors.lazy import LazyPattern

SIZES = (6_250, 25_000, 100_000)
FLOOR_S = 0.03  # under this on the largest text, a pattern passes untimed
GROWTH = 8.0
CEILING_S = 1.0  # one call on 100,000 characters (a hook window)
MODULES = (
    "guardtrellis.detectors.secrets",
    "guardtrellis.detectors.pii",
    "guardtrellis.detectors.allowlist",
    "guardtrellis._secret_formats",
    "guardtrellis._connection_strings",
    "guardtrellis._stripe_keys",
    "guardtrellis.scanners",
    "guardtrellis.engine",
)
# Repeated units, among them a keyword with no value (TOKEN=), and the two other shapes
# that made the boost's first patterns quadratic: a literal then a long run of spaces, and
# a Cyrillic letter then a long ASCII word.
UNITS = (
    " |a|A|7|_|-|\"|'|{|<a|aB3|a.|AB27|QUJD==|%25|&lowbar;|\\u00|а|аaο0_|TOKEN=|password="
    "|bearer |postgresql://u:|ghp_|-----BEGIN PRIVATE KEY-----\n|AAAA\n|\\r\\n|+1 202 |mobile 9876 "
).split("|")
INPUTS = {unit: (lambda n, unit=unit: (unit * n)[:n]) for unit in UNITS} | {
    "literal then spaces": lambda n: '"a"' + " " * (n - 4) + "x",
    "cyrillic then letters": lambda n: "а " + "a" * (n - 2),
}


def _patterns() -> dict[str, re.Pattern[Any]]:
    found: dict[int, tuple[str, re.Pattern[Any]]] = {}

    def walk(name: str, value: Any) -> None:
        if isinstance(value, LazyPattern):
            value = value.compiled
        if isinstance(value, re.Pattern):
            found.setdefault(id(value), (name, value))
        elif isinstance(value, dict):
            for key, item in value.items():
                walk(f"{name}[{key!r}]", item)
        elif isinstance(value, tuple):
            for index, item in enumerate(value):
                walk(f"{name}[{index}]", item)

    for module_name in MODULES:
        for attribute, value in vars(importlib.import_module(module_name)).items():
            walk(f"{module_name.rsplit('.', 1)[-1]}.{attribute}", value)
    # Built at run time.
    walk("_special_for", formats._special_for(frozenset(chr(0x100 + i) for i in range(300))))
    walk("_confusable", formats._confusable())
    walk("_word_run", formats._word_run())
    return dict(found.values())


def _time(pattern: re.Pattern[Any], text: str, runs: int) -> float:
    data = text.encode("utf-8") if isinstance(pattern.pattern, bytes) else text
    best = float("inf")
    for _ in range(runs):
        started = time.perf_counter()
        for _ in pattern.finditer(data):
            pass
        best = min(best, time.perf_counter() - started)
    return best


def _slow(pattern: re.Pattern[Any], make: Any) -> str | None:
    """Why ``pattern`` is too slow on the texts ``make`` builds, or None."""
    times: list[float] = []
    for size in SIZES:
        times.append(_time(pattern, make(size), 1))
        if times[-1] > CEILING_S:
            return f"{times[-1]:.1f} s at {size:,} characters"
    if times[-1] > FLOOR_S and times[-1] > GROWTH * times[-2]:
        # Confirm, best of 5 each: a preempted run on a busy machine is not quadratic.
        before, last = (_time(pattern, make(size), 5) for size in SIZES[1:])
        if last > FLOOR_S and last > GROWTH * before:
            return f"{before * 1000:.0f} ms, then {last * 1000:.0f} ms at four times the size"
    return None


PATTERNS = _patterns()


@pytest.mark.parametrize("name", sorted(PATTERNS))
def test_pattern_is_linear(name):
    pattern = PATTERNS[name]
    slow = {kind: _slow(pattern, make) for kind, make in INPUTS.items()}
    assert {kind: why for kind, why in slow.items() if why} == {}


def test_the_guard_flags_a_quadratic_pattern():
    # Round 1's LITERAL_CHAIN: its separator splits a run of spaces in quadratic ways.
    literal = r"(?:\"[^\"\\\n]{0,512}\"|'[^'\\\n]{0,512}')"
    chain = re.compile(
        literal + r"(?:[ \t]*\+?[ \t]*(?:\\?\r?\n[ \t]*\+?[ \t]*)?" + literal + "){1,31}"
    )
    assert _slow(chain, INPUTS["literal then spaces"]) is not None
