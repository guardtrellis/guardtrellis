"""The hook's JSON codec (``hooks._json``), called directly: numbers kept as written, only
standard JSON read, depth counted outside strings and refused past MAX_DEPTH, and strict,
compact, ASCII output that refuses anything it cannot write exactly."""

from __future__ import annotations

import pytest

from guardtrellis.hooks import _json
from guardtrellis.hooks._json import MAX_DEPTH, JSONError, JSONTooDeep, Number


def test_numbers_are_kept_as_written():
    value = _json.loads('{"a": 12345678901234567890123, "b": 1e999, "c": -0.50, "d": [0]}')
    assert value == {
        "a": Number("12345678901234567890123"),
        "b": Number("1e999"),
        "c": Number("-0.50"),
        "d": [Number("0")],
    }
    assert str(Number("1e999")) == "1e999"


@pytest.mark.parametrize("text", ["NaN", "[Infinity]", '{"a": -Infinity}', "{", "[1,]", "", "'x'"])
def test_anything_but_standard_json_is_refused(text):
    # The error carries no event text: only what kind of refusal it is.
    with pytest.raises(JSONError, match="^(invalid JSON|non-standard constant)$"):
        _json.loads(text)


@pytest.mark.parametrize(
    ("text", "depth"),
    [
        ("1", 0),
        ("[]", 1),
        ('{"a": [1, {"b": []}]}', 4),
        ('["[[[[", "}}}"]', 1),  # brackets inside strings do not count
        ('["\\"[[[", 1]', 1),  # nor after an escaped quote
        ('["\\\\", [[]]]', 3),  # an escaped backslash closes nothing
        ("[[", 2),  # unclosed: counted as written
    ],
)
def test_text_depth_counts_brackets_outside_strings(text, depth):
    assert _json.text_depth(text) == depth


def test_depth_is_counted_without_recursion_and_stops_past_the_limit():
    assert _json.depth(1) == 0
    assert _json.depth([]) == 1
    assert _json.depth({"a": [1, {"b": []}]}) == 4
    nested: list = []
    for _ in range(50):
        nested = [nested]
    assert _json.depth(nested) == 51
    assert _json.depth(nested, limit=10) == 11


def test_the_depth_limit_is_inclusive():
    _json.loads("[" * MAX_DEPTH + "]" * MAX_DEPTH)
    with pytest.raises(JSONTooDeep, match="^nested too deeply$"):
        _json.loads("[" * (MAX_DEPTH + 1) + "]" * (MAX_DEPTH + 1))
    with pytest.raises(JSONTooDeep):  # refused before parsing, valid or not
        _json.loads("[" * (MAX_DEPTH + 1))


def test_output_is_strict_compact_ascii_json():
    value = {
        "s": 'é\n"',
        "n": None,
        "t": True,
        "f": False,
        "i": 12,
        "x": 1.5,
        "big": Number("1e999"),
        "l": [1, "a"],
        "u": ("t",),
        "e": {},
    }
    assert _json.dumps(value) == (
        '{"s":"\\u00e9\\n\\"","n":null,"t":true,"f":false,"i":12,"x":1.5,"big":1e999,'
        '"l":[1,"a"],"u":["t"],"e":{}}'
    )
    assert _json.dumps([]) == "[]" and _json.dumps("x") == '"x"'


def test_int_and_float_subclasses_are_written_as_numbers():
    class Flag(int):
        def __repr__(self) -> str:  # pragma: no cover - never used
            return "Flag"

    class Ratio(float):
        def __repr__(self) -> str:  # pragma: no cover - never used
            return "Ratio"

    assert _json.dumps([Flag(3), Ratio(0.25)]) == "[3,0.25]"


@pytest.mark.parametrize(
    ("value", "reason"),
    [
        (float("nan"), "non-finite number"),
        (float("inf"), "non-finite number"),
        ([float("-inf")], "non-finite number"),
        ({1: "x"}, "non-string key"),
        ({"a": object()}, "not JSON"),
        (Number("01"), "not a JSON number"),
        (Number("1.e5"), "not a JSON number"),
        (Number("NaN"), "not a JSON number"),
        (b"bytes", "not JSON"),
        ({"x"}, "not JSON"),
    ],
)
def test_anything_it_cannot_write_exactly_raises(value, reason):
    with pytest.raises(ValueError, match=f"^{reason}$"):
        _json.dumps(value)


def test_output_deeper_than_the_input_limit_allows_raises():
    nested: list = []
    for _ in range(MAX_DEPTH + 16):
        nested = [nested]
    _json.dumps(nested)  # the limit's margin
    with pytest.raises(ValueError):
        _json.dumps([nested])


def test_the_output_depth_limit_counts_objects_too():
    nested: dict = {}
    for _ in range(MAX_DEPTH + 16):
        nested = {"k": nested}
    _json.dumps(nested)
    with pytest.raises(ValueError, match="^nested too deeply$"):
        _json.dumps({"k": nested})
