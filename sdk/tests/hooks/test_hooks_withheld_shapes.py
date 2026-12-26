"""Withheld tool output in the output's own shape (``hooks._shapes``), called directly: the
notice goes to the first text field (by preference of key, else the first string), other
strings are emptied, only known keys and known enum values survive, long numbers become 0,
and placeholders take a built-in tool's shape."""

from __future__ import annotations

import pytest

from guardtrellis.hooks import _shapes
from guardtrellis.hooks._json import Number

N = "[withheld]"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (
            {"stdout": "o", "stderr": "e", "interrupted": False},
            {"stdout": N, "stderr": "", "interrupted": False},
        ),
        ({"stderr": "e", "stdout": "o"}, {"stderr": "", "stdout": N}),  # a text key wins over order
        ({"filePath": "a", "url": "b"}, {"filePath": N, "url": ""}),  # else the first string
        ({"type": "text", "filePath": "a"}, {"type": "text", "filePath": N}),  # not an enum value
        (
            [{"type": "text", "text": "a"}, {"type": "weird", "text": "b"}],
            [{"type": "text", "text": N}, {"type": "", "text": ""}],
        ),
        (
            {"mode": "content", "filenames": ["a", "b"], "numFiles": 2, "content": "c"},
            {"mode": "content", "filenames": [], "numFiles": 2, "content": N},
        ),
        (
            {"structuredContent": {"content": [{"text": "x"}]}, "isError": True},
            {"structuredContent": {"content": [{"text": N}]}, "isError": True},
        ),
        (
            {"code": 200, "codeText": "OK", "result": "r"},
            {"code": 200, "codeText": "OK", "result": N},
        ),
        ({"codeText": "Weird", "result": "r"}, {"codeText": "", "result": N}),
        ({"secretKey": "v", "content": "x"}, {"content": N}),  # unknown keys are dropped
        ({"a": "x", "b": "y"}, {}),
        ({"numLines": 1234567, "startLine": 3}, {"numLines": 0, "startLine": 3}),
        ("scalar", N),
        (None, N),
        (5, N),
    ],
)
def test_withheld_output_keeps_its_shape_and_nothing_of_its_text(value, expected):
    assert _shapes.blocked(value, None, N) == expected


def test_the_tool_name_does_not_change_the_shape():
    value = {"stdout": "o", "stderr": "e"}
    assert _shapes.blocked(value, "Bash", N) == _shapes.blocked(value, None, N)


@pytest.mark.parametrize(
    ("value", "long"),
    [
        (999_999, False),
        (1_000_000, True),
        (-1_000_000, True),
        (1.5e6, True),
        (Number("123456"), False),
        (Number("1234567"), True),
        (Number("12345.67"), True),  # seven digits, wherever the point is
        (Number("1.234567e3"), True),  # digits of the mantissa
        (Number("1e999"), False),
        (True, False),
        ("1234567", False),
    ],
)
def test_a_long_number_has_seven_or_more_digits(value, long):
    assert _shapes.long_number(value) is long


@pytest.mark.parametrize(
    ("tool", "expected"),
    [
        (
            "Read",
            {
                "type": "text",
                "file": {
                    "filePath": "",
                    "content": N,
                    "numLines": 1,
                    "startLine": 1,
                    "totalLines": 1,
                },
            },
        ),
        ("Bash", {"stdout": N, "stderr": "", "interrupted": False, "isImage": False}),
        ("Grep", {"mode": "content", "numFiles": 0, "filenames": [], "content": N, "numLines": 0}),
        # The model must see the notice, not "No files found" or "updated successfully".
        ("Glob", {"filenames": [N], "durationMs": 0, "numFiles": 1, "truncated": False}),
        (
            "WebFetch",
            {"bytes": 0, "code": 200, "codeText": "OK", "result": N, "durationMs": 0, "url": ""},
        ),
        (
            "Edit",
            {
                "filePath": N,
                "oldString": "",
                "newString": "",
                "originalFile": "",
                "structuredPatch": [],
                "userModified": False,
                "replaceAll": False,
            },
        ),
        (
            "Write",
            {
                "type": "update",
                "filePath": N,
                "content": "",
                "structuredPatch": [],
                "originalFile": "",
            },
        ),
        ("mcp__x__y", N),
        (None, N),
    ],
)
def test_a_placeholder_takes_the_built_in_tools_shape(tool, expected):
    assert _shapes.placeholder(tool, N) == expected


@pytest.mark.parametrize(
    ("key", "value", "kept"),
    [
        (None, "text", False),
        ("type", "text", True),
        ("type", "Text", False),
        ("mode", "count", True),
        ("resultType", "success", True),
        ("resultType", "failure", False),
        ("status", "ok", False),
    ],
)
def test_only_known_enum_values_are_kept(key, value, kept):
    assert _shapes.enum_value(key, value) is kept


@pytest.mark.parametrize(
    ("tool", "field"),
    [("NotebookEdit", "new_source"), ("ListAgents", "listing"), ("ToolSearch", "query")],
)
def test_tool_specific_withholding_uses_only_fixed_fields(tool, field):
    original = {
        field: "ORIGINAL",
        "old_cell_type": "ORIGINAL",
        "edit_mode": "ORIGINAL",
        "cell_id": "ORIGINAL",
        "matches": ["ORIGINAL"],
        "sections": [{"text": "ORIGINAL"}],
        "untrusted_key": "ORIGINAL",
    }
    result = _shapes.blocked(original, tool, N)
    assert result == _shapes.placeholder(tool, N)
    assert result[field] == N
    assert "ORIGINAL" not in str(result) and "untrusted_key" not in result
    # Tool-specific fields do not become echoable keys for arbitrary responses.
    assert not _shapes.safe_key("cell_id")
    assert not _shapes.safe_key("sections")
    assert not _shapes.safe_key("matches")


@pytest.mark.parametrize("mode", ["create", "update"])
def test_write_notice_appears_in_the_field_rendered_by_the_client(mode):
    value = {"type": mode, "filePath": "/project/private", "content": "private"}
    result = _shapes.blocked(value, "Write", N)
    assert result == {"type": mode, "filePath": N, "content": ""}
