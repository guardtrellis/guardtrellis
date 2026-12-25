"""A shape example alone cannot prove Claude accepted a withheld result."""

from __future__ import annotations

import pytest

from tools.capture import claude_outputs as capture


def transcript(content, *, name="Read", error=False):
    return [
        {
            "messages": [
                {"content": [{"type": "tool_use", "name": name, "id": "call"}]},
                {
                    "content": [
                        {
                            "type": "tool_result",
                            "content": content,
                            "tool_use_id": "call",
                            "is_error": error,
                        }
                    ]
                },
            ]
        }
    ]


MATCH = {"id": "call", "known": True}


def test_only_the_observed_call_can_witness_a_replacement():
    requests = transcript(capture.NOTICE)
    assert capture.witnessed(requests, "Read", MATCH, False)
    for unsuitable in (dict(MATCH, known=False), dict(MATCH, id="other"), {}):
        assert not capture.witnessed(requests, "Read", unsuitable, False)
    assert not capture.witnessed(requests * 2, "Read", MATCH, False)
    assert not capture.witnessed(transcript(capture.NOTICE, error=True), "Read", MATCH, False)
    assert not capture.witnessed(requests, "Bash", MATCH, False)


def test_fallback_original_and_echo_are_never_successful_replacements():
    fallback = transcript(capture.ORIGINAL)
    assert capture.witnessed(fallback, "Read", MATCH, True)
    assert not capture.witnessed(fallback, "Read", MATCH, False)
    mixed = transcript(capture.ORIGINAL + capture.NOTICE)
    assert not capture.witnessed(mixed, "Read", MATCH, True)
    assert not capture.witnessed(mixed, "Read", MATCH, False)
    fallback[0]["messages"].append({"content": [{"type": "text", "text": capture.NOTICE}]})
    assert not capture.witnessed(fallback, "Read", MATCH, False)


def test_tool_search_requires_empty_matches_and_a_real_control_reference():
    original = [{"type": "tool_reference", "tool_name": "NotebookEdit"}]
    result = transcript(original, name="ToolSearch")
    assert capture.witnessed(result, "ToolSearch", MATCH, True)
    assert not capture.witnessed(result, "ToolSearch", MATCH, False)
    result = transcript("No matching deferred tools found", name="ToolSearch")
    assert capture.witnessed(result, "ToolSearch", MATCH, False)
    assert not capture.witnessed(result, "ToolSearch", MATCH, True)


def test_only_the_explicit_deferred_placeholder_is_excluded():
    placeholder = {"name": "DeferredToolPlaceholder", "defer_loading": True}
    requests = [{"tools": [placeholder, {"name": "Bash"}]}, {"tools": [{"name": "NewTool"}]}]
    assert capture.builtins(requests) == {"Bash", "NewTool"}
    with pytest.raises(ValueError):
        capture.builtins([{"tools": [placeholder]}])
    placeholder["defer_loading"] = False
    assert placeholder["name"] in capture.builtins(requests)


def test_live_shape_must_match_a_golden_for_that_tool():
    listing = {"listing": "example", "sections": [], "notes": []}
    assert capture.known("ListAgents", listing)
    assert not capture.known("Unknown", listing)
    assert not capture.known("ListAgents", dict(listing, extra="new field"))
    assert not capture.known("ListAgents", dict(listing, notes=[False]))
    assert not capture.fits(True, 1)


def test_new_tool_missing_case_or_failed_control_keeps_survey_incomplete():
    cases = dict.fromkeys(capture.CASES, True)
    controls = dict.fromkeys(capture.CONTROLS, True)
    supported = {case.split(":")[0] for case in cases}
    assert capture.evaluate(supported, supported, cases, controls)["complete"]
    tools = supported | {"FutureTool"}
    missing = capture.evaluate(tools, supported, cases, controls)
    assert missing["missing_goldens"] == missing["unexercised"] == ["FutureTool"]
    assert not missing["complete"]
    assert not capture.evaluate(tools, tools, cases, controls)["complete"]
    assert not capture.evaluate(supported, supported, cases, {"Read": True})["complete"]
    cases["Write:update"] = False
    assert not capture.evaluate(supported, supported, cases, controls)["complete"]
