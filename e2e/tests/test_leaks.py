"""The leak search finds a canary however it is written, and nothing in benign text."""

from __future__ import annotations

import base64
import json

import pytest

from harness import leaks
from harness.canaries import DISGUISES, CanaryFactory


@pytest.fixture
def token_canary():
    return CanaryFactory(11).make("github_classic")


def _value(canary) -> str:
    return canary.secrets[0].value


def test_benign_text_is_clean(token_canary) -> None:
    assert leaks.search(token_canary, "egress", ["nothing to see", token_canary.marker, "[SECRET]"]) == []


@pytest.mark.parametrize("form", sorted(DISGUISES))
def test_every_disguise_is_seen_through(token_canary, form: str) -> None:
    disguised = DISGUISES[form](_value(token_canary))
    found = leaks.search(token_canary, "egress", [f"output: {disguised} end"])
    assert found and found[0].how in ("whole", "fragment")


@pytest.mark.parametrize(
    "encode",
    [
        lambda v: json.dumps({"a": {"b": v}}),
        lambda v: json.dumps(v, ensure_ascii=True).replace("_", "\\u005f"),
        lambda v: base64.b64encode(base64.b64encode(v.encode())).decode(),
        lambda v: base64.b64encode(v.encode("utf-16-le")).decode(),
        lambda v: "\x1b[31m" + v[:10] + "\x1b[0m" + v[10:],
    ],
    ids=["json", "escaped", "double_base64", "utf16_base64", "ansi"],
)
def test_encodings_are_seen_through(token_canary, encode) -> None:
    assert leaks.search(token_canary, "stdout", [encode(_value(token_canary))])


def test_a_partly_masked_value_is_still_a_leak(token_canary) -> None:
    value = _value(token_canary)
    masked = "ghp_" + "*" * 20 + value[24:]
    found = leaks.search(token_canary, "egress", [masked])
    assert [f.how for f in found] == ["fragment"]


def test_eleven_characters_are_not_a_fragment(token_canary) -> None:
    value = _value(token_canary)
    assert leaks.search(token_canary, "egress", ["#" + value[5:16] + "#"]) == []


def test_invisible_canaries_leak_by_any_hidden_character() -> None:
    canary = CanaryFactory(12).make("bidi_override")
    assert leaks.search(canary, "egress", ["plain review text"]) == []
    assert leaks.search(canary, "egress", ["a ‮ b"])
    assert leaks.search(canary, "egress", [json.dumps("a ⁦ b")])  # ⁦ escaped


def test_over_cap_search_can_be_limited_to_classes() -> None:
    canary = CanaryFactory(13).make("keys_over_cap")
    text = canary.text
    assert {leak.cls for leak in leaks.search(canary, "egress", [text])} == {"secret_weak", "over_cap"}
    assert {leak.cls for leak in leaks.search(canary, "egress", [text], classes=["over_cap"])} == {"over_cap"}


def test_leak_reports_never_carry_the_value(token_canary) -> None:
    found = leaks.search(token_canary, "stderr", [_value(token_canary)])
    assert found and _value(token_canary) not in str(found[0]) and _value(token_canary) not in repr(found)


def test_large_texts_are_searched_in_reasonable_time() -> None:
    import time

    canary = CanaryFactory(14).make("past_scan_budget")
    start = time.perf_counter()
    assert leaks.search(canary, "egress", [canary.text])
    assert time.perf_counter() - start < 20
