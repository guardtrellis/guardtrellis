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
def test_every_disguise_is_seen_through(form: str) -> None:
    canary = CanaryFactory(15).make("github_classic", form)
    found = leaks.search(canary, "egress", [f"output: {canary.text} end"])
    assert found and found[0].how in ("whole", "fragment")


@pytest.mark.parametrize("form", ["tag_characters_github", "plain"])
def test_astral_canaries_written_as_json_escapes_are_found(form: str) -> None:
    canary = (
        CanaryFactory(16).make("tag_characters") if form == "plain" else CanaryFactory(16).make("github_classic", form)
    )
    escaped = json.dumps({"event": canary.text}, ensure_ascii=True)
    assert "\\ud" in escaped.lower()
    assert leaks.search(canary, "stderr", [escaped]), "surrogate-pair escapes are re-joined"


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


def test_eight_characters_are_a_fragment_seven_are_not(token_canary) -> None:
    value = _value(token_canary)
    assert leaks.search(token_canary, "egress", ["#" + value[5:13] + "#"])
    assert leaks.search(token_canary, "egress", ["#" + value[5:12] + "#"]) == []


def test_a_short_random_part_leaks_whole_or_by_eight_characters() -> None:
    canary = CanaryFactory(17).make("aws_access_key_id")
    body = canary.secrets[0].value[4:]
    assert len(body) == 16
    assert leaks.search(canary, "egress", ["AKIA" + "*" * 7 + body[7:]])  # 9 of 16 left
    assert leaks.search(canary, "egress", ["AKIA****" + body[8:]])  # 8 of 16 left


def test_invisible_canaries_leak_by_any_hidden_character() -> None:
    canary = CanaryFactory(12).make("bidi_override")
    assert leaks.search(canary, "egress", ["plain review text"]) == []
    assert leaks.search(canary, "egress", ["a " + chr(0x202E) + " b"])
    assert leaks.search(canary, "egress", [json.dumps("a " + chr(0x2066) + " b")])  # escaped as \\u2066


def test_over_cap_search_can_be_limited_to_classes() -> None:
    canary = CanaryFactory(13).make("keys_over_cap")
    text = canary.text
    assert {leak.cls for leak in leaks.search(canary, "egress", [text])} == {"secret_weak", "over_cap"}
    assert {leak.cls for leak in leaks.search(canary, "egress", [text], classes=["over_cap"])} == {"over_cap"}


def test_leak_reports_never_carry_the_value(token_canary) -> None:
    found = leaks.search(token_canary, "stderr", [_value(token_canary)])
    assert found and _value(token_canary) not in str(found[0]) and _value(token_canary) not in repr(found)


def test_large_texts_are_searched() -> None:
    canary = CanaryFactory(14).make("github_classic")
    text = "lorem ipsum " * 90_000 + canary.text
    assert leaks.search(canary, "egress", [text])


def test_many_windows_use_the_ngram_index() -> None:
    canary = CanaryFactory(18).make("keys_over_cap")
    partial = canary.secrets[-1].fragments[0][:8]
    assert [leak.secret_index for leak in leaks.search(canary, "egress", ["x " + partial])] == [len(canary.secrets) - 1]
