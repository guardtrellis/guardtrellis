"""Tool output redaction in the output's own shape (``hooks._base.check_output``), called
directly: findings are masked inside each string leaf and each key, types and lengths stay;
whatever cannot be masked in place (a number, a split finding, two keys that would clash)
withholds the whole output; a policy that only warns or a host that carries a redaction as
a block gets the matching verdict."""

from __future__ import annotations

from typing import Any

import pytest

from guardtrellis.cli._config import Settings
from guardtrellis.hooks import _base

T = "ghp_" + "Ab3" * 12
U = "ghp_" + "Xy7" * 12
SECRET = (("secret_github_classic", 1),)


def ctx(
    policy: str = "agent-default", host: str = "claude-code", via: str | None = None
) -> _base.Context:
    settings = Settings(policy=policy)
    return _base.Context(
        host, "PostToolUse", policy, settings.decide, settings.resolve, redact_via=via
    )


def redacted(verdict: _base.Verdict) -> Any:
    assert verdict.action == "redact" and verdict.replaced and verdict.redacted
    return verdict.replacement


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ({"stdout": f"x {T}", "n": 3}, {"stdout": "x [SECRET]", "n": 3}),
        (f"plain {T}", "plain [SECRET]"),
        (
            {"content": [T, "fine"], "type": "text"},
            {"content": ["[SECRET]", "fine"], "type": "text"},
        ),
        ({"a": T, "b": [f"k {T}", "fine"]}, {"a": "[SECRET]", "b": ["k [SECRET]", "fine"]}),
        ({T: "value", "other": 1}, {"[SECRET]": "value", "other": 1}),  # a key is masked too
        ({"content": "see", T: {"inner": "v"}}, {"content": "see", "[SECRET]": {"inner": "v"}}),
    ],
)
def test_findings_are_masked_in_place_and_the_shape_kept(value, expected):
    assert redacted(_base.check_output(ctx(), value)) == expected


def test_the_codes_count_every_finding():
    verdict = _base.check_output(ctx(), {"a": T, "b": [f"k {T}", "fine"]})
    assert verdict.codes == (("secret_github_classic", 2),)


@pytest.mark.parametrize(
    "value",
    [
        {T: 1, U: 2},  # both keys would become [SECRET]
        {"x " + T: 1, "x [SECRET]": 2},  # a masked key would clash with another
    ],
)
def test_keys_that_would_clash_once_masked_withhold_the_output(value):
    verdict = _base.check_output(ctx(), value)
    assert verdict.action == "block" and verdict.wanted == "redact"
    assert verdict.replaced and not verdict.redacted
    assert verdict.replacement == {}


def test_a_finding_in_a_number_withholds_the_output():
    verdict = _base.check_output(ctx("privacy"), {"card": 4539148803436467, "content": "x"})
    assert verdict.action == "block" and not verdict.redacted
    assert verdict.replacement == {
        "content": "[GuardTrellis withheld this tool output: pii_card (1)]"
    }


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ({"content": "card 4539148803436467 x", "n": 5}, {"content": "card [PII] x", "n": 5}),
        ({"mail": "bob.jones@example.org"}, {"mail": "[PII]"}),
        ({"bob.jones@example.org": "x"}, {"[PII]": "x"}),
    ],
)
def test_a_policy_that_redacts_pii_masks_it_in_place(value, expected):
    assert redacted(_base.check_output(ctx("privacy"), value)) == expected


def test_clean_output_and_allowed_findings_pass_untouched():
    for value in (
        {"stdout": "fine"},
        {"email": "bob.jones@example.org"},
        {"a": T[:20], "b": T[20:]},
    ):
        verdict = _base.check_output(ctx(), value)
        assert verdict.action == "allow" and not verdict.replaced and verdict.replacement is None


def test_a_warning_policy_leaves_the_output_alone():
    verdict = _base.check_output(ctx("audit"), {"stdout": f"x {T}"})
    assert (verdict.action, verdict.wanted, verdict.codes) == ("warn", "warn", SECRET)
    assert not verdict.replaced and verdict.replacement is None


def test_a_host_that_redacts_through_a_block_gets_the_masked_copy():
    verdict = _base.check_output(ctx(host="codex", via="block_with_reason"), {"stdout": f"x {T}"})
    assert (verdict.action, verdict.wanted) == ("block", "redact")
    assert verdict.replaced and verdict.redacted
    assert verdict.replacement == {"stdout": "x [SECRET]"}


def test_without_a_redaction_route_a_blocking_host_withholds():
    verdict = _base.check_output(ctx(host="codex"), {"stdout": f"x {T}"})
    assert verdict.action == "block" and not verdict.redacted
    assert verdict.replacement == {
        "stdout": "[GuardTrellis withheld this tool output: secret_github_classic (1)]"
    }
