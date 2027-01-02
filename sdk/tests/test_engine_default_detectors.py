"""The engine's built-in detectors, as every hook policy runs them: which scanners, which
finding classes each can report (from the catalogue), which read the original text rather
than the normalised view, and which run in the smaller windows their budgets need; and
that the URI and Stripe opt-ins are on for hooks."""

from __future__ import annotations

from guardtrellis import engine
from guardtrellis.models import Action


def test_the_built_in_detectors_and_their_classes():
    detectors = engine.default_detectors()
    assert [d.name for d in detectors] == [
        "secrets",
        "connection_strings",
        "stripe_keys",
        "pii",
        "invisible",
    ]
    by_name = {d.name: d for d in detectors}
    for name in ("secrets", "connection_strings", "stripe_keys"):
        assert by_name[name].classes == frozenset({"secret", "secret_weak"})
    assert by_name["pii"].classes == frozenset({"pii"})
    assert by_name["invisible"].classes == frozenset({"invisible"})


def test_only_the_invisible_detector_reads_the_original_text():
    assert {d.name: d.normalized for d in engine.default_detectors()} == {
        "secrets": True,
        "connection_strings": True,
        "stripe_keys": True,
        "pii": True,
        "invisible": False,
    }


def test_budgeted_detectors_run_in_the_smallest_windows_the_overlap_allows():
    windows = {d.name: d.window_chars for d in engine.default_detectors()}
    assert windows == {
        "secrets": None,
        "connection_strings": 2 * engine.OVERLAP_CHARS,
        "stripe_keys": 2 * engine.OVERLAP_CHARS,
        "pii": None,
        "invisible": None,
    }


def test_each_scanner_only_reports():
    scanners = {d.name: d.scanner() for d in engine.default_detectors()}
    for name in ("secrets", "pii", "invisible"):
        assert scanners[name].action is Action.BLOCK, name


def test_a_familys_classes_include_the_fallback_for_unlisted_codes():
    assert engine._family("secret_") == frozenset({"secret", "secret_weak"})
    assert engine._family("pii_") == frozenset({"pii"})
    assert engine._family("nothing_") == frozenset({"scan_error"})


STRIPE = "sk_live_" + "A1b2C3d4" * 3
URI = "postgresql://user:Sup3rS3cretPw@db.example.com:5432/app"


def test_hooks_run_the_uri_and_stripe_opt_ins():
    for text, code in (
        (f"db {URI} x", "secret_postgresql_uri"),
        (f"key {STRIPE} x", "secret_stripe_secret_live"),
    ):
        decision = engine.decide(text, policy="agent-default", kind="tool_args")
        assert decision.action.value == "block"
        assert [f.code for f in decision.findings] == [code]


def test_invisible_characters_are_found_in_the_original_text():
    decision = engine.decide("a​b", policy="agent-default", kind="prompt")
    assert [f.code for f in decision.findings] == ["invisible_control"]
    assert decision.action.value == "warn"
