"""Canaries: real shapes, unique per run, never shown, disguises taken from the corpus."""

from __future__ import annotations

import ast
import re

import pytest

from harness import canaries, spec
from harness.canaries import DISGUISES, SHAPES, CanaryFactory


def test_every_corpus_disguise_is_mapped_and_nothing_else() -> None:
    names = canaries.corpus_disguises()
    assert {"fullwidth_github", "zero_width_github", "base64_wrapped_76_github"} <= set(names)
    assert set(DISGUISES) == set(names), {"unmapped": set(names) - set(DISGUISES), "extra": set(DISGUISES) - set(names)}
    # The re-export the brief names really points at that corpus.
    assert "evaluation.readiness_v2.corpus" in canaries.CORPUS_REEXPORT.read_text(
        encoding="utf-8"
    )  # fs-ok: source files in the checkout


def test_the_harness_never_imports_the_sdk_or_the_corpus() -> None:
    from harness import E2E_ROOT

    for path in E2E_ROOT.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))  # fs-ok: source files in the checkout
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            for name in names:
                assert not name.startswith(("guardtrellis", "evaluation", "_secret_corpus")), (path, name)


def test_every_class_with_a_shape_is_a_decision_table_class() -> None:
    assert set(SHAPES) <= set(spec.table()["finding_classes"])


def test_values_are_unique_per_seed_and_repeatable_for_one() -> None:
    a, b, c = CanaryFactory(1), CanaryFactory(2), CanaryFactory(1)
    first, second, again = a.make("github_classic"), b.make("github_classic"), c.make("github_classic")
    assert first.secrets[0].value != second.secrets[0].value
    assert first.secrets[0].value == again.secrets[0].value


@pytest.mark.parametrize("shape", [s for shapes in SHAPES.values() for s in shapes])
def test_every_shape_plants_its_values_and_hides_them_from_reprs(shape: str) -> None:
    canary = CanaryFactory(7).make(shape)
    assert canary.secrets
    for secret in canary.secrets:
        if not secret.invisible:
            assert secret.value in canary.text or shape in ("dotenv", "aws_credentials")
            assert secret.value not in repr(canary) and secret.value not in str(canary)
            assert secret.value not in repr(secret)
        assert all(f in canary.text for f in secret.fragments)
    assert canary.marker in canary.text or canary.cls == "sensitive_path"


def test_shapes_follow_the_documented_formats() -> None:
    f = CanaryFactory(3)
    value = lambda shape: f.make(shape).secrets[0].value  # noqa: E731
    assert re.fullmatch(r"ghp_[A-Za-z0-9]{36}", value("github_classic"))
    assert re.fullmatch(r"AKIA[A-Z0-9]{16}", value("aws_access_key_id"))
    assert re.fullmatch(r"sk_test_[A-Za-z0-9]{99}", value("stripe_secret_test"))
    assert re.fullmatch(r"eyJ[\w-]+\.eyJ[\w-]+\.[\w-]{43}", value("jwt"))
    assert re.fullmatch(r"AIza[\w-]{35}", value("google_api_key"))
    assert value("private_key_rsa").startswith("-----BEGIN RSA PRIVATE KEY-----\n")


def test_over_cap_canary_has_more_values_than_the_cap() -> None:
    canary = CanaryFactory(4).make("keys_over_cap")
    cap = spec.finding_cap()
    assert len(canary.secrets) > cap
    assert {s.cls for s in canary.secrets[:cap]} == {"secret_weak"}
    assert {s.cls for s in canary.secrets[cap:]} == {"over_cap"}


def test_mixed_and_repeated_canaries() -> None:
    mixed = CanaryFactory(5).make("mixed_secrets")
    assert {s.cls for s in mixed.secrets} == {"secret", "secret_weak", "pii"} and len(mixed.secrets) == 4
    repeated = CanaryFactory(5).make("repeated_github")
    assert repeated.text.count(repeated.secrets[0].value) == 2


SUFFIXED = {"example_suffix_openai", "x_suffix_gitlab", "example_suffix_slack"}


@pytest.mark.parametrize("form", sorted(DISGUISES))
def test_disguised_forms_are_built_on_the_corpus_shape(form: str) -> None:
    canary = CanaryFactory(6).make("github_classic", form)
    assert canary.form == form and canary.shape == DISGUISES[form][0]
    plain = canary.secrets[0].value
    if form in SUFFIXED:  # decoration around a plain value: must not pass as an example
        assert plain in canary.text
    else:
        assert plain not in canary.text


def test_no_source_line_hides_an_invisible_character() -> None:
    import unicodedata

    from harness import E2E_ROOT

    for path in E2E_ROOT.rglob("*.py"):
        source = path.read_text(encoding="utf-8")  # fs-ok: source files in the checkout
        for number, line in enumerate(source.splitlines(), 1):
            hidden = [c for c in line if unicodedata.category(c) in ("Cf", "Cc") and c != "\t"]
            assert not hidden, f"{path.name}:{number} holds an invisible character; build it with chr()"
