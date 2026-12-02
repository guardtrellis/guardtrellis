"""The scenario matrix: every host event x policy x finding class x canary form, judged
against the oracle with leak assertions (harness/scenario.py). The fast tier runs a
stratified sample (harness/matrix.py); the full tier runs everything."""

from __future__ import annotations

from pathlib import Path

import pytest

from harness import matrix, scenario, spec
from harness.binary import Binary

_TEMPLATES = pytest.StashKey[dict[str, scenario.Installed]]()
# decision-table.json lets these events warn, but host-capabilities.md gives them no channel
# for a notice ("Replace the result with modifiedResult" for Copilot; "nothing for other
# tools" for Cursor's postToolUse): the spec contradicts itself (int-fix1 E3). Strict, so
# the mark has to go once the spec is settled one way or the other.
NO_NOTICE_CHANNEL = {("copilot", "postToolUse"), ("cursor", "postToolUse"), ("cursor", "postToolUse:mcp")}
SPEC_CONFLICT_E3 = pytest.mark.xfail(
    strict=True,
    reason="spec conflict, int-fix1 E3: decision-table.json lets this event warn; "
    "host-capabilities.md gives it no notice channel",
)


def _conflicted(case: matrix.Scenario) -> bool:
    v = case.variant
    if (v.host, v.event_key) not in NO_NOTICE_CHANNEL or case.hostile:
        return False
    return matrix.expectation(case).outcome == spec.WARNED


def pytest_generate_tests(metafunc: pytest.Metafunc) -> None:
    if "case" in metafunc.fixturenames:
        tier = metafunc.config.getoption("--e2e-tier")
        cases = matrix.full() if tier == "full" else matrix.fast()
        params = [pytest.param(c, id=c.id, marks=[SPEC_CONFLICT_E3] if _conflicted(c) else []) for c in cases]
        metafunc.parametrize("case", params)


@pytest.fixture
def template(request: pytest.FixtureRequest, binary: Binary, tmp_path_factory: pytest.TempPathFactory, need, case):
    host = case.variant.host
    need(f"install:{host}", f"hook:{host}")
    cache = request.config.stash.setdefault(_TEMPLATES, {})
    if host not in cache:
        cache[host] = scenario.install_template(binary, host, tmp_path_factory.mktemp(f"install-{host}"))
    return cache[host]


def test_scenario(case: matrix.Scenario, template: scenario.Installed, sandbox, canaries, record) -> None:
    judgement = scenario.run(case, sandbox, template, canaries)
    fields = judgement.record(template.source)
    if _conflicted(case) and judgement.problems:
        fields["status"] = "conflict"  # reported as the spec conflict, not as a product failure
    record(**fields)
    if judgement.problems:
        pytest.fail(f"{case.id} [{judgement.canary.id}]: " + "; ".join(judgement.problems), pytrace=False)
    if judgement.gap:
        rows = "; ".join(n for n in judgement.notes if n.startswith("decision-table.md"))
        pytest.xfail(f"documented gap ({judgement.observed}, wanted {judgement.expectation.wanted}): {rows}")


def test_fast_tier_is_a_stratified_sample_of_the_full_matrix() -> None:
    full = {c.id for c in matrix.full()}
    fast = matrix.fast()
    assert {c.id for c in fast} <= full
    assert len(fast) < len(full) / 5
    from harness import payloads, spec

    assert {c.variant.id for c in fast} == {v.id for v in payloads.VARIANTS}
    from harness.canaries import DISGUISES, corpus_disguises

    disguised = {c.form: c for c in fast if c.form in DISGUISES}
    assert set(disguised) == set(corpus_disguises()), "every corpus disguise is planted in the fast tier"
    assert all(matrix.protected_without_caveat(c.variant) for c in disguised.values()), "only where the host protects"
    full_forms = {c.form for c in matrix.full()}
    assert set(corpus_disguises()) <= full_forms
    for host in spec.hosts():
        sampled = {(c.policy, c.cls) for c in fast if c.variant.host == host}
        for policy in spec.policies():
            for cls in matrix.MATRIX_CLASSES:
                applies = any(cls in matrix.classes(v, policy) for v in payloads.variants(host))
                skipped = cls == "scan_error" and policy not in ("agent-default", "audit")
                assert (policy, cls) in sampled or not applies or skipped, (host, policy, cls)


def test_matrix_size_is_reported(record) -> None:
    full, fast = matrix.full(), matrix.fast()
    record(kind="matrix-size", name="scenarios", status="pass", note=f"full {len(full)}, fast {len(fast)}")
    assert Path(__file__).exists()
