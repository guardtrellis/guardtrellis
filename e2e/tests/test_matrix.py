"""The scenario matrix: every host event x policy x finding class x canary form, judged
against the oracle with leak assertions (harness/scenario.py). The fast tier runs a
stratified sample (harness/matrix.py); the full tier runs everything."""

from __future__ import annotations

from pathlib import Path

import pytest

from harness import matrix, scenario
from harness.binary import Binary, owner

_TEMPLATES = pytest.StashKey[dict[str, scenario.Installed | None]]()


def pytest_generate_tests(metafunc: pytest.Metafunc) -> None:
    if "case" in metafunc.fixturenames:
        tier = metafunc.config.getoption("--e2e-tier")
        cases = matrix.full() if tier == "full" else matrix.fast()
        metafunc.parametrize("case", cases, ids=[c.id for c in cases])


@pytest.fixture
def template(request: pytest.FixtureRequest, binary: Binary, tmp_path_factory: pytest.TempPathFactory, case):
    cache = request.config.stash.setdefault(_TEMPLATES, {})
    host = case.variant.host
    if host not in cache:
        cache[host] = scenario.install_template(binary, host, tmp_path_factory.mktemp(f"install-{host}"))
    found = cache[host]
    if found is None:
        pytest.xfail(f"awaiting {owner('hook')}: no hook or install for {host} in this binary")
    return found


def test_scenario(case: matrix.Scenario, template: scenario.Installed, sandbox, canaries, record) -> None:
    judgement = scenario.run(case, sandbox, template, canaries)
    record(**judgement.record(template.source))
    if judgement.problems:
        pytest.fail(f"{case.id} [{judgement.canary.id}]: " + "; ".join(judgement.problems), pytrace=False)
    if judgement.gap:
        gaps = "; ".join(n for n in judgement.notes if n.startswith("documented")) or "the host cannot protect it"
        pytest.xfail(f"documented gap ({judgement.observed}, wanted {judgement.expectation.wanted}): {gaps}")


def test_fast_tier_is_a_stratified_sample_of_the_full_matrix() -> None:
    full = {c.id for c in matrix.full()}
    fast = matrix.fast()
    assert {c.id for c in fast} <= full
    assert len(fast) < len(full) / 5
    from harness import payloads, spec

    assert {c.variant.id for c in fast} == {v.id for v in payloads.VARIANTS}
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
