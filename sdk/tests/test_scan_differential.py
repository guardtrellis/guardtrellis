"""Detection is byte-identical to the code before the WS1.4b speed-up.

Every result of every configuration in ``_scan_differential.CONFIGS`` (scanners and
profiles, Guards, the engine for several policies, both normalised views and the encoded
pass) on the readiness corpus, every string in the frozen evaluations, a seeded random
corpus and every format's value beside every edge character is hashed and compared with
``scan_differential_v1.json``, recorded with ``--reference`` from a407091's package (the
integrated code before the speed-up). A detection change, intended or not, fails here;
record an intended one with ``python tests/_scan_differential.py --record`` on each Python
version, and say why in the pull request.
"""

from __future__ import annotations

import json
import re
import sys

import pytest
from _scan_differential import CORPORA, RECORD, digest, python_version, readiness_corpus

import guardtrellis
from guardtrellis.detectors import secrets

RECORDED = json.loads(RECORD.read_text(encoding="utf-8"))["digests"]


@pytest.mark.skipif(
    python_version() not in RECORDED,
    reason=f"no results recorded for Python {python_version()}",
)
@pytest.mark.parametrize("corpus", sorted(CORPORA))
def test_every_result_matches_the_code_before_the_speed_up(corpus):
    assert digest(guardtrellis, CORPORA[corpus]()) == RECORDED[python_version()][corpus]


def test_every_supported_python_has_a_record():
    assert {"3.11", "3.12", "3.13", "3.14"} <= set(RECORDED)


def test_a_one_character_detection_change_changes_the_digest(monkeypatch):
    # The guard has teeth: a GitHub token one character shorter is a different result.
    texts = readiness_corpus()
    before = digest(guardtrellis, texts)
    original = secrets.CORE["github_classic"]
    weaker = re.compile(original.pattern.replace("{36}", "{35}"), original.flags)
    monkeypatch.setitem(secrets.CORE, "github_classic", weaker)
    assert digest(guardtrellis, texts) != before


def test_the_differential_script_reports_identical_packages(tmp_path, capsys):
    # The live comparison loads a second copy of the package under another name.
    import _scan_differential as differential

    source = guardtrellis.__file__
    assert source is not None
    reference = differential.load_package(
        __import__("pathlib").Path(source).parent, "guardtrellis_differential_copy"
    )
    try:
        texts = readiness_corpus()[:20]
        count, mismatch = differential.compare(reference, guardtrellis, texts)
        assert count == 20 * len(differential._configs(guardtrellis)) and mismatch == ""
    finally:
        for name in [name for name in sys.modules if name.startswith(reference.__name__)]:
            del sys.modules[name]


def test_the_boundary_corpus_puts_every_edge_on_both_sides_of_every_format():
    from _scan_differential import _EDGES, boundary_corpus, boundary_values

    values = boundary_values()
    assert len(values) >= 40 and any(value.startswith("ghp_") for value in values)
    assert len(boundary_corpus()) == len(values) * len(_EDGES) * 2
    assert "boundaries" in CORPORA


def test_a_boundary_narrowed_to_ascii_changes_the_boundary_digest(monkeypatch):
    """Review nit 9: an ASCII-only word boundary before "gh" passed the other corpora."""
    from _scan_differential import boundary_corpus

    texts = boundary_corpus()
    before = digest(guardtrellis, texts)
    original = secrets.CORE["github_classic"]
    narrowed = original.pattern.replace(r"(?<!\wgh)", r"(?<![A-Za-z0-9_]gh)")
    assert narrowed != original.pattern
    monkeypatch.setitem(secrets.CORE, "github_classic", re.compile(narrowed, original.flags))
    assert digest(guardtrellis, texts) != before
