#!/usr/bin/env python3
"""Check a wave gate on evidence that all describes the checked-out commit.

scripts/readiness_score.py (protected) scores whatever files lie in the evidence
directory; it never compares their ``commit``. Each producer names its own HEAD, so after
someone re-measures one dimension on a later commit, the directory can mix commits and
still pass. This wrapper refuses that (gate evidence review 2, N1): every dimension file
present must name the clean checked-out HEAD, and every dimension the gate must measure
must have a file. Then it runs readiness_score.py with the same arguments and returns its
status.

Exit status: readiness_score.py's (0 pass, 1 the gate fails, 2 malformed evidence), or 2
when the checkout is dirty, a file names another commit, a dimension the gate needs has no
file, or any file records a product failure (details.product_failures, or what its metrics
alone show: a failed test, a host that fails open, a red matrix cell): honest evidence of a
failure is kept, but no gate passes on it. Nothing is scored then.

    python scripts/evidence/gate.py --wave 2                     # gates/evidence/
    python scripts/evidence/gate.py --wave 2 --evidence-dir DIR --format markdown
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gt_evidence as ev  # noqa: E402

SCORER = ev.ROOT / "scripts" / "readiness_score.py"
MISSING = "missing: no evidence file"
OTHER_COMMIT = "a different commit"
UNREADABLE = "cannot be read"
PRODUCT_FAILURE = "records a product failure"


def _scorer():  # type: ignore[no-untyped-def]
    """scripts/readiness_score.py, loaded once (its dataclasses need it in sys.modules)."""
    import importlib.util

    name = "readiness_score_for_gate"
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, SCORER)
        assert spec and spec.loader
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return sys.modules[name]


def check(evidence_dir: Path, wave: int, sha: str, thresholds: dict) -> list[str]:  # type: ignore[type-arg]
    """Problems that make the directory's evidence not one commit's, or short of the gate."""
    scorer = _scorer()
    problems = []
    gate = thresholds["gates"].get(f"wave{wave}", {})
    for name in scorer.DIMENSIONS:
        path = evidence_dir / f"{name}.json"
        if path.is_symlink():
            problems.append(f"{name}.json {UNREADABLE}: it is a symbolic link")
            continue
        if not path.exists():
            if name in gate.get("must_measure", []):
                problems.append(f"{name}: {MISSING} (the gate must measure it)")
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            commit = data.get("commit")
            failures = product_failures(name, data)
        except (OSError, ValueError, AttributeError, TypeError):
            problems.append(f"{name}.json {UNREADABLE}")
            continue
        if commit != sha:
            problems.append(
                f"{name}.json: {OTHER_COMMIT}, {str(commit)[:12]!r}, not the checked-out {sha[:12]}"
            )
        if failures:
            problems.append(f"{name}.json {PRODUCT_FAILURE}: {'; '.join(failures[:5])}")
    return problems


def product_failures(name: str, data: dict) -> list[str]:  # type: ignore[type-arg]
    """What failed in the product, as the evidence records it (details.product_failures)
    and as its metrics alone show (gt_evidence.metric_failures): honest evidence of a
    failure scores, but no gate passes on it (wave 2 review 1, S1)."""
    details, metrics = data.get("details") or {}, data.get("metrics") or {}
    recorded = details.get("product_failures", [])
    if not isinstance(recorded, list):
        raise TypeError("product_failures is not a list")
    found = [str(item) for item in recorded]
    found += [item for item in ev.metric_failures(name, metrics) if item not in found]
    return found


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--wave", type=int, choices=[1, 2, 3, 4], required=True)
    parser.add_argument("--evidence-dir", type=Path, default=ev.EVIDENCE_DIR)
    parser.add_argument("--root", type=Path, default=ev.ROOT, help="the checkout (default: this one)")
    parser.add_argument("--thresholds", type=Path, default=ev.THRESHOLDS)
    parser.add_argument("--format", choices=["text", "json", "markdown"], default="text")
    args = parser.parse_args(argv)
    try:
        sha = ev.checkout(args.root.resolve())
    except ev.ProtocolViolation as error:
        print(f"gate: {error}; nothing scored", file=sys.stderr)
        return 2
    problems = check(args.evidence_dir, args.wave, sha, ev.load_thresholds(args.thresholds))
    if problems:
        for problem in problems:
            print(f"gate: {problem}", file=sys.stderr)
        kinds = []
        if any(MISSING in p for p in problems):
            kinds.append("evidence is missing for a dimension the gate must measure")
        if any(OTHER_COMMIT in p for p in problems):
            kinds.append("the evidence files name different commits")
        if any(UNREADABLE in p for p in problems):
            kinds.append("an evidence file cannot be read")
        if any(PRODUCT_FAILURE in p for p in problems):
            kinds.append("the evidence records a product failure: no gate passes on it")
        print(f"gate: {'; '.join(kinds)}. Measure on {sha[:12]}; nothing scored", file=sys.stderr)
        return 2
    return int(
        _scorer().main(
            [
                "--wave",
                str(args.wave),
                "--evidence-dir",
                str(args.evidence_dir),
                "--thresholds",
                str(args.thresholds),
                "--format",
                args.format,
            ]
        )
    )


if __name__ == "__main__":
    sys.exit(main())
