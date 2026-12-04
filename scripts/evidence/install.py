#!/usr/bin/env python3
"""Write gates/evidence/install.json (scripts/readiness_score.py, "install" dimension).

Metrics:

- install_to_block_seconds: {os: seconds} from an empty home to a checked block, for the
  OS the E2E run ran on, when every agent host's quickstart passed there: the longest of
  the E2E suite's tests/test_quickstarts.py runs, each the page's own commands (install.sh,
  `guardtrellis install <host>`, doctor) and its try step through the installed hooks. An
  OS not measured is left out, so it counts as not passing (readiness_score.py's formula).
  This is honest partial evidence: the E2E suite runs on Linux only, so macOS and Windows
  are never in it; and the release assets are served locally (no download time; the
  attestation check is a stand-in), so the seconds are the commands' run time, not a
  person's five minutes.
- no_python_required: false. The binary under test in the E2E run is the SDK's Python
  console script (or a frozen binary on a machine that has Python); nothing here shows an
  install on a machine without Python. Wave 4's release-candidate run on clean machines
  measures it.

The protocol is docs.py's for the quickstarts (a clean checkout; a confined fast or full
E2E run of this build; each quickstart case present, none skipped), and each quickstart
result carries its seconds. A breach writes nothing and exits 2. A failed quickstart
leaves the OS out: honest evidence, exit 1.

    python scripts/evidence/install.py --e2e-report e2e-report [--out gates/evidence/install.json]
"""

from __future__ import annotations

import argparse
import datetime as dt
import math
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import enforcement  # noqa: E402
import gt_evidence as ev  # noqa: E402

import docs  # noqa: E402

DIMENSION = "install"
OS_KEYS = {"linux": "linux", "darwin": "macos", "win32": "windows"}
NO_PYTHON = (
    "not shown: the E2E run's binary is the SDK's Python console script, and no run here installs "
    "on a machine without Python (Wave 4: release candidates on clean machines)"
)


def build(
    run: enforcement.Run, sha: str, thresholds: dict[str, Any], now: dt.datetime
) -> tuple[dict[str, Any], dict[str, Any], dt.date, bool]:
    """Metrics, details, the day measured, and whether every measured OS was in time."""
    enforcement.check_build(run, sha, now)
    measured = run.ended.astimezone(dt.UTC).date()
    max_age = int(thresholds["evidence"]["max_age_days"])
    if (now.date() - measured).days > max_age:
        raise ev.ProtocolViolation(f"the E2E run ended {measured}, more than {max_age} days ago")
    os_key = OS_KEYS.get(str(run.meta.get("platform")))
    if os_key is None:
        raise ev.ProtocolViolation("the E2E run names no operating system this dimension knows")
    hosts, passed = docs.judge_quickstarts(run)
    seconds: dict[str, float] = {}
    for row in run.results:
        if row.get("kind") != "quickstart":
            continue
        value = row.get("seconds")
        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(value)
            or value < 0
        ):
            raise ev.IncompleteResult("a quickstart result carries no time")
        seconds[str(row.get("host"))] = float(value)
    tested = [h for h in docs.QUICKSTARTS if h not in docs.UNTESTABLE]
    limit = float(thresholds["install"]["max_seconds"])
    complete = set(tested) <= passed
    per_os = {os_key: round(max(seconds[h] for h in tested), 2)} if complete else {}
    metrics = {"install_to_block_seconds": per_os, "no_python_required": False}
    details = {
        "measured": {
            "os": os_key,
            "hosts": {h: {"seconds": seconds.get(h), "passed": h in passed} for h in tested},
            "what": "docs/quickstart/<host>.md's commands from an empty home, then its try step through the "
            "installed hooks (e2e/tests/test_quickstarts.py), confined; release assets served locally",
            "not_measured": sorted(set(OS_KEYS.values()) - {os_key}),
            "limit_seconds": limit,
        },
        "no_python_required": NO_PYTHON,
        "e2e": {
            "tier": run.meta.get("tier"),
            "ended": run.ended.astimezone(dt.UTC).isoformat(timespec="seconds"),
            "binary_identity": run.meta.get("identity"),
        },
    }
    in_time = complete and all(value <= limit for value in per_os.values())
    return metrics, details, measured, in_time


def main(argv: list[str] | None = None, now: dt.datetime | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--e2e-report", type=Path, required=True, help="the E2E run's report directory")
    parser.add_argument(
        "--out",
        type=Path,
        default=ev.EVIDENCE_DIR / f"{DIMENSION}.json",
        help="evidence JSON (default gates/evidence/install.json), written only from a complete run",
    )
    parser.add_argument("--root", type=Path, default=ev.ROOT, help="the checkout (default: this one)")
    parser.add_argument("--thresholds", type=Path, default=ev.THRESHOLDS)
    args = parser.parse_args(argv)
    now = now or dt.datetime.now(dt.UTC)
    root = args.root.resolve()
    try:
        ev.claim_output(args.out)
        sha = ev.checkout(root)
        thresholds = ev.load_thresholds(args.thresholds)
        metrics, details, measured, in_time = build(
            enforcement.read_run(args.e2e_report), sha, thresholds, now
        )
        if ev.checkout(root) != sha:
            raise ev.ProtocolViolation("HEAD moved during the run")
    except ev.EvidenceDefinitionError as error:
        print(f"install: {error}; update scripts/evidence/docs.py. No evidence written", file=sys.stderr)
        return 3
    except ev.ProtocolViolation as error:
        print(f"install: {error}; no evidence written", file=sys.stderr)
        return 2
    ev.write_json(args.out, ev.envelope(metrics, details, measured_on=measured, sha=sha))
    print(f"install: {metrics}")
    return 0 if in_time else 1


if __name__ == "__main__":
    sys.exit(main())
