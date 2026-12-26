"""Combine native install.py reports for a single build revision.

Each report must contain the before and after controls. Missing systems stay missing.
Never pool times across commits or silently pick the fastest of multiple attempts.
These timings start with a prebuilt archive and exclude download and attestation.

    python scripts/evidence/install_matrix.py --out "$out/install.json" "$in"/*/install.json
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import math
import re
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packaging"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check_version  # noqa: E402
import gt_evidence as ev  # noqa: E402
import gt_targets  # noqa: E402

SYSTEMS = {"darwin": "macos", "linux": "linux", "windows": "windows"}


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ev.ProtocolViolation(message)


def check_success(data: dict[str, Any], system: str, limit: float) -> float:
    """Only a timed, verified block between successful clean prompts earns credit."""
    metrics, details = data["metrics"], data["details"]
    run = details["run"]
    digest = details["archive_sha256"]
    require(
        isinstance(digest, str) and bool(re.fullmatch("[0-9a-f]{64}", digest)),
        "missing archive digest",
    )
    key, flags = (
        ("install_ps1", "-Offline -SkipAttestation")
        if system == "windows"
        else ("install_sh", "--offline --skip-attestation")
    )
    require(
        run[key] == f"pinned SHA256SUMS, {flags}"
        and run["host"] == "claude-code"
        and run["blocked"] is True
        and run["benign_before_and_after"] is True
        and run["python_probe"] == "Python and uv absent before and after"
        and metrics["no_python_required"] is True,
        "installer, Python-free probe or prompt controls disagree",
    )
    entries = metrics["install_to_block_seconds"]
    elapsed = run["seconds"]
    require(
        type(elapsed) in (float, int)
        and math.isfinite(elapsed)
        and 0 < elapsed < limit
        and type(entries[system]) in (float, int)
        and entries == {system: elapsed},
        "invalid, out-of-budget or inconsistent duration",
    )
    return float(elapsed)


def combine(paths: list[Path], root: Path) -> dict[str, Any]:
    sha = ev.checkout(root)
    thresholds = ev.load_thresholds(root / "gates/thresholds.toml")
    limit = thresholds["install"]["max_seconds"]
    config = gt_targets.load(root / "packaging/targets.toml")
    version = check_version.app_version(root)
    today = oldest = ev.today()
    records: dict[str, dict[str, Any]] = {}
    times: dict[str, float] = {}
    failures = []
    require(bool(paths), "no native results supplied")
    for path in paths:
        require(not path.is_symlink() and path.is_file(), "expected regular result files")
        with path.open("rb") as source:
            raw = source.read(128_001)
        require(len(raw) <= 128_000, "oversized install result")
        data = json.loads(raw)
        metrics, details = data["metrics"], data["details"]
        require(data["commit"] == sha and details["version"] == version, "other commit or version")
        target = config.targets[details["target"]]
        system = SYSTEMS[target.os]
        require(system not in records, "more than one result for one OS")
        require(
            details["not_measured"] == sorted(set(SYSTEMS.values()) - {system}),
            "the result must describe one OS",
        )
        day = dt.date.fromisoformat(data["measured_on"])
        require(0 <= (today - day).days <= thresholds["evidence"]["max_age_days"], "invalid age")
        oldest = min(day, oldest)
        problems = details["product_failures"]
        require(isinstance(problems, list), "invalid product failure record")
        records[system] = {
            "target": target.name,
            "measured_on": day.isoformat(),
            "report_sha256": hashlib.sha256(raw).hexdigest(),
        }
        if problems:
            require(
                all(isinstance(item, str) and item for item in problems)
                and metrics["no_python_required"] is False
                and metrics["install_to_block_seconds"] == {},
                "a failed run cannot supply a timing",
            )
            failures.append(f"{system}: {len(problems)} installer failure(s), see native result")
        else:
            times[system] = check_success(data, system, limit)
            records[system]["archive_sha256"] = details["archive_sha256"]
    require(ev.checkout(root) == sha, "checkout changed during aggregation")
    return ev.envelope(
        {"install_to_block_seconds": times, "no_python_required": not failures},
        {
            "scope": "offline install and hook controls, excludes download and attestation",
            "native": records,
            "not_measured": sorted(set(SYSTEMS.values()) - records.keys()),
            "product_failures": sorted(failures),
        },
        measured_on=oldest,
        sha=sha,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("reports", type=Path, nargs="+")
    parser.add_argument("--root", type=Path, default=ev.ROOT)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        require(not args.out.exists() and not args.out.is_symlink(), "choose a new output path")
        result = combine(args.reports, args.root.resolve())
        ev.write_json(args.out, result)
    except ev.ProtocolViolation as error:
        print(f"install matrix: {error}", file=sys.stderr)
        return 2
    except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError):
        print("install matrix: invalid input or output", file=sys.stderr)
        return 2
    print("install matrix:", result["metrics"], "missing:", result["details"]["not_measured"])
    return 1 if result["details"]["product_failures"] else 0


if __name__ == "__main__":
    sys.exit(main())
