#!/usr/bin/env python3
"""Platform evidence: the cells of the full CI matrix that passed on this commit.

scripts/readiness_score.py's "platform" dimension: Linux, macOS and Windows, each Python
the SDK supports. (Not called platform.py, which would shadow the standard library's.)

Two parts, both run in CI only, since the matrix runs on GitHub's runners:

- ``--mark DIR --os OS --python PY``, the last step of each sdk.yml `test` cell: writes
  ``DIR/cell-<os>-<python>.json`` naming the cell, the commit it tested, the runner's OS
  and the Python that ran. A step after a failed one does not run, so a marker exists only
  for a cell whose checks all passed; the cell uploads it as an artifact.
- ``--cells DIR``: the evidence job, after the matrix, with every cell's marker downloaded
  into DIR. ``cells_required`` is the full matrix scripts/ci_plan.sh picks for a push
  (whatever this run's event picked, so a pull request's one Linux cell scores 1 of 12);
  ``cells_green`` the required cells with a valid marker.

The protocol (a breach writes nothing and exits 2; 3 when the full matrix lacks Linux,
macOS or Windows): the checkout is clean and every marker names its HEAD; a marker names a
required cell, once, and its runner OS and Python are that cell's; no other file is in DIR.
A complete run writes the evidence and exits 0 when every cell is green, 1 otherwise.

    python scripts/evidence/platform_matrix.py --mark DIR --os ubuntu-latest --python 3.12
    python scripts/evidence/platform_matrix.py --cells "$RUNNER_TEMP/platform-cells"
"""

from __future__ import annotations

import argparse
import json
import os
import platform as host_platform
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gt_evidence as ev  # noqa: E402

DIMENSION = "platform"
PLAN = ev.ROOT / "scripts" / "ci_plan.sh"
# The runner image label's family, and the OS name GitHub's runners report (RUNNER_OS).
FAMILIES = {"ubuntu": "Linux", "macos": "macOS", "windows": "Windows"}
SAFE_LABEL = re.compile(r"[a-z][a-z0-9.-]{0,40}")
SAFE_PYTHON = re.compile(r"3\.\d{1,2}")
MARKER = re.compile(r"cell-([a-z][a-z0-9.-]{0,40})-(3\.\d{1,2})\.json")


def family(label: str) -> str | None:
    return next((name for prefix, name in FAMILIES.items() if label.startswith(prefix)), None)


def required_cells(root: Path, plan: Path = PLAN) -> list[tuple[str, str]]:
    """The full matrix: scripts/ci_plan.sh's choice for a push. EvidenceDefinitionError
    unless it holds Linux, macOS and Windows cells."""
    with tempfile.TemporaryDirectory(prefix="gt-platform-plan-") as scratch:
        output = Path(scratch) / "github_output"
        output.write_text("")
        env = {**os.environ, "EVENT": "push", "GITHUB_OUTPUT": str(output)}
        try:
            done = subprocess.run(
                ["bash", str(plan)],
                cwd=root,
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as error:
            raise ev.ProtocolViolation(f"ci_plan.sh could not run ({type(error).__name__})") from None
        if done.returncode != 0:
            raise ev.ProtocolViolation(f"ci_plan.sh exited {done.returncode}")
        values = dict(line.split("=", 1) for line in output.read_text().splitlines() if "=" in line)
    try:
        include = json.loads(values["matrix"])["include"]
        cells = [(str(cell["os"]), str(cell["python"])) for cell in include]
    except (KeyError, ValueError, TypeError):
        raise ev.EvidenceDefinitionError("ci_plan.sh's full matrix cannot be read") from None
    if len(set(cells)) != len(cells) or not all(
        SAFE_LABEL.fullmatch(o) and SAFE_PYTHON.fullmatch(p) for o, p in cells
    ):
        raise ev.EvidenceDefinitionError("ci_plan.sh's full matrix names a cell twice or oddly")
    families = {family(o) for o, _ in cells}
    if not set(FAMILIES.values()) <= families:
        raise ev.EvidenceDefinitionError(
            f"the full matrix must cover Linux, macOS and Windows, not {families}"
        )
    return cells


def mark(directory: Path, os_label: str, python: str, root: Path) -> Path:
    """The marker of one green cell (the matrix job's last step)."""
    if not SAFE_LABEL.fullmatch(os_label) or not SAFE_PYTHON.fullmatch(python):
        raise ev.ProtocolViolation("not a matrix cell")
    head = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "--verify", "HEAD"], capture_output=True, text=True, check=False
    ).stdout.strip()
    if not ev.SHA.fullmatch(head):
        raise ev.ProtocolViolation("not a git checkout: the commit tested cannot be named")
    path = directory / f"cell-{os_label}-{python}.json"
    if path.exists() or path.is_symlink():
        raise ev.ProtocolViolation(f"{path} exists; a cell is marked once")
    ev.write_json(
        path,
        {
            "os": os_label,
            "python": python,
            "commit": head,
            "runner_os": os.environ.get("RUNNER_OS", ""),
            "python_version": host_platform.python_version(),
        },
    )
    return path


def read_cells(
    directory: Path, sha: str, required: list[tuple[str, str]]
) -> dict[tuple[str, str], dict[str, Any]]:
    """Valid markers by cell; ProtocolViolation for anything else in ``directory``."""
    if directory.is_symlink() or not directory.is_dir():
        raise ev.ProtocolViolation(f"{directory} is not a directory of cell markers")
    found: dict[tuple[str, str], dict[str, Any]] = {}
    for path in sorted(directory.iterdir()):
        named = MARKER.fullmatch(path.name)
        if named is None or path.is_symlink() or not path.is_file():
            raise ev.ProtocolViolation(f"{path.name} is not a cell marker")
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raise ev.IncompleteResult(f"{path.name}: unreadable") from None
        cell = (str(data.get("os")), str(data.get("python")))
        if cell != named.groups():
            raise ev.ProtocolViolation(f"{path.name} names another cell")
        if cell not in required:
            raise ev.ProtocolViolation(f"{path.name}: not a cell of the full matrix")
        if data.get("commit") != sha:
            raise ev.ProtocolViolation(f"{path.name} tested another commit")
        if data.get("runner_os") != family(cell[0]):
            raise ev.ProtocolViolation(f"{path.name} ran on {str(data.get('runner_os'))[:20]!r}")
        version = str(data.get("python_version"))
        if not version.startswith(cell[1] + "."):
            raise ev.ProtocolViolation(f"{path.name} ran Python {version[:12]!r}")
        found[cell] = {"runner_os": data["runner_os"], "python_version": version}
    return found


def build(directory: Path, sha: str, root: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    required = required_cells(root)
    green = read_cells(directory, sha, required)
    metrics = {"cells_green": len(green), "cells_required": len(required)}
    details = {
        "source": "sdk.yml `test` matrix: one marker per cell whose scripts/ci_full.sh passed",
        "required": "scripts/ci_plan.sh, EVENT=push (the full matrix)",
        "cells": [
            {"os": o, "python": p, "green": (o, p) in green, **green.get((o, p), {})} for o, p in required
        ],
    }
    return metrics, details


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument(
        "--mark", type=Path, help="write this cell's marker into DIR (a matrix cell's last step)"
    )
    action.add_argument("--cells", type=Path, help="score the markers in DIR")
    parser.add_argument("--os", dest="os_label", help="with --mark: matrix.os")
    parser.add_argument("--python", help="with --mark: matrix.python")
    parser.add_argument("--out", type=Path, default=ev.EVIDENCE_DIR / f"{DIMENSION}.json")
    parser.add_argument("--root", type=Path, default=ev.ROOT, help="the checkout (default: this one)")
    args = parser.parse_args(argv)
    root = args.root.resolve()
    try:
        if args.mark is not None:
            if not args.os_label or not args.python:
                parser.error("--mark needs --os and --python")
            print(f"platform: marked {mark(args.mark, args.os_label, args.python, root)}")
            return 0
        ev.claim_output(args.out)
        sha = ev.checkout(root)
        metrics, details = build(args.cells, sha, root)
        if ev.checkout(root) != sha:
            raise ev.ProtocolViolation("HEAD moved during the run")
    except ev.EvidenceDefinitionError as error:
        print(
            f"platform: {error}; update scripts/evidence/platform_matrix.py. No evidence written",
            file=sys.stderr,
        )
        return 3
    except ev.ProtocolViolation as error:
        print(f"platform: {error}; no evidence written", file=sys.stderr)
        return 2
    # What failed in the product, for scripts/evidence/gate.py (no gate passes on it).
    details["product_failures"] = ev.metric_failures(DIMENSION, metrics)
    ev.write_json(args.out, ev.envelope(metrics, details, measured_on=ev.today(), sha=sha))
    print(f"platform: {metrics}")
    return 0 if metrics["cells_green"] == metrics["cells_required"] else 1


if __name__ == "__main__":
    sys.exit(main())
