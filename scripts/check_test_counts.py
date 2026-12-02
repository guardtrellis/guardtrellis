#!/usr/bin/env python3
"""Stop test counts from dropping silently.

Collects each suite's tests and compares the count with the committed baseline in
gates/test_counts.json (a protected path):

  - fewer tests than the baseline fails, unless the baseline was lowered in the same change
    with a `reason` for that suite that the base revision did not have;
  - lowering a baseline without such a reason fails, even if no test was lost yet;
  - more tests than the baseline passes, with a reminder to raise the baseline so the new
    tests are protected too;
  - a suite without a baseline, or a baseline for an unknown suite, fails.

Suites (more join as the arms land; each arm adds its own count command here):
  sdk        the SDK suite, collected from sdk/ with its pytest configuration
  platform   tests/platform (the gate scripts)
  structure  tests/structure (these guards)

Collection runs `<python> -m pytest --collect-only` with the interpreter running this
script, so run it from the SDK's environment (uv run), on Linux and Python 3.12 as CI does:
optional extras and the Python version decide which test modules exist.

Usage:
  uv run --frozen --project sdk python scripts/check_test_counts.py --base HEAD^1
  python scripts/check_test_counts.py --counts counts.json     # counts collected elsewhere

`--base` names the revision the change is measured against (in CI the parent commit: on a
pull request, the base branch side of the merge commit). Without it, lowering is not
checked. Exit codes: 0 pass, 1 a drop or an unexplained lowering, 2 the guard could not run.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BASELINE = Path("gates") / "test_counts.json"


@dataclass(frozen=True)
class Suite:
    cwd: str  # relative to the repo root
    args: tuple[str, ...]


SUITES: dict[str, Suite] = {
    "sdk": Suite("sdk", ()),
    "platform": Suite(".", ("tests/platform",)),
    "structure": Suite(".", ("tests/structure",)),
}

_COLLECTED = re.compile(r"^(?:(\d+)/\d+|(\d+)) tests? collected\b")
_NONE_COLLECTED = re.compile(r"^no tests collected\b")


class GuardError(Exception):
    """The guard cannot run; it fails closed (exit 2)."""


@dataclass(frozen=True)
class Entry:
    count: int
    reason: str | None


def parse_baseline(text: str, where: str) -> dict[str, Entry]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as error:
        raise GuardError(f"{where} is not valid JSON: {error}") from error
    if not isinstance(data, dict) or not isinstance(data.get("suites"), dict):
        raise GuardError(f"{where} must be an object with a `suites` object")
    unknown = set(data) - {"description", "suites"}
    if unknown:
        raise GuardError(f"{where} has unknown keys: {sorted(unknown)}")
    entries: dict[str, Entry] = {}
    for name, entry in data["suites"].items():
        if (
            not isinstance(entry, dict)
            or not set(entry) <= {"count", "reason"}
            or "count" not in entry
        ):
            raise GuardError(f"{where}: suites.{name} must have a count and may have a reason")
        count, reason = entry["count"], entry.get("reason")
        if type(count) is not int or count < 0:
            raise GuardError(f"{where}: suites.{name}.count must be a whole number")
        if reason is not None and (not isinstance(reason, str) or not reason.strip()):
            raise GuardError(f"{where}: suites.{name}.reason must be a non-empty string")
        entries[name] = Entry(count, reason.strip() if reason else None)
    return entries


def read_base_baseline(root: Path, base: str) -> dict[str, Entry] | None:
    """The baseline at `base`, or None when the file did not exist there yet."""

    def git(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True)

    if git("rev-parse", "--verify", "--quiet", f"{base}^{{commit}}").returncode != 0:
        raise GuardError(
            f"cannot read base revision {base!r}; fetch enough history (fetch-depth: 2)"
        )
    spec = f"{base}:{BASELINE.as_posix()}"
    if git("cat-file", "-e", spec).returncode != 0:
        return None
    shown = git("show", spec)
    if shown.returncode != 0:
        raise GuardError(f"cannot read {spec}: {shown.stderr.strip()}")
    return parse_baseline(shown.stdout, spec)


def parse_collected(output: str) -> int:
    """The count in pytest's closing summary line (the last one that is a summary)."""
    for line in reversed(output.splitlines()):
        if _NONE_COLLECTED.match(line):
            return 0
        found = _COLLECTED.match(line)
        if found:
            return int(found.group(1) or found.group(2))
    raise GuardError("pytest printed no 'N tests collected' summary")


def collect(root: Path, name: str, python: str) -> int:
    suite = SUITES[name]
    command = [
        python,
        "-m",
        "pytest",
        "--collect-only",
        "-q",
        "-p",
        "no:cacheprovider",
        *suite.args,
    ]
    result = subprocess.run(command, cwd=root / suite.cwd, capture_output=True, text=True)
    output = result.stdout + result.stderr
    if result.returncode not in (0, 5):  # 5: no tests collected
        tail = "\n".join(output.strip().splitlines()[-15:])
        raise GuardError(f"collecting {name} failed (exit {result.returncode}):\n{tail}")
    return parse_collected(output)


@dataclass
class Outcome:
    failures: list[str]
    notes: list[str]
    reminders: list[str]


def compare(
    collected: Mapping[str, int],
    baseline: Mapping[str, Entry],
    base: Mapping[str, Entry] | None,
) -> Outcome:
    failures: list[str] = []
    notes: list[str] = []
    reminders: list[str] = []
    where = BASELINE.as_posix()
    for name in sorted(set(baseline) - set(collected)):
        failures.append(f"{name}: has a baseline in {where} but no suite collects it")
    for name in sorted(set(collected) - set(baseline)):
        failures.append(
            f"{name}: {collected[name]} tests collected but no baseline; "
            f'add "{name}": {{"count": {collected[name]}}} to {where}'
        )
    for name in sorted(set(collected) & set(baseline)):
        got, entry = collected[name], baseline[name]
        previous = base.get(name) if base is not None else None
        lowered_by = previous.count - entry.count if previous is not None else 0
        explained = (
            entry.reason is not None and previous is not None and entry.reason != previous.reason
        )
        if lowered_by > 0 and not explained:
            failures.append(
                f"{name}: baseline lowered from {entry.count + lowered_by} to {entry.count} "
                f"without a new reason; set suites.{name}.reason in {where} to say why tests "
                f"were removed"
            )
        if got < entry.count:
            failures.append(
                f"{name}: {got} tests collected, baseline {entry.count}. Restore the "
                f"{entry.count - got} missing test(s), or lower suites.{name}.count to {got} in "
                f"{where} in this change with a reason"
            )
        elif got > entry.count:
            reminders.append(
                f"{name}: {got} tests collected, baseline {entry.count}; raise suites.{name}.count "
                f"to {got} in {where} so the new tests are protected too"
            )
        else:
            notes.append(f"{name}: {got} tests, as the baseline says")
        if lowered_by > 0 and explained and got >= entry.count:
            notes.append(f"{name}: baseline lowered by {lowered_by}: {entry.reason}")
    return Outcome(failures, notes, reminders)


def _annotate(kind: str, message: str) -> str:
    return f"::{kind}::{message}" if os.environ.get("GITHUB_ACTIONS") == "true" else message


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Stop test counts from dropping silently.")
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--base", help="revision to measure the change against (CI: HEAD^1)")
    parser.add_argument("--counts", type=Path, help="JSON {suite: count} instead of collecting")
    parser.add_argument("--python", default=sys.executable, help="interpreter that runs pytest")
    args = parser.parse_args(argv)
    root = args.root.resolve()
    try:
        path = root / BASELINE
        if not path.is_file():
            raise GuardError(f"{BASELINE.as_posix()} is missing")
        baseline = parse_baseline(path.read_text(encoding="utf-8"), BASELINE.as_posix())
        base = read_base_baseline(root, args.base) if args.base else None
        if args.counts:
            raw = json.loads(args.counts.read_text(encoding="utf-8"))
            if not isinstance(raw, dict) or not all(type(v) is int for v in raw.values()):
                raise GuardError(f"{args.counts} must map suite names to whole numbers")
            collected = dict(raw)
        else:
            collected = {name: collect(root, name, args.python) for name in SUITES}
    except (GuardError, OSError, json.JSONDecodeError) as error:
        print(_annotate("error", f"check_test_counts: cannot run: {error}"), file=sys.stderr)
        return 2
    outcome = compare(collected, baseline, base)
    for note in outcome.notes:
        print(note)
    for reminder in outcome.reminders:
        print(_annotate("notice", reminder))
    for failure in outcome.failures:
        print(_annotate("error", failure))
    if not args.base:
        print("(no --base given: lowering the baseline was not checked)")
    return 1 if outcome.failures else 0


if __name__ == "__main__":
    sys.exit(main())
