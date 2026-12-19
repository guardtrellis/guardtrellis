#!/usr/bin/env python3
"""Stop test counts from dropping silently.

Collects each suite and compares two numbers with the committed baseline in
gates/test_counts.json (a protected path): `count`, the tests pytest collected, and
`skipped`, how many of them are skipped or xfailed at collection (skip and xfail marks,
skipif and xfail conditions, quarantine entries, and marks a conftest adds).

  - Both must equal the baseline exactly. More tests fail until the baseline is raised,
    so no slack builds up for a later deletion to hide in; fewer skips fail until the
    baseline is lowered.
  - Fewer tests, or more skipped ones, is a drop. It passes only when the baseline moves
    with it, in the same change, with a `reason` for that suite that the base did not have.
  - A suite without a baseline, a baseline for an unknown suite, a collection error and an
    unreadable base all fail closed.

"The same change" is measured from a base revision:
  - default (local runs): the merge base of HEAD with the trunk (--trunk, feat/platform);
  - --github (CI): a pull request from the merge base with its base branch, a push from
    the commit before it (GT_PUSH_BEFORE, github.event.before), a new branch from its
    merge base with the default branch (GT_DEFAULT_BRANCH); anything else fails closed;
  - --base REV: that revision.

Counts come from pytest itself, never from its printed output: a small plugin, loaded into
a separate `python -m pytest --collect-only` process, writes every collected node id and its
skip state to a file this script creates, tagged with a random nonce. Printed output,
a fake summary line included, cannot change the count, and clumsy tampering with the file
fails closed. Code running in the same process can still rewrite the file deliberately,
and a test that calls pytest.skip() at run time is only visible when tests run: review,
and the protected conftest and pytest configuration files, are the control there.

Suites (each arm adds its own count command here when it lands):
  sdk        the SDK suite, collected from sdk/ with its own pytest configuration
  platform   tests/platform (the gate scripts)
  structure  tests/structure (these guards)

Run it from the SDK's environment, on Linux and Python 3.12 as CI does: optional extras
and the Python version decide which test modules exist.
  uv run --frozen --project sdk python scripts/check_test_counts.py
Exit codes: 0 pass, 1 a drop or a baseline out of step, 2 the guard could not run.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import subprocess
import sys
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BASELINE = Path("gates") / "test_counts.json"
TRUNK = "feat/platform"
ZERO_SHA = "0" * 40
PLUGIN_NAME = "_gt_test_count_plugin"

# Loaded into the collecting pytest process with -p. It writes once, with exclusive
# create, so a file that already exists (something else wrote it) makes collection fail.
PLUGIN_SOURCE = """
import json
import os


def pytest_collection_finish(session):
    from _pytest.skipping import evaluate_skip_marks, evaluate_xfail_marks

    items = []
    for item in session.items:
        if evaluate_skip_marks(item) is not None:
            state = "skip"
        elif evaluate_xfail_marks(item) is not None:
            state = "xfail"
        else:
            state = "run"
        items.append([item.nodeid, state])
    with open(os.environ["GT_COUNT_OUT"], "x", encoding="utf-8") as handle:
        json.dump({"nonce": os.environ["GT_COUNT_NONCE"], "items": items}, handle)
"""


@dataclass(frozen=True)
class Suite:
    cwd: str  # relative to the repo root
    args: tuple[str, ...]


SUITES: dict[str, Suite] = {
    "sdk": Suite("sdk", ()),
    "platform": Suite(".", ("tests/platform",)),
    "structure": Suite(".", ("tests/structure",)),
    "arms": Suite(".", ("tests/arms",)),
}


class GuardError(Exception):
    """The guard cannot run; it fails closed (exit 2)."""


@dataclass(frozen=True)
class Counts:
    count: int
    skipped: int


@dataclass(frozen=True)
class Entry:
    count: int
    skipped: int
    reason: str | None
    # Tests whose skip state depends on the machine (root, a local corpus, an environment
    # variable), node id -> why. Counted in `count`, left out of `skipped`.
    varies: Mapping[str, str] = field(default_factory=dict)


def _whole(value: object) -> bool:
    return type(value) is int and value >= 0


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
        if not isinstance(entry, dict) or set(entry) - {"reason", "varies"} != {"count", "skipped"}:
            raise GuardError(
                f"{where}: suites.{name} must have count and skipped, and may have a reason "
                f"and varies"
            )
        count, skipped, reason = entry["count"], entry["skipped"], entry.get("reason")
        if not _whole(count) or not _whole(skipped) or skipped > count:
            raise GuardError(f"{where}: suites.{name}: count and skipped must be whole numbers")
        if reason is not None and (not isinstance(reason, str) or not reason.strip()):
            raise GuardError(f"{where}: suites.{name}.reason must be a non-empty string")
        varies = entry.get("varies", {})
        if not isinstance(varies, dict) or not all(
            isinstance(node, str) and node.strip() and isinstance(why, str) and why.strip()
            for node, why in varies.items()
        ):
            raise GuardError(
                f"{where}: suites.{name}.varies must map test node ids to why their skip "
                f"depends on the machine"
            )
        entries[name] = Entry(count, skipped, reason.strip() if reason else None, dict(varies))
    return entries


# --- the base revision ----------------------------------------------------------------------


def _git(root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True)


def _commit(root: Path, revision: str) -> str:
    found = _git(root, "rev-parse", "--verify", "--quiet", f"{revision}^{{commit}}")
    if found.returncode != 0:
        raise GuardError(f"cannot read revision {revision!r}; fetch the history (fetch-depth: 0)")
    return found.stdout.strip()


def _merge_base(root: Path, other: str) -> str:
    _commit(root, other)
    found = _git(root, "merge-base", "HEAD", other)
    if found.returncode != 0:
        raise GuardError(f"HEAD and {other!r} have no merge base")
    return found.stdout.strip()


def _first_ref(root: Path, *candidates: str) -> str:
    for candidate in candidates:
        verify = _git(root, "rev-parse", "--verify", "--quiet", f"{candidate}^{{commit}}")
        if verify.returncode == 0:
            return candidate
    raise GuardError(f"cannot find {' or '.join(map(repr, candidates))}; pass --base")


def github_base(root: Path, env: Mapping[str, str]) -> str:
    event = env.get("GITHUB_EVENT_NAME", "")
    if event == "pull_request":
        base_ref = env.get("GITHUB_BASE_REF", "")
        if not base_ref:
            raise GuardError("pull_request without GITHUB_BASE_REF")
        return _merge_base(root, f"origin/{base_ref}")
    if event == "push":
        before = env.get("GT_PUSH_BEFORE", "")
        if before == ZERO_SHA:
            default = env.get("GT_DEFAULT_BRANCH", "")
            if not default:
                raise GuardError("a new branch was pushed but GT_DEFAULT_BRANCH is not set")
            return _merge_base(root, f"origin/{default}")
        if len(before) != 40:
            raise GuardError("push without GT_PUSH_BEFORE (github.event.before)")
        return _commit(root, before)
    raise GuardError(f"no base for the {event or 'unknown'!r} event; pass --base")


def read_base_baseline(root: Path, base: str) -> dict[str, Entry] | None:
    """The baseline at `base`, or None when the file did not exist there yet."""
    spec = f"{base}:{BASELINE.as_posix()}"
    if _git(root, "cat-file", "-e", spec).returncode != 0:
        return None
    shown = _git(root, "show", spec)
    if shown.returncode != 0:
        raise GuardError(f"cannot read {spec}: {shown.stderr.strip()}")
    return parse_baseline(shown.stdout, spec)


# --- collecting --------------------------------------------------------------------------------


def collect(root: Path, name: str, python: str) -> list[tuple[str, str]]:
    suite = SUITES[name]
    with tempfile.TemporaryDirectory(prefix="gt-count-") as scratch:
        plugin_dir = Path(scratch) / "plugin"
        plugin_dir.mkdir()
        (plugin_dir / f"{PLUGIN_NAME}.py").write_text(PLUGIN_SOURCE, encoding="utf-8")
        out = Path(scratch) / "collected.json"
        nonce = secrets.token_hex(16)
        env = dict(os.environ)
        env["PYTHONPATH"] = os.pathsep.join(filter(None, [str(plugin_dir), env.get("PYTHONPATH")]))
        env["GT_COUNT_OUT"] = str(out)
        env["GT_COUNT_NONCE"] = nonce
        command = [
            python, "-m", "pytest", "--collect-only", "-q",
            "-p", "no:cacheprovider", "-p", PLUGIN_NAME, *suite.args,
        ]  # fmt: skip
        result = subprocess.run(
            command, cwd=root / suite.cwd, env=env, capture_output=True, text=True
        )
        if result.returncode != 0:
            tail = "\n".join((result.stdout + result.stderr).strip().splitlines()[-15:])
            raise GuardError(f"collecting {name} failed (exit {result.returncode}):\n{tail}")
        try:
            data = json.loads(out.read_text(encoding="utf-8"))
            if data["nonce"] != nonce:
                raise ValueError("nonce")
            items = [(str(node), str(state)) for node, state in data["items"]]
        except (OSError, ValueError, KeyError, TypeError) as error:
            raise GuardError(
                f"collecting {name}: the count file is unreadable ({error!r})"
            ) from error
    if any(state not in ("run", "skip", "xfail") for _node, state in items):
        raise GuardError(f"collecting {name}: unknown item state")
    return items


def tally(items: list[tuple[str, str]], varies: Mapping[str, str]) -> Counts:
    """Every collected test counts; skipped ones count unless their skip depends on the
    machine (listed under varies)."""
    skipped = sum(state != "run" and node not in varies for node, state in items)
    return Counts(len(items), skipped)


# --- comparing ---------------------------------------------------------------------------------


@dataclass
class Outcome:
    failures: list[str]
    notes: list[str]


def compare(
    collected: Mapping[str, Counts],
    baseline: Mapping[str, Entry],
    base: Mapping[str, Entry] | None,
) -> Outcome:
    failures: list[str] = []
    notes: list[str] = []
    where = BASELINE.as_posix()
    for name in sorted(set(baseline) - set(collected)):
        failures.append(f"{name}: has a baseline in {where} but no suite collects it")
    for name in sorted(set(collected) - set(baseline)):
        got = collected[name]
        failures.append(
            f"{name}: {got.count} tests collected but no baseline; add "
            f'"{name}": {{"count": {got.count}, "skipped": {got.skipped}}} to {where}'
        )
    for name in sorted(set(collected) & set(baseline)):
        got, entry = collected[name], baseline[name]
        previous = base.get(name) if base is not None else None
        explained = (
            entry.reason is not None and previous is not None and entry.reason != previous.reason
        )
        if previous is not None and not explained:
            if entry.count < previous.count:
                failures.append(
                    f"{name}: baseline lowered from {previous.count} to {entry.count} without "
                    f"a new reason; set suites.{name}.reason in {where} to say why tests were "
                    f"removed"
                )
            gained = sorted(set(entry.varies) - set(previous.varies))
            if gained:
                failures.append(
                    f"{name}: varies gained {len(gained)} test(s) without a new reason; set "
                    f"suites.{name}.reason in {where} to say why their skips depend on the machine"
                )
            if entry.skipped > previous.skipped:
                failures.append(
                    f"{name}: skipped baseline raised from {previous.skipped} to "
                    f"{entry.skipped} without a new reason; set suites.{name}.reason in {where} "
                    f"to say why tests are skipped"
                )
        if got.count < entry.count:
            failures.append(
                f"{name}: {got.count} tests collected, baseline {entry.count}. Restore the "
                f"{entry.count - got.count} missing test(s), or lower suites.{name}.count to "
                f"{got.count} in {where} in this change with a reason"
            )
        elif got.count > entry.count:
            failures.append(
                f"{name}: {got.count} tests collected, baseline {entry.count}; raise "
                f"suites.{name}.count to {got.count} in {where} so the new tests are protected"
            )
        if got.skipped > entry.skipped:
            failures.append(
                f"{name}: {got.skipped} tests skipped or xfailed at collection, baseline "
                f"{entry.skipped}. Un-skip them, or raise suites.{name}.skipped to "
                f"{got.skipped} in {where} in this change with a reason"
            )
        elif got.skipped < entry.skipped:
            failures.append(
                f"{name}: {got.skipped} tests skipped or xfailed at collection, baseline "
                f"{entry.skipped}; lower suites.{name}.skipped to {got.skipped} in {where}"
            )
        if got == Counts(entry.count, entry.skipped):
            notes.append(f"{name}: {got.count} tests ({got.skipped} skipped), as the baseline says")
        if explained and previous is not None and entry != previous:
            notes.append(f"{name}: baseline changed in this change: {entry.reason}")
    return Outcome(failures, notes)


def _annotate(kind: str, message: str) -> str:
    return f"::{kind}::{message}" if os.environ.get("GITHUB_ACTIONS") == "true" else message


def _read_counts(path: Path) -> dict[str, Counts]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    counts: dict[str, Counts] = {}
    for name, value in raw.items() if isinstance(raw, dict) else []:
        if not isinstance(value, dict) or not _whole(value.get("count")):
            raise GuardError(f"{path}: {name} needs whole-number count and skipped")
        if not _whole(value.get("skipped")):
            raise GuardError(f"{path}: {name} needs whole-number count and skipped")
        counts[name] = Counts(value["count"], value["skipped"])
    if not counts:
        raise GuardError(f"{path} must map suite names to counts")
    return counts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Stop test counts from dropping silently.")
    parser.add_argument("--root", type=Path, default=ROOT)
    where = parser.add_mutually_exclusive_group()
    where.add_argument("--base", help="the revision the change is measured from")
    where.add_argument("--github", action="store_true", help="take the base from the event")
    parser.add_argument("--trunk", default=TRUNK, help=f"default base: merge base with {TRUNK}")
    parser.add_argument("--counts", type=Path, help="JSON {suite: {count, skipped}} (tests)")
    parser.add_argument("--python", default=sys.executable, help="interpreter that runs pytest")
    args = parser.parse_args(argv)
    root = args.root.resolve()
    try:
        path = root / BASELINE
        if not path.is_file():
            raise GuardError(f"{BASELINE.as_posix()} is missing")
        baseline = parse_baseline(path.read_text(encoding="utf-8"), BASELINE.as_posix())
        if args.base:
            base = _commit(root, args.base)
        elif args.github:
            base = github_base(root, os.environ)
        else:
            base = _merge_base(root, _first_ref(root, args.trunk, f"origin/{args.trunk}"))
        base_entries = read_base_baseline(root, base)
        stale: list[str] = []
        if args.counts:
            collected = _read_counts(args.counts)
        else:
            collected = {}
            for name in SUITES:
                items = collect(root, name, args.python)
                varies = baseline[name].varies if name in baseline else {}
                nodes = {node for node, _state in items}
                stale += [
                    f"{name}: {node} is listed under varies but not collected; remove it"
                    for node in sorted(set(varies) - nodes)
                ]
                collected[name] = tally(items, varies)
    except (GuardError, OSError, json.JSONDecodeError) as error:
        print(_annotate("error", f"check_test_counts: cannot run: {error}"), file=sys.stderr)
        return 2
    outcome = compare(collected, baseline, base_entries)
    outcome.failures.extend(stale)
    print(f"Measured from {base[:12]}.")
    if base_entries is None:
        print(
            _annotate(
                "warning",
                f"{base[:12]} has no {BASELINE.as_posix()}, so lowering was not checked; "
                f"measure from a revision that has one (--trunk or --base)",
            )
        )
    for note in outcome.notes:
        print(note)
    for failure in outcome.failures:
        print(_annotate("error", failure))
    return 1 if outcome.failures else 0


if __name__ == "__main__":
    sys.exit(main())
