#!/usr/bin/env python3
"""Fail a pull request that changes a protected path without a code owner's approval.

Every rule in .github/CODEOWNERS marks a protected path. A pull request that touches
one passes only when, for each protected file, one of that rule's owners has an
APPROVED review on the pull request's current head commit. Approvals on older commits
do not count, so a change pushed after approval needs a fresh one.

All coding agents share one GitHub identity, so GitHub cannot tell an author agent from
a reviewer agent. Protected paths therefore require a human code owner.

Usage (in CI):
    python scripts/check_protected_paths.py --files files.json --reviews reviews.json --head-sha SHA
where files.json is `gh api repos/{repo}/pulls/{n}/files --paginate` and reviews.json is
`gh api repos/{repo}/pulls/{n}/reviews --paginate`.

This file is a protected path.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class Rule:
    pattern: str
    owners: tuple[str, ...]

    def matches(self, path: str) -> bool:
        pattern = self.pattern
        anchored = pattern.startswith("/")
        pattern = pattern.lstrip("/")
        if pattern.endswith("/"):
            prefix = pattern
            if anchored:
                return path.startswith(prefix)
            return path.startswith(prefix) or f"/{prefix}" in f"/{path}"
        if anchored:
            return fnmatch.fnmatchcase(path, pattern) or path.startswith(pattern + "/")
        name = path.rsplit("/", 1)[-1]
        return fnmatch.fnmatchcase(path, pattern) or fnmatch.fnmatchcase(name, pattern)


def parse_codeowners(text: str) -> list[Rule]:
    rules: list[Rule] = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        pattern, *owners = line.split()
        if not owners:
            raise ValueError(f"CODEOWNERS rule without owners: {raw!r}")
        rules.append(Rule(pattern, tuple(o.lstrip("@").lower() for o in owners)))
    return rules


def owning_rule(rules: list[Rule], path: str) -> Rule | None:
    # As in GitHub's CODEOWNERS, the last matching rule wins.
    match = None
    for rule in rules:
        if rule.matches(path):
            match = rule
    return match


def approvers_on_head(reviews: list[dict], head_sha: str) -> set[str]:
    # Keep each reviewer's latest review; it counts only if it approves the head commit.
    latest: dict[str, dict] = {}
    for review in sorted(reviews, key=lambda r: r.get("submitted_at") or ""):
        login = (review.get("user") or {}).get("login", "").lower()
        if login and review.get("state") in {"APPROVED", "CHANGES_REQUESTED", "DISMISSED"}:
            latest[login] = review
    return {
        login
        for login, review in latest.items()
        if review.get("state") == "APPROVED" and review.get("commit_id") == head_sha
    }


def evaluate(rules: list[Rule], changed: list[str], reviews: list[dict], head_sha: str) -> list[str]:
    approved = approvers_on_head(reviews, head_sha)
    problems = []
    for path in changed:
        rule = owning_rule(rules, path)
        if rule is None:
            continue
        if not approved.intersection(rule.owners):
            owners = ", ".join(f"@{o}" for o in rule.owners)
            problems.append(f"{path} is protected by {rule.pattern}; needs approval from {owners} on {head_sha[:7]}")
    return problems


def changed_paths(files: list[dict]) -> list[str]:
    paths = []
    for entry in files:
        paths.append(entry["filename"])
        if entry.get("previous_filename"):
            paths.append(entry["previous_filename"])
    return paths


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check code owner approval for protected paths.")
    parser.add_argument("--files", type=Path, required=True)
    parser.add_argument("--reviews", type=Path, required=True)
    parser.add_argument("--head-sha", required=True)
    parser.add_argument("--codeowners", type=Path, default=ROOT / ".github" / "CODEOWNERS")
    args = parser.parse_args(argv)
    rules = parse_codeowners(args.codeowners.read_text())
    problems = evaluate(
        rules,
        changed_paths(json.loads(args.files.read_text())),
        json.loads(args.reviews.read_text()),
        args.head_sha,
    )
    if problems:
        print("Protected paths changed without a code owner's approval on the head commit:")
        for problem in problems:
            print(f"  - {problem}")
        return 1
    print("Protected paths: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
