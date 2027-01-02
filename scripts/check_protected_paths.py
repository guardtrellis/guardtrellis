#!/usr/bin/env python3
"""Fail a pull request that changes a protected path without a code owner's approval.

Every rule in .github/CODEOWNERS except the catch-all `*` marks a protected path. The
catch-all names the default owners, who are asked to review; it protects nothing on its own.
A pull request that touches
one passes only when, for each protected file, one of that rule's owners has an
APPROVED review on the pull request's current head commit. Approvals on older commits
do not count, so a change pushed after approval needs a fresh one.

All coding agents act as one GitHub identity, so GitHub cannot tell an author agent from
a reviewer agent. Protected paths therefore require a human code owner.

Usage (in CI, .github/workflows/protected-paths.yml):
    python scripts/check_protected_paths.py --files files.json --reviews reviews.json \
        --head-sha SHA --expected-count N
where files.json and reviews.json are the flattened `gh api ... --paginate --slurp` lists.
It fails closed (exit 2) on an empty, truncated or inconsistent file list, and on bad input.
Owners must be users: an @org/team owner never matches an approval, so it fails closed.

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


# The pull request files API lists at most 3,000 files; a list that long may be truncated.
API_FILE_LIMIT = 3000


class CheckError(ValueError):
    """The inputs cannot be trusted; the check fails closed."""


@dataclass(frozen=True)
class Rule:
    pattern: str
    owners: tuple[str, ...]

    def matches(self, path: str) -> bool:
        # gitignore-style semantics, as GitHub uses for CODEOWNERS:
        # - a slash at the start or in the middle anchors the pattern at the repo root;
        # - otherwise it matches a file or directory of that name at any depth;
        # - a match on a directory covers everything beneath it.
        pattern = self.pattern
        directory_only = pattern.endswith("/")
        pattern = pattern.strip("/")
        anchored = self.pattern.startswith("/") or "/" in pattern
        parts = path.split("/")
        if anchored:
            depth = pattern.count("/") + 1
            head = "/".join(parts[:depth])
            if not fnmatch.fnmatchcase(head, pattern):
                return False
            return len(parts) > depth or not directory_only
        for i, part in enumerate(parts):
            if fnmatch.fnmatchcase(part, pattern):
                is_last = i == len(parts) - 1
                if not (directory_only and is_last):
                    return True
        return False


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


# Default ownership: requests review, protects nothing. Keep it as the first rule, so every
# protected path after it wins in GitHub's last-match order too.
CATCH_ALL = "*"


def owning_rule(rules: list[Rule], path: str) -> Rule | None:
    # As in GitHub's CODEOWNERS, the last matching rule wins; the catch-all never protects.
    match = None
    for rule in rules:
        if rule.pattern != CATCH_ALL and rule.matches(path):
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


def changed_paths(files: list[dict], expected_count: int | None = None) -> list[str]:
    if not isinstance(files, list) or not files:
        raise CheckError("no changed files reported; refusing to pass an empty list")
    if len(files) >= API_FILE_LIMIT:
        raise CheckError(f"{len(files)} files listed; the API truncates at {API_FILE_LIMIT}, so the list may be incomplete")
    if expected_count is not None and len(files) != expected_count:
        raise CheckError(f"API listed {len(files)} files but the pull request reports {expected_count}")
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
    parser.add_argument("--expected-count", type=int, help="The pull request's changed_files count")
    args = parser.parse_args(argv)
    try:
        rules = parse_codeowners(args.codeowners.read_text())
        reviews = json.loads(args.reviews.read_text())
        if not isinstance(reviews, list):
            raise CheckError("reviews must be a JSON list")
        changed = changed_paths(json.loads(args.files.read_text()), args.expected_count)
        problems = evaluate(rules, changed, reviews, args.head_sha)
    except (CheckError, ValueError, KeyError, TypeError) as error:
        print(f"Protected paths: cannot check ({error}); failing closed.")
        return 2
    if problems:
        print("Protected paths changed without a code owner's approval on the head commit:")
        for problem in problems:
            print(f"  - {problem}")
        return 1
    print("Protected paths: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
