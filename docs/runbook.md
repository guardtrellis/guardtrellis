# Runbook

How work moves through this repo while agents build and a person follows from a phone.
The plan behind it: [GuardTrellis platform plan](https://claude.ai/artifact/JbV9Psg1u7JDv6vB66p34H).

## Roles

- **Owner (Omkar).** Approves wave gates, protected-path changes and anything irreversible.
- **Maintainer (Sahil).** Reviews and signs off; owns publisher accounts and the go-public decision.
- **Builder agents.** One per workstream. Open pull requests; never merge their own.
- **Reviewer agents.** Review a pull request they did not write and post a verdict comment.
- **Integrator.** The one agent that edits shared files: `sdk/pyproject.toml`, `sdk/uv.lock`,
  `sdk/src/guardtrellis/__init__.py`, `sdk/CHANGELOG.md`. Other agents ask for changes there
  in their pull request description.

All agents push with one GitHub identity, so GitHub cannot tell an author from a reviewer.
The hard guarantee is therefore human: protected paths (see `.github/CODEOWNERS`) need a
code owner's approval on the head commit, checked by `scripts/check_protected_paths.py`.

## A pull request is done when

1. It closes one workstream issue item (`Closes #<n>` or `Part of #<n>`).
2. Required checks are green: `sdk / test (ubuntu, 3.12)`, `platform / scripts`, `platform / protected paths`.
3. A reviewer agent has posted `Review verdict: approve` and every comment it raised is answered.
4. If it touches a protected path, a code owner approved its head commit.
5. Its description says what changed, how it was tested, and anything a later workstream must know.

## Branches and merging

- Branch names: `ws<wave>.<n>/<topic>`, for example `ws1.1/detection-pack`.
- Merge commits are allowed only for imports; everything else is squash-merged.
- Rebase on `main` before asking for review. Two branches never edit the same file except
  through the integrator.

## When `main` goes red

Revert first, then fix. The revert needs no review; the fix goes through the normal path.

## Decisions

An agent that needs a call opens or labels an issue `needs-decision`, states its default and
why, and moves on to other work. If nobody answers within 12 hours
(`gates/thresholds.toml`, `[decisions]`), a reversible decision takes the default and the
issue records that it did. An irreversible decision (publishing, deleting, licensing, going
public, spending money) always waits for a person.

## CI and its cost

The repo is private until Wave 4, so Actions minutes are billed (macOS minutes cost ten times
Linux minutes, Windows twice).

| When | What runs |
| --- | --- |
| Every pull request | Linux, Python 3.12: SDK suite, lint, types; platform script tests; protected-path check |
| Push to `main` | Linux, Python 3.11 to 3.14 |
| Nightly, only if `main` changed | Linux 3.11 to 3.14, macOS and Windows on 3.12 |
| Label `full-matrix` on a pull request | The nightly matrix, on demand |

A wave gate needs a green nightly run on the gate commit. Set a spending limit on the org
before relying on this.

## Wave gates

Each wave has one gate issue with its checklist. The gate job posts the output of
`python scripts/readiness_score.py --wave <n> --format markdown`. The next wave starts only
after the owner approves the gate issue in a comment.

## Test quarantine

A test that fails because of the environment, not the code, is listed by node id in
`sdk/tests/quarantine.txt` with a reason and an issue link. Quarantined tests still run and
report, but do not fail the build. The file is a protected path; the list should shrink, never
grow quietly.
