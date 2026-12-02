# Runbook

How work moves through this repo while agents build and a person follows from a phone.
The plan behind it: [GuardTrellis platform plan](https://claude.ai/artifact/JbV9Psg1u7JDv6vB66p34H).

## Where the work lives

The platform is built in guardtrellis/guardtrellis itself, so the SDK keeps its history (decided
2 Dec 2026). The SDK moved into `sdk/` in one pure-rename commit on top of `main` at e45c759.

**Local phase.** Until the owner says the work is ready, nothing is pushed: not branches, not
pull requests, not comments. Builder and reviewer agents work on local `feat/*` branches.
Reviews are written to files outside the repo and summarised in the pull requests when they
open. The trunk is `feat/platform` (`main` at e45c759); workstream branches stack on it as they
would as pull requests.

## Roles

- **Owner (Omkar).** Approves wave gates, protected-path changes and anything irreversible.
- **Maintainer (Sahil).** Reviews and signs off; owns publisher accounts. Only Sahil can update
  `main` (repository ruleset "Main updates by Sahil only").
- **Code owners.** Sahil, GhagSagar23 and Omkar own every file (`.github/CODEOWNERS`); any one
  of them can approve.
- **Builder agents.** One per workstream. Open pull requests; never merge their own.
- **Reviewer agents.** Review a pull request they did not write and post a verdict comment.
- **Integrator.** The one agent that edits shared files: `sdk/pyproject.toml`, `sdk/uv.lock`,
  `sdk/src/guardtrellis/__init__.py`, `sdk/CHANGELOG.md`. Other agents ask for changes there
  in their pull request description.

Agents act on GitHub as the owner's account, so pull requests and comments they open show as
Omkar's, and GitHub does not let an author approve their own pull request. The hard guarantee
is therefore human: protected paths need a code owner's approval on the head commit, which in
practice means Sahil or GhagSagar23, or the owner merging as an admin.

- **Primary control:** a ruleset on `feat/platform` with "Require review from Code Owners".
  This repo is public, so rulesets cost nothing. Set it up before the first push.
- **Second control:** the `protected paths` check (`.github/workflows/protected-paths.yml`).
  It runs through `pull_request_target`, which always takes the workflow from the default
  branch, `main`. `main` does not have it, so it cannot run on pull requests into
  `feat/platform`; public repos also block `pull_request_target` by default from 2 December
  2026. It stays as a script for local checks until it is replaced or allowed (see "Before the
  first push").
- **Until branch protection exists:** agents never merge a pull request that touches a
  protected path, whatever the check says; the owner merges those. This also covers a gap no
  check can close: required checks match by name, so a pull request could add its own job
  called `protected paths`.
- **When the check does not turn green after an approval:** an approval re-runs it through
  `protected-paths-rerun.yml`, except when the first run is still going, the run is older
  than 30 days, or the pull request comes from Dependabot (read-only token). In those cases,
  re-run `protected-paths` by hand from the pull request's Checks tab.

## A pull request is done when

1. It closes one workstream issue item (`Closes #<n>` or `Part of #<n>`).
2. Required checks are green. Branch protection matches these names exactly:
   `test (ubuntu-latest, 3.12)` (sdk), `scripts` (platform) and `protected paths`.
3. A reviewer agent has posted `Review verdict: approve` and every comment it raised is answered.
4. If it touches a protected path, a code owner approved its head commit.
5. Its description says what changed, how it was tested, and anything a later workstream must know.

## Branches and merging

- Branch names must match the repository's naming ruleset,
  `^(feat|fix|docs|chore|ci|release|test|refactor|perf)/.+`. Workstreams use
  `feat/ws<wave>.<n>-<topic>`, for example `feat/ws1.1-detection`.
- This repo allows squash merges only. After a base branch is squash-merged, rebase the
  branches stacked on it onto the trunk (`git rebase --onto feat/platform <old base tip>`).
- Rebase on `feat/platform` before asking for review. Two branches never edit the same file
  except through the integrator.
- `main` changes only when Sahil merges the trunk into it.

## When the trunk goes red

Revert first, then fix. The revert needs no review; the fix goes through the normal path.

## Decisions

An agent that needs a call opens or labels an issue `needs-decision`, states its default and
why, and moves on to other work. If nobody answers within 12 hours
(`gates/thresholds.toml`, `[decisions]`), a reversible decision takes the default and the
issue records that it did. An irreversible decision (publishing, deleting, licensing, going
public, spending money) always waits for a person.

## CI and its cost

This repo is public, so standard GitHub-hosted runners cost nothing, macOS and Windows
included. The schedule below still keeps pull requests fast.

| When | What runs |
| --- | --- |
| Every pull request | Linux, Python 3.12: SDK suite, lint, types (`sdk`); the guards (`scripts`); protected-path check |
| Push to the trunk (`feat/platform`, and `main`) | Linux, Python 3.11 to 3.14 (`sdk`); the guards (`scripts`) |
| Nightly, only if the trunk changed in the last 30 hours | The trunk on Linux 3.11 to 3.14, macOS and Windows on 3.12 |
| Run the `sdk` workflow by hand on a branch | The nightly matrix, on demand |

GitHub starts scheduled runs only from the default branch's copy of a workflow, so the nightly
begins once `sdk.yml` is on `main`; it then checks out the trunk (`TRUNK` in `sdk.yml`). Until
then, run the `sdk` workflow by hand on `feat/platform` when a full-matrix result is needed.

The `scripts` job (`platform.yml`, Linux, Python 3.12) runs every guard, each of which fails
on a planted violation in `tests/structure/`:

- `scripts/check_workflows.py`: actionlint and shellcheck, pinned by version and SHA-256, on
  every workflow.
- `lint-imports` from `sdk/`: the layering contracts in `sdk/.importlinter`.
- `scripts/check_duplication.py`: no detection logic under `arms/` or `examples/`. Fixtures
  that must carry a token go in `tests/structure/duplication_allowlist.toml` with a reason.
- `scripts/check_version.py`: every artifact, arms' manifests included, carries `VERSION`.
- `scripts/check_test_counts.py`: collected test counts never fall below
  `gates/test_counts.json`. Lowering a count needs a new `reason` for that suite in the same
  change; when tests are added, raise the count.

A wave gate needs a green nightly run on the gate commit. During the local phase, the
integrator runs the same steps locally and records the result in the gate issue draft.

## Wave gates

Each wave has one gate issue with its checklist. The gate job posts the output of
`python scripts/readiness_score.py --wave <n> --format markdown`. The next wave starts only
after the owner approves the gate issue in a comment.

## Test quarantine

A test that fails because of the environment, not the code, is listed by node id in
`sdk/tests/quarantine.txt` with a reason and an issue link. Quarantined tests still run and
report, but do not fail the build. The file is a protected path; the list should shrink, never
grow quietly.

## Before the first push

The owner decides when. Until then this list grows; the integrator works through it.

1. **Governance.** Add a ruleset on `feat/platform` requiring code owner review and the
   required checks. Decide how protected changes are approved, given that agents' pull
   requests show as the owner's. Replace the `protected paths` check, or allow
   `pull_request_target` in the org's Actions event policy and put the workflow on `main`.
2. **CodeQL.** Bring `codeql.yml` back to `.github/workflows/`, adapted to `sdk/`, so pull
   requests into `feat/platform` are scanned as `main`'s are.
3. **Branch shape.** Push `feat/platform` first, then the workstream branches. Open their pull
   requests with the local review summaries, and link the plan.
4. **Issues.** Recreate the Wave 1 issues here, or transfer them from the private platform repo
   and fix every issue number they mention.

## Before `feat/platform` merges into `main`

Sahil merges; these must hold first, because GitHub reads them from the default branch.

1. **Releases.** `release.yml` publishes to PyPI through trusted publishing, which is tied to
   this repo, that file name and its `testpypi` and `pypi` environments. Bring it back to
   `.github/workflows/` with the same name and environments, adapted to `sdk/`. `sdk/.github/`
   stays as the reference copy the SDK's tests read, or the tests move with it.
2. **Community files.** Restore the SDK's issue templates under `.github/`, and keep
   `SECURITY.md`, `CONTRIBUTING.md` and `LICENSE` at the root, so GitHub still shows the
   security policy and the licence.
3. **Links and installs.** Links into `src/` on `main` and `pip install git+https://…` need the
   `sdk/` path (`#subdirectory=sdk`). Say so in the release notes.

## History of this repo's platform work

The work started in a private repo, guardtrellis/guardtrellis-platform, with the SDK imported
as one squashed commit. On 2 December 2026 every commit after that import was replayed here
on top of the move commit, with identical trees, messages and authors, so the reviewed states
carry over exactly.
