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
- **After a review**, `protected-paths-rerun.yml` first checks the default branch's workflow
  directory. Before the platform lands, it expects exactly `ci.yml`, `codeql.yml` and
  `release.yml`, with or without `docs.yml`. For either listing the helper posts a notice
  in the run summary and skips the rerun. This produces no `protected paths` result
  and grants no approval. Code owner review still applies. Investigate any failed lookup
  or unexpected listing without the check.
- **Once installed:** the helper requests a rerun of the completed `protected-paths`
  run for the reviewed head. If no run exists, check the default branch and the Actions
  event policy. If a run is still active, wait for it to finish. Check the original run
  and reviewer permissions before any manual rerun. Dependabot has a read-only token
  and GitHub limits reruns to 30 days from the initial run.

## A pull request is done when

1. It closes one workstream issue item (`Closes #<n>` or `Part of #<n>`).
2. Required checks are green. Branch protection matches these names exactly:
   `test (ubuntu-latest, 3.12)` (sdk), `scripts` (platform) and `protected paths`.
   Only the installed check can report `protected paths`. Neither helper job can satisfy it.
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
included. Pull requests stay on one fast cell; everything that reaches the trunk gets the full
three-OS, four-Python matrix.

| When | What runs |
| --- | --- |
| Every pull request | Linux, Python 3.12: SDK suite, lint, types (`sdk`); the guards (`scripts`); protected-path check |
| Push to the trunk (`feat/platform`, and `main`) | Linux, macOS and Windows on Python 3.11 to 3.14 (`sdk`, 12 cells); the guards (`scripts`) |
| Nightly, only if the trunk's tip is less than 30 hours old | The trunk on the same 12 cells |
| Run the `sdk` workflow by hand on a branch | The same 12 cells, on demand |
| Weekly (Sunday), and by hand | Mutation testing of the gate's targets, every mutant, in four shards (`mutation`) |

The `sdk` workflow's steps live in the repo: `scripts/ci_plan.sh` picks the matrix and
`scripts/ci_full.sh` runs a cell. GitHub starts scheduled runs only from the default branch's
copy of a workflow, in its context, so **the nightly activates only once `sdk.yml` is on
`main`**. The scheduled run checks nothing out and runs no repo code: one job asks the API
whether the trunk (`TRUNK` in `sdk.yml`) changed in the last 30 hours and, if so, starts the
`sdk` workflow on it (`gh workflow run sdk.yml --ref feat/platform`, with `actions: write`
only). That run is an ordinary run by hand: the trunk's own workflow file, context and commit,
and the full matrix. So no trunk code runs in `main`'s context or writes to its caches
(CodeQL's cache poisoning). The weekly `mutation` run starts itself on the trunk the same way.
Until `sdk.yml` is on `main` the nightly does not run: run the `sdk` workflow by hand on
`feat/platform` (Actions > sdk > Run workflow) when a full-matrix result is needed, for
example for a wave gate. The weekly `latency` run also measures the trunk.

The `scripts` job (`platform.yml`, Linux, Python 3.12) runs every guard, each of which fails
on a planted violation in `tests/structure/`:

- `scripts/check_workflows.py`: actionlint and shellcheck, pinned by version and SHA-256, on
  every workflow; every `uses:` must name a commit SHA (Dependabot keeps them current).
- `lint-imports` from `sdk/`: the ordered layers in `sdk/.importlinter`. A new top-level
  module must be placed in a layer.
- `scripts/check_duplication.py`: no detection logic under `arms/`, `examples/`, `install/`
  or `packaging/`: no SDK token prefixes or formats, no detector-shaped regexes (secrets,
  JWTs, connection strings, email, SSN, phone, cards), no Python in an arm, and no SDK
  finding codes in an arm outside generated protocol types. Exceptions go in
  `tests/structure/duplication_allowlist.toml` with a reason. It is a tripwire for honest
  duplication: string-building (`"gh" + "p_"`, `"\x67hp_"`, `String.fromCharCode`) defeats
  any text guard, so review stays the control.
- `scripts/check_version.py`: every artifact, arms' manifests and lockfiles included,
  carries `VERSION`.
- `scripts/check_test_counts.py`: each suite's collected tests, and how many are skipped or
  xfailed at collection, must equal `gates/test_counts.json` exactly. Adding tests means
  raising the count in the same change. Removing or skipping tests needs the baseline moved
  with a new `reason` for that suite, judged from the merge base (a pull request) or the
  commit before the push, so a later commit cannot hide it. Locally, the integrator runs
  `uv run --frozen --project sdk python scripts/check_test_counts.py`, which measures from
  `git merge-base HEAD feat/platform`. Until the wave reaches `feat/platform`, whose tip has
  no baseline yet, pass `--trunk <the last integration branch that has one>` (the guard warns
  when the base has no baseline). Exact counts mean every change that adds tests also edits
  this protected file, and parallel branches meet there: the integrator settles it at merge.
  A test whose skip depends on the machine (root, a local corpus, an environment variable)
  is listed under its suite's `varies`, which also needs a new reason.

The end-to-end suite runs from one entry point, `python e2e/run.py`: see [e2e/README.md](../e2e/README.md).

## Mutation testing

The code_quality dimension's last fifth is `mutation_score`: the share of mutants of the
`[mutation]` targets in `gates/thresholds.toml` (the detectors, `engine.py`, the hooks) that
the SDK suite kills. `scripts/mutation/run.py` runs mutmut on a copy of the checkout,
configured for exactly those targets; mutmut records which tests call which function and
runs each mutant against those tests only. The protocol (sample, verdicts, score, what a
report must hold) is in `scripts/evidence/gt_mutation.py`.

- **CI** (`mutation.yml`, weekly and by hand): every mutant, in four shards, merged into one
  report; the merge job writes the code-quality evidence with its `mutation_score`.
- **Locally** a full run takes many hours on two cores, so measure the documented sample: a
  fixed seed, stratified per target file, at least 1,000 mutants. On a clean commit:

      uv run --frozen --project sdk --group mutation python scripts/mutation/run.py --method sample \
        --max-children 1 --out gates/evidence/mutation.json
      python scripts/evidence/code_quality.py --mutation gates/evidence/mutation.json

  The evidence's `details.mutation` records the method, the sample and the score per target.
  Surviving mutants' diffs go to `survivors.txt` in the run's work directory. The sample
  (about 1,025 mutants of 10,881) took 1 h 45 min with `--max-children 2` on two shared
  cores: about 20 minutes to run the suite twice (which tests reach which function, then
  unmutated), the rest for the mutants. On Linux each worker may use an equal share of the
  machine's memory; a mutant that loops for ever and passes it counts as killed. macOS has no
  such limit, so watch the memory there.
- **Raising the score:** kill survivors with tests that assert behaviour. Never delete or
  weaken code to kill a mutant, never exclude code from the targets, and never use mutmut's
  `pragma: no mutate`.
- **Equivalent mutants** (no test can tell them apart) go in
  `scripts/mutation/equivalents.toml`, one entry per mutant with its diff and its own reason.
  An entry whose mutant is killed, or whose diff no longer matches, stops the run.
- **Deselected tests** (`DESELECTED` in `run.py`) are only tests that cannot pass against
  mutmut's instrumented copy (they read the SDK's source, or compare source digests with a
  child process); each still runs in the normal suite.

A wave gate needs a green nightly run on the gate commit. During the local phase, the
integrator runs the same steps locally and records the result in the gate issue draft.

## Wave gates

Each wave has one gate issue with its checklist. The gate jobs (`readiness gate (wave 1)` and
`readiness gate (wave 2)` in `sdk.yml`) score only the evidence their own run produced, through
`python scripts/evidence/gate.py --wave <n> --format markdown`, which refuses evidence that does
not all name the run's commit, and post the table. The Wave 2 gate runs on the trunk, the
nightly and by hand: it needs the full matrix (platform) and the E2E full tier with real hosts
(enforcement), which sdk.yml calls from `e2e.yml`. The next wave starts only after the owner
approves the gate issue in a comment.

Locally, evidence is never committed (`gates/evidence/*.json` is gitignored). Measure every
dimension fresh on the clean commit being judged (`scripts/evidence/code_quality.py`,
`scripts/evidence/robustness.py`, `sdk/evaluation/readiness_v2/run.py --out
gates/evidence/detection.json`; for Wave 2 also an E2E run, `python e2e/run.py --tier fast
--with-real-hosts --junit R/junit.xml --report R/matrix.md --readiness R/enforcement.json` as
root, then `scripts/evidence/enforcement.py --e2e-report R`, `scripts/evidence/docs.py
--e2e-report R`; and `scripts/evidence/install.py`, which builds the frozen binary and
installs it with no Python reachable), then run
`python scripts/evidence/gate.py --wave <n>` and record the result and the commit in the gate
issue. Platform evidence (`scripts/evidence/platform_matrix.py`)
comes only from CI's three-OS matrix. A run that breaks the measurement protocol (deselected
or skipped tests, too few examples, another build, a dirty tree) writes nothing; a product
failure writes honest failing evidence, which `gate.py` refuses to pass a gate on.

### Time the first block

From a clean checkout run `python scripts/evidence/install.py --out ../install.json`
on each native machine. Choose a fresh output path outside the checkout.
Keep the reports in separate OS directories along with
their commit and archive hashes. The build uses uv and Python 3.12. The timed
install hides Python from PATH and uses an empty profile in a path with spaces.
Windows x64 needs PowerShell 7 (`pwsh.exe`) and permission to run the local
installer under the existing execution policy.

The timer includes the PATH probes, offline installer, Claude Code hook setup,
two harmless prompts and the marked prompt between them. The registered hook
must allow both controls and report the expected detector on the marked prompt.
A run at or above 300 seconds fails. An unavailable probe invalidates the run.

Each file measures only its own OS. The prebuilt local archive skips attestation
and the probe invokes the hook directly. Keep the clean-machine checks for the
signed downloads, actual client and upgrade separate. A passing fixture test
or one local timing cannot complete the release gate.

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
2. **CodeQL.** `.github/workflows/codeql.yml` is back (Python for `sdk/` and `scripts/`,
   JavaScript/TypeScript for `arms/vscode`, and the workflows), for pull requests into
   `feat/platform` and `main`. Switch the repository from default setup to it (default setup
   blocks advanced uploads; see `sdk/CONTRIBUTING.md`), then require its checks.
3. **Branch shape.** Push `feat/platform` first, then the workstream branches. Open their pull
   requests with the local review summaries, and link the plan.
4. **Issues.** Recreate the Wave 1 issues here, or transfer them from the private platform repo
   and fix every issue number they mention.

## Before `feat/platform` merges into `main`

Sahil merges; these must hold first, because GitHub reads them from the default branch.

1. **Releases.** `release.yml` publishes to PyPI through trusted publishing, which is tied to
   this repo, that file name and its `testpypi` and `pypi` environments. It is back in
   `.github/workflows/` under that name and those environments, building `sdk/`
   (`sdk/docs/releasing.md`); `scripts/check_workflows.py` fails if it moves or loses an
   environment. Publication now needs a green push run of `sdk.yml` (every job, the wave
   gates included) on the `main` commit. The binaries and marketplaces get their own
   `release-platform.yml` (Wave 4).
2. **Required checks on `main`.** `main`'s ruleset requires the old `checks` workflow's
   `test (…, Python …)` contexts, which nothing reports after the merge, and `candidate`, which
   `release.yml` now reports only on pull requests that change `sdk/` or the workflow. Replace
   them with `sdk.yml`'s and `platform.yml`'s checks when the merge lands.
3. **Community files.** The SDK's issue templates are in `.github/ISSUE_TEMPLATE/`. Keep
   `SECURITY.md`, `CONTRIBUTING.md` and `LICENSE` at the root, so GitHub still shows the
   security policy and the licence. The [root guide](../CONTRIBUTING.md) points to
   the [SDK instructions](../sdk/CONTRIBUTING.md) for Python development.
4. **Links and installs.** Links into `src/` on `main` and `pip install git+https://…` need the
   `sdk/` path (`#subdirectory=sdk`). Say so in the release notes.

## History of this repo's platform work

The work started in a private repo, guardtrellis/guardtrellis-platform, with the SDK imported
as one squashed commit. On 2 December 2026 every commit after that import was replayed here
on top of the move commit, with identical trees, messages and authors, so the reviewed states
carry over exactly.
