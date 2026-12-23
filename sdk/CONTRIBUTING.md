# Contributing to GuardTrellis

## Choose work

Start with the [roadmap](ROADMAP.md) and the public
[GitHub Project](https://github.com/orgs/guardtrellis/projects/1). Its **Ready to contribute**
view contains scoped work that can start now. Issues labelled
[good first issue](https://github.com/guardtrellis/guardtrellis/labels/good%20first%20issue)
have a small entry point; [help wanted](https://github.com/guardtrellis/guardtrellis/labels/help%20wanted)
also includes more involved work.

Read the issue's acceptance criteria, dependencies, and existing discussion before starting.
Comment with your intended approach so the maintainer can coordinate overlapping work.
For a new substantial feature, open a proposal first. Documentation improvements, safe
reproductions, tests, and evaluation cases are useful contributions too.

Repository issues hold scope and completion evidence; the project holds status and priority.
Maintainers manage project status and assignments. You can contribute through a fork and
pull request without project or repository write access. No response-time commitment is made.

## Set up a contribution

Fork the repository on GitHub, replace `YOUR_USERNAME` below with your account, then run:

```sh
git clone https://github.com/YOUR_USERNAME/guardtrellis.git
cd guardtrellis
git remote add upstream https://github.com/guardtrellis/guardtrellis.git
git switch -c describe-your-change
cd sdk
```

Run the SDK commands below from `sdk/` on the platform branch. On older SDK-only
revisions with `pyproject.toml` at the repository root, omit `cd sdk`.
For integration tests and the platform review process see the [repository guide](../CONTRIBUTING.md).

Use Python 3.11–3.14. The project uses a src layout, Hatchling, and uv's dependency lock.
The runtime depends only on jsonschema and referencing plus their dependencies. Keep
model providers, frameworks, network clients, and model downloads out of core dependencies.

**Before syncing the test environment**, review the
[orjson advisory](https://github.com/advisories/GHSA-x24x-6cph-g679).
The full test setup includes LangGraph and its dependency `orjson` for examples.
The [Mac CLI trial](../docs/launch/macos-python.md) excludes all default groups.
Use its dedicated interpreter for the trial. Running `uv run` in the SDK checkout
can sync the default groups again.

```sh
uv sync --locked --all-extras --group dev --group build --group observability
uv run --frozen --group observability pytest
uv run ruff check .
uv run ruff format --check .
uv run mypy
uv run --frozen python scripts/check_gemini_profile.py --profile minimum --regressions
uv run --frozen python scripts/check_gemini_profile.py --profile locked
uv run --frozen python scripts/check_openai_profile.py --profile minimum --regressions
uv run --frozen python scripts/check_openai_profile.py --profile locked --regressions
uv run --frozen python scripts/check_observability_profile.py --profile disabled
uv run --frozen python scripts/check_observability_profile.py --profile minimum --regressions
uv run --frozen python scripts/check_observability_profile.py --profile locked --regressions
uv run --frozen --group observability mypy examples/tool_result_metrics.py
uv run python evaluation/run.py --report-dir /tmp/guardtrellis-eval
uv run python evaluation/policy_combinations/run.py --report-dir /tmp/guardtrellis-policies
uv build --offline --no-build-isolation
uv run python scripts/smoke_dist.py
```

If the default uv cache is unavailable, set `UV_CACHE_DIR` to a writable local directory.
On machines whose Python trust store is incomplete, use a verified system CA bundle via
`SSL_CERT_FILE`; never disable certificate verification. uv must be installed separately.

## Keep changes reviewable

Implement one scoped issue per pull request where practical. Follow the existing API and
dependency patterns. Add behavior-focused regression coverage when changing runtime behavior;
check links and examples for documentation changes. State which checks actually ran and any
remaining limitations. CI runs the full checks against submitted code.

Open a pull request from your fork to `main`, link the issue, explain the user-visible change,
and include validation evidence. Use `Fixes #NUMBER` when the PR completes the issue; use
`Refs #NUMBER` for partial work. Address review feedback before merge. Do not mark a roadmap
item complete until its acceptance criteria are met and its completion evidence is linked.

Follow the [0.1.x compatibility policy](docs/compatibility.md). Discuss public API or
supported-dependency changes before implementation; keep existing documented calls and
results compatible in patch releases. Include migration notes when compatibility is affected.

Test behavior and failure boundaries: rejected content must not reach callbacks or normal
results; scanner/callback failures must be explicit errors; no raw input belongs in logs,
reprs, generic exceptions, or diagnostics. Preserve meaningful offsets through redaction.
New checks need supported-format documentation, benign challenges, and bounded processing.
Do not add broad automatic injection-blocking phrases without evidence and explicit policy.

Use fabricated data in issues, examples, fixtures, and reports. Remove credentials and personal
data from logs and reproductions. Describe tooling or AI assistance when it affects attribution,
verification, or a reviewer's ability to reproduce the change; contributors remain responsible
for understanding and validating submitted code.

Tests run against the installed editable package. Optional example tests skip when extras
are absent; the CI matrix installs all extras, so those tests must run there. Distribution
smokes install the wheel and source archive in fresh temporary environments outside this
directory, verify core installs exclude frameworks, provider SDKs, and HTTP clients, and
run the six core examples (`plain_callable`, `retrieval_tools`, `policy_operations`,
`decoded_query`, `decoded_contact`, and `tool_result_handoff`). They then install only the
OpenAI extra and execute both OpenAI examples without legacy HTTPX. Finally,
they install all extras and execute all eleven examples against each installed artifact. The
OpenAI, Azure, and Gemini examples use in-memory HTTP mocks, including when credentials
exist in the environment. See the
[OpenAI](docs/openai.md), [Azure](docs/azure_openai.md), and [Gemini](docs/gemini.md) guides
for separately opted-in live smokes;
normal pytest and CI never make live provider calls. Build the sdist
and wheel after updating packaged documentation or evaluation results.

Gemini also has independent fresh environments for each wheel and source archive,
constrained to its reviewed lock rather than the all-extras environment. The profile
checker separately resolves both `google-genai==3.0.0` / `httpx2==2.12.0` and the locked
Gemini dependency closure, asserts actual installed versions and backend selection, and
executes the copied example outside the checkout under blocked sockets. An outer
`uv sync --frozen` does not constrain a separate consumer installation. Run the minimum
pair's installed checks with:

```sh
uv run --frozen python scripts/smoke_dist.py --gemini-only --gemini-profile minimum
```

Both profiles run on every native CI cell. Linux Python 3.11 additionally runs the
minimum-pair regressions and wheel/sdist checks; the locked profile runs through the full
matrix. The Gemini-only environments exclude OpenAI, FastAPI, LangGraph and legacy HTTPX.
For wheel/sdist smokes, only the source-archive environment adds reviewed build tooling.
The source profile checker seeds that tooling too; `--regressions` adds reviewed
development tooling only after isolation checks. These isolated profiles supplement
the existing core/OpenAI-only/all-extras consumer smokes.

The [optional retrieval-check metrics recipe](docs/observability.md) uses the source-only
`observability` dependency group; it adds no mandatory dependency or installed SDK API.
Select this group explicitly for focused metric tests and example typing. Its fresh
disabled profile proves execution without OpenTelemetry; minimum and locked profiles
inspect real, nonempty SDK exports and the complete metadata allowlist under blocked
sockets. Their initial API/SDK pair is the same `1.45.2`; separate fresh environments
do not establish coverage of every version allowed by the declared ranges.

The [OpenAI/Azure compatibility profiles](docs/openai.md#isolated-compatibility-profiles)
independently constrain the declared minimum pair (`openai==3.0.0`, `httpx2==2.12.0`) and
the complete selected locked OpenAI closure. Both existing examples and their mock suites
run in each profile, with a nonempty zero-skips gate and every initial runtime package
version checked again after adding test tooling. Native Windows, macOS and Linux run
both source profiles and minimum/locked wheel/sdist checks. Preserve the existing
core/OpenAI-only/all-extras and Gemini smokes; an all-extras environment cannot substitute
for provider isolation. To check only the OpenAI minimum distributions after building:

```sh
uv run --frozen python scripts/smoke_dist.py --openai-only --openai-profile minimum
```

Default distribution smokes include the locked OpenAI profile; `--openai-only` and
`--gemini-only` are mutually exclusive. Profile setup may download dependencies, but the
runtime probes and provider regressions make no live provider calls. Report exact tested
versions rather than claiming compatibility across the entire declared range.

The [SDK workflow](../.github/workflows/sdk.yml) runs Linux on Python 3.12 for pull
requests. Its [full matrix](../scripts/ci_plan.sh) on selected pushes and manual runs covers:

| Runner | Architecture | Python |
| --- | --- | --- |
| Linux (`ubuntu-latest`) | x64 | 3.11, 3.12, 3.13, 3.14 |
| macOS 26 (`macos-26`) | ARM64 | 3.11, 3.12, 3.13, 3.14 |
| Windows Server 2025 (`windows-2025`) | x64 | 3.11, 3.12, 3.13, 3.14 |

Every combination runs the full tests with extras, lint/format/type checks, the synthetic
evaluation, and fresh wheel/sdist installation checks with all eleven examples.
[The check script](../scripts/ci_full.sh) uses Bash on all three systems. Python
and its subprocesses run natively on each OS.

The macOS job uses the current ARM64 image after repeated runner acquisition failures on
macOS 15. It runs the full required suite. Intel macOS is not a fallback: the locked Gemini
dependency chain includes cryptography, which no longer supports Intel macOS. Local ARM64
validation is supplementary and does not establish hosted macOS CI success.

Check the run for the commit under review, including its runner image details; local success
does not establish remote CI success. Synthetic evaluation limitations and reported false
positives/misses are part of the deliverable, not tests to tune away.
Do not include real credentials or personal data in tests, fixtures, or reports.

For evaluation contributions, follow the [versioned challenge-set guide](evaluation/challenges/README.md).
Record provenance, language, scenario-based labels, and development/held-out use. Compare
per-family/language results and actions; keep detector changes separate from collecting
fixtures. Evaluation commands require a new report directory and refuse to overwrite prior
runs. CI runs both the historical smoke corpus and the Unicode/PII challenge set without
requiring a particular detection score.

The separate [policy-combination evaluation](evaluation/policy_combinations/README.md)
checks scanner ordering and checked callback/tool delivery against explicit synthetic
expectations. CI reproduces its outcomes too; known scenario mismatches stay visible and
are not an accuracy gate. Unexpected errors and privacy/harness failures fail the run.

For changes to resource limits or cancellation, use the separate
[bounded measurement harness](docs/resource_limits.md). It runs fixed scenarios in child
processes with external deadlines and records incomplete work honestly. Tests check
containment and outcomes without asserting performance thresholds. Keep exploratory
reports outside the checkout; update the reviewed resource baseline only intentionally.

The [formatted-phone comparison](evaluation/formatted_phone/README.md) runs unchanged
default and explicitly opted-in policies against the same versioned cases. Run
`uv run --frozen python evaluation/formatted_phone/run.py --resources --report-dir <new-directory>`
for exact action/span/delivery comparisons and bounded subprocess measurements. CI runs
this on every matrix platform. Preserve the historical fixtures and reviewed reports;
default compatibility and the new mode's complete-span outcomes have separate assertions.

The [concurrency evaluation](evaluation/concurrency/README.md) checks exact input/callback
delivery under bounded `Guard.arun` admission using synthetic data and a fixed executor.
Run `uv run --frozen python evaluation/concurrency/run.py --report-dir <new-directory>`
for its full measurement protocol, or add `--smoke` for the reduced CI protocol. CI verifies
outcomes, report safety and child cleanup across the platform matrix; machine-dependent
latency is not a pass/fail threshold. Preserve incomplete work and historical reports.

The [synchronous scan baseline](evaluation/scan_performance/README.md) freezes exact
outcomes before measuring default/opt-in policies across 1k/10k/100k inputs, with a
separate URI supplement. Run the following for full measurements, or add `--smoke`
for all-cell CI reproduction:

```sh
uv run --frozen python evaluation/scan_performance/run.py --report-dir <new-directory>
```

Only the synchronous scan is timed; report privacy, exact outcomes and
child cleanup are gates. Timing values have no release threshold. Native Windows CI
requires a submitted commit; local platform-path tests are separate evidence.

## Maintain the changelog

`CHANGELOG.md` is the canonical changelog. Every user-visible behavior, API, diagnostic,
detection, supported-version, or dependency-requirement change needs a concise entry in the
next release. Describe the effect on users, affected formats or dependencies, and any upgrade
action. Internal-only refactors and typo fixes need an entry only when useful to adopters.

Keep released entries and historical evaluation evidence intact. Add changes to the current
source version's entry while it is unpublished. Once that version has shipped, coordinate the
next version with the maintainer, add its heading above prior releases, and use the release
sync/lock commands in [the release guide](docs/releasing.md#prepare-and-review). The first
version heading must match `pyproject.toml`; a standalone `Unreleased` heading is not supported
by the existing release checks. A date is optional; if included, use the actual publication
date rather than a planned date. The changelog is packaged in the source archive and supplies
the user-facing GitHub release notes.

Normally batch at least two or three meaningful improvements in one release while keeping
individual contributions reviewable. A change, its tests and its documentation count as one
improvement. Accumulate changes under the same unpublished version; another merged PR does
not require another version. Substantial standalone changes, urgent security/correctness
fixes and serious compatibility failures can justify an earlier release. Version selection
still follows compatibility impact, and publication still requires maintainer approval.

## Releases and licensing

Package publication is maintainer work and follows the [release checklist](docs/releasing.md).
See [PyPI](https://pypi.org/project/guardtrellis/) for the latest published version and
the [README](README.md) for installation instructions matching this source checkout.
A merged contribution does not itself trigger publication.
The project is Apache-2.0 licensed; preserve applicable notices when adding third-party material.

## CodeQL workflow draft and activation

The [advanced CodeQL workflow](../.github/workflows/codeql.yml) is a candidate for review;
publishing it does not activate advanced setup. GitHub-managed default setup remains
enabled until the separately approved transition.
Python and Actions use the default query suite, remote-source threat model and standard
GitHub-hosted runners. The draft adds explicit PR, push-to-main, weekly and manual
triggers without path/actor exclusions or application installation/build steps. Its
Friday 07:35 UTC schedule preserves weekly scanning and matches previously observed
scheduled runs; default setup's API exposes only the weekly frequency.

Publication, the security-setting transition and the bootstrap merge are separately
authorized steps. [Default setup blocks advanced CodeQL uploads](https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/troubleshoot-sarif-uploads/default-setup-enabled),
so do not assume that publishing this file while default setup is enabled proves it works.
Keep a snapshot of the current default configuration and rulesets, preserve all required
checks and analysis history, and hold Dependabot and unrelated merges while the
transition is being validated. A workflow-only bootstrap requires its own explicit
merge approval; publication approval does not provide it.
Do not delete historical configurations merely to clear a missing-analysis summary.

The separately approved activation sequence is:

1. Commit/push a workflow-only PR and review it. Default setup must be deliberately
   transitioned before treating advanced uploads as valid; publishing the draft alone
   does not perform that transition.
2. After approval to change setup, require actual successful Python and Actions jobs,
   processed uploads, reviewed findings and every unchanged required CI check on that
   workflow PR. The first PR cannot yet have a comparable advanced baseline on `main`;
   inspect its actual analysis records rather than claiming a missing-configuration
   summary is green.
3. Obtain explicit approval for that workflow-only bootstrap merge. Then establish
   successful Python and Actions analyses on the resulting `main` revision before
   accepting comparisons for other PRs.
4. Refresh the existing Dependabot branches with separate authorization and verify
   both languages against each current PR head or a merge revision with the expected
   base/head parents, plus native Windows and all existing required checks.

Keep both `/language:python` and `/language:actions` categories, but verify the new
workflow's analysis key: its path differs from the GitHub-managed configuration.
The workflow must be present on the default branch for
[manual dispatch](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#workflow_dispatch).
Existing Dependabot branches predate this file and need an explicitly approved refresh
before assuming the workflow is available at those refs. A manual branch scan is a
diagnostic; it does not replace the actual PR-event validation above.

If activation fails, keep merges on hold, disable the new workflow before re-enabling
the saved default setup, and verify its original Python/Actions settings and weekly
schedule. Do not widen token permissions or relax merge protections as a workaround.
