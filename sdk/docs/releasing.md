# Releasing GuardTrellis

Use [PyPI](https://pypi.org/project/guardtrellis/) for current availability and
[release notes](https://github.com/guardtrellis/guardtrellis/releases) for retained evidence.
Use each new candidate's version and rehearsal run rather than rerunning a completed upload.
The release workflow is
`.github/workflows/release.yml` at the repository root, the file PyPI's trusted publisher
names; it builds this directory, `sdk/`. It validates on pull requests that change `sdk/` or
the workflow and offers three manual targets: `validate`, `testpypi`, and `pypi`. It never
publishes on a push, pull request, or tag. Run the commands in this guide from `sdk/`.
Binaries and the editor and agent marketplaces are released separately.

## What the workflow does

1. **Validate:** check version agreement, build one wheel and one source archive, and run
   strict Twine metadata checks. Record their SHA-256 hashes, package version, source commit,
   and workflow run ID in `release.json`, then upload the `candidate` artifact and expose
   that upload's fixed artifact ID to dependent jobs.
   A separate runner downloads a disposable copy and installs both distributions outside
   the checkout with core and optional example smokes.
2. **TestPyPI:** on an explicit dispatch from this repository's `main`, require a successful
   push run of the SDK's CI (`.github/workflows/sdk.yml`) for that commit, successful
   candidate smokes, and a reviewer-protected `testpypi` environment. Await environment
   approval and upload with Trusted Publishing. Download the actual index files, match both
   hashes and the published description, and smoke-test those downloads. Each consumer
   downloads by the producer's artifact ID. After success, a clean runner retrieves that
   same ID from GitHub and retains it as `testpypi-verified`. Smoke runners never upload
   package bundles.
3. **PyPI:** on a separate dispatch, require a successful TestPyPI run from this same
   `main` commit and the original candidate artifact ID recorded from its producer's upload
   step. Require GitHub's job records to show that `candidate`, `smoke-candidate`, `testpypi`,
   `verify-testpypi`, and `retain-testpypi` each completed successfully on that job's latest
   attempt; a successful validation-only run with skipped publishing jobs cannot qualify.
   Validate the artifact ID's repository, run, commit, name, and expiry through GitHub's API.
   Retrieve that ID and the `testpypi-verified` artifact and require identical contents.
   Check the original candidate's recorded run/commit, versions,
   metadata, and hashes, and await the `pypi` environment approval. Upload those same files
   without rebuilding. Verify their public PyPI hashes and fresh installations, then retain
   `pypi-verified` from the original `pypi-candidate` on another clean runner. Publication,
   verification, and retention all use the fixed ID emitted by the promotion upload.

Publishing jobs only download the candidate, check its hashes, and invoke the pinned PyPA
action. They have `id-token: write`; build/install/verification jobs do not. No long-lived
PyPI token is required. Dependencies for installation smokes come from ordinary PyPI;
the candidate itself is the exact file downloaded from the selected index, so TestPyPI
does not participate in dependency resolution. The producer's recorded artifact ID anchors
promotion: artifact names can be deleted and recreated by another runner, so a name lookup
cannot identify the reviewed upload. The retained copy is an additional byte-comparison gate.
Smoke jobs have read-only repository permissions and no publishing
identity; each runs on a separate GitHub-hosted runner from build, retention, and publication.
Both index verification paths are bounded and fail if files are missing, changed, yanked,
or unexpected.

GitHub artifacts are retained for 30 days. Keep the workflow run links and download the
verified bundle for the release record. Promotion requires the source commit to remain
unchanged between rehearsal and production dispatch; coordinate merges during that interval.
The workflow does not create a GitHub release or tag automatically.

## Locked candidate builds

Candidate production exports only the `build` and `release` dependency groups from
`uv.lock` as hashed requirements. `--only-group` excludes the project itself, so
bootstrapping cannot execute an independently resolved editable-build backend.
Installation requires matching hashes and binary wheels for the entire dependency set.
The build then uses that environment explicitly, offline and without build isolation:

```sh
uv export --locked --only-group build --only-group release --no-emit-project \
  --output-file /tmp/guardtrellis-release-requirements.txt
uv venv .venv
uv pip install --python .venv/bin/python --require-hashes --only-binary :all: \
  --requirements /tmp/guardtrellis-release-requirements.txt
uv build --offline --no-build-isolation --python .venv/bin/python
uv run --no-sync python -m twine check --strict dist/*
```

On Windows use `.venv/Scripts/python.exe` for the build interpreter. Update the `build`
group with `uv lock` and review its versions and hashes whenever updating build tooling.
Missing build wheels or stale lock metadata fail the bootstrap; a missing installed
backend fails the offline build. Tool commands use `--no-sync` to avoid an implicit
editable project build after bootstrapping.

Source-archive installation smokes export the `build` group as hashed requirements,
install those wheels into the fresh environment with `--require-hashes`, and disable
build isolation specifically for GuardTrellis. This also prevents a newly resolved
backend from running during source-install smokes. In the release workflow these smokes
run after candidate sealing and upload, on separate disposable runners. Core, OpenAI-only
and all-extras smokes retain normal consumer dependency resolution from PyPI. Each artifact
also gets an independent Gemini-only environment constrained to the reviewed Gemini lock;
the minimum-pair profile has separate CI coverage. See the [profile checks](gemini.md#verification-status).
The wheel and source archive are installed outside the checkout; fixed producer artifact
IDs anchor publication.

## Prepare and review

The [recorded Gemini smoke](gemini.md#recorded-live-smoke-2026-09-26) supplies approved live
evidence for one provider in [#8](https://github.com/sahilmathur254/guardtrellis/issues/8).
OpenAI and Azure remain mock-verified only; keep those paths explicitly labelled. Review the
[candidate changelog](../CHANGELOG.md), exact-commit CI, and
publication-free candidate artifacts, then follow the separate approvals below.

For `0.1.0`, review the [compatibility and support policy](compatibility.md), alpha migration
notes, and available validation/feedback, then record a go/no-go decision against the exact
candidate commit. A separate written adopter report is not required. Later feature-roadmap
items need not be complete; retained limitations must stay explicit. Synthetic results do
not establish production safety.

Preparation and publication are separate. A release-preparation PR can validate the final
version and description without uploading anything. Before a later publication, merge the
reviewed PR, wait for successful push CI on the resulting `main` commit, and use that commit
for both index runs. Recheck the candidate and version availability on the day of publication.
A passing candidate job or a planned release date does not authorize an upload.

`pyproject.toml` is the version source of truth. Choose an unused version there, then run:

```sh
python scripts/release_artifacts.py sync
uv lock
```

The sync command generates `__version__` and the marked README release/install block,
including optional-extra pins. Write the matching first entry in `CHANGELOG.md` using the
[changelog maintenance rules](../CONTRIBUTING.md#maintain-the-changelog), then run the checks
below. Do not edit the generated block by hand. Historical changelog entries and evaluation/live-smoke reports retain the versions they actually describe.

```sh
python scripts/release_artifacts.py check
uv sync --locked --all-extras --group dev --group release
uv run --frozen pytest -W error
uv run --frozen ruff check .
uv run --frozen ruff format --check .
uv run --frozen mypy
uv run --frozen python evaluation/run.py --report-dir /tmp/guardtrellis-release-eval
uv build --offline --no-build-isolation
uv run --frozen --group release python -m twine check --strict dist/*
uv run --frozen python scripts/smoke_dist.py
```

Use a clean checkout and a build directory containing only this candidate's wheel/sdist.
The source check compares the module, generated README, exact installation pins, lockfile,
and first changelog entry with `pyproject.toml`. It runs in CI and the release workflow.
Inspect the packaged README, URLs, license, and [changelog](../CHANGELOG.md). The manifest
validator also checks package versions, the exact Markdown description in both distributions,
and the source archive's README, project metadata, and lockfile version. Review passing
Python 3.11–3.14 CI on the exact commit; a local pass alone does not establish that.
Both build targets explicitly use Core Metadata 2.4 for compatibility. Twine 7 is locked in
the separate `release` dependency group and is not a runtime dependency.

Pull requests run the publication-free candidate path. After merging the reviewed workflow,
a maintainer can perform the same dry run from the default branch:

```sh
gh workflow run release.yml --ref main -f target=validate
```

The `candidate` artifact contains `dist/`, `release.json`, and `SHA256SUMS`. The manifest also
appears in the workflow summary. No accounts or publishing credentials are needed for validation.

## Publisher and environment setup

This configuration is a maintainer action and is not performed by committing the workflow.
Get explicit approval before changing trust/permissions or uploading a package. The
[organization migration runbook](organization_migration.md) records the transfer sequence
and protection checks. The organization values below describe the intended publishing
identity; a prepared patch does not establish that the transfer or account setup is complete.

### Existing project: replace the GitHub workflow identity

The `guardtrellis` project already exists separately on PyPI and TestPyPI. Keep those
projects, the package name and existing author/project-owner records. A Trusted Publisher
is the GitHub workflow allowed to obtain a short-lived upload token; it is separate from
the person credited as the package author. GitHub's personal and organization owners have
different permanent IDs, so changing the repository owner requires replacement registrations.
A repository redirect does not preserve that publishing identity.

On each existing project's **Publishing** page, add a GitHub publisher with these values:

| Field | TestPyPI | PyPI |
| --- | --- | --- |
| GitHub owner | `guardtrellis` | `guardtrellis` |
| Repository | `guardtrellis` | `guardtrellis` |
| Workflow filename | `release.yml` | `release.yml` |
| Environment | `testpypi` | `pypi` |

Use the existing project's Publishing page on
[TestPyPI](https://test.pypi.org/manage/project/guardtrellis/settings/publishing/)
and [PyPI](https://pypi.org/manage/project/guardtrellis/settings/publishing/).
The field takes `release.yml`, not its repository directory path. The two indexes have
separate accounts/databases and registrations. Both replacement publishers can be prepared
before transfer without creating a placeholder destination repository. Inspect each entry
and retain project-owner recovery access before deliberately removing the obsolete personal
publisher during the approved cutover. A registration or validation-only workflow is not
proof of a successful OIDC exchange; use the next separately approved release for that proof.
See [adding a publisher to an existing project](https://docs.pypi.org/trusted-publishers/adding-a-publisher/)
and [identity matching](https://docs.pypi.org/trusted-publishers/internals/).

### Preserve the publishing environments

Retain the existing GitHub environments `testpypi` and `pypi`. For each:

- Require a reviewer, initially `sahilmathur254`, and restrict deployment branches to `main`.
- Disable administrator bypass. If the owner is the only reviewer and dispatches the release,
  allow that owner to approve their own deployment; otherwise a second reviewer is needed.
- Keep approvals separate between the rehearsal and the production release.

The workflow checks that required reviewers are configured before it schedules publication;
a missing environment fails the preflight instead of silently relying on an unprotected one.
That preflight alone does not verify branch restrictions, bypass or self-review settings:
compare the transferred environments with the recorded baseline as well.
See [GitHub environment guidance](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments).

### Initial project creation only

For an index where a project genuinely does not exist, use that account's Publishing page
and [PyPI's pending-publisher instructions](https://docs.pypi.org/trusted-publishers/creating-a-project-through-oidc/).
A pending publisher does not reserve a package name. This initial-bootstrap process does
not replace the existing-project procedure above and is not needed for this migration.

## Rehearse, then promote

After the maintainer approves the candidate and TestPyPI upload, and the exact `main` commit's
push CI has succeeded:

```sh
gh workflow run release.yml --ref main -f target=testpypi
```

Approve the `testpypi` deployment in Actions. Inspect the completed run's logs, package
description on TestPyPI, and `testpypi-verified` artifact. Record the numeric run ID and the
numeric artifact ID printed by the **candidate** job's **upload-candidate** step. Obtain
the artifact ID directly from that producer step's upload log, including its artifact link;
do not resolve `candidate` by name from the run's current artifact list or use a smoke job's
output. This manual record is the trust anchor for the later production dispatch. Review
both downloaded-artifact installation results before deciding to publish to PyPI.
The production preflight checks actual successful execution of all five rehearsal jobs,
including publication, index verification, and retention; overall run success alone is
insufficient. It reads all attempts and requires each job's latest attempt to succeed, so
a verification-only recovery can reuse earlier successful build and publication jobs.
It fails closed if the job history is incomplete, exceeds 100 records, or lacks a unique
latest record with a numeric attempt for any required job.

After a separate production release approval, replace `REHEARSAL_RUN_ID` and
`REHEARSAL_ARTIFACT_ID` below with those recorded numeric IDs. Both are required for the
`pypi` target; neither is needed for validation or TestPyPI. Do not advance `main` between
these two dispatches:

```sh
gh workflow run release.yml --ref main -f target=pypi \
  -f rehearsal_run_id=REHEARSAL_RUN_ID -f rehearsal_artifact_id=REHEARSAL_ARTIFACT_ID
```

Approve the `pypi` deployment only after reviewing the candidate manifest. Success includes
verification of the public PyPI files and both installations, not just a successful upload.
The resulting `pypi-verified` artifact retains the original TestPyPI candidate manifest/hashes.

Then create the matching version tag (`v` followed by the manifest version) and a GitHub
release at the manifest's exact commit. For a final version such as `0.1.0`, create a normal
release; mark alpha, beta, or release-candidate versions as **prereleases**.
Confirm the tag's version matches the packaged version and that it resolves to that commit. Include
the changelog, retained limitations, both workflow runs, and artifact hashes in the release notes.
The tag is a record of the reviewed release; pushing it does not trigger another upload.

The README installation command must already match the candidate **before building**:
PyPI displays the README embedded in the uploaded package, so editing GitHub afterward
does not repair a published description. Keep availability wording neutral until upload.
Index verification checks the public name, version, Markdown content type, and description
against the reviewed source, as well as both artifact hashes. For a prerelease, also
[check pip's version selection](#check-what-pip-selects-after-a-prerelease) below.
After verification, announce the release and close any release issue with the verified
package URL.

## Check what pip selects after a prerelease

The release workflow tests the exact files it downloads. Before announcing a prerelease,
also check which versions pip selects from public PyPI by name. Use separate, empty
environments so a previous installation cannot satisfy either request.

Run the following in a POSIX shell on a clean machine with Python 3.12. Replace the two
example versions with the expected stable release and the verified candidate. Use public
PyPI alone. An explicit version pin opts into the prerelease. Adding TestPyPI or passing
[`--pre`](https://pip.pypa.io/en/stable/cli/pip_install/#pre-release-versions) changes
what the default install measures.

```sh
python3.12 -I - 0.2.1 0.3.0rc1 <<'PY'
import os
import platform
import subprocess
import sys
import tempfile
import venv
from datetime import datetime, timezone
from pathlib import Path

stable, candidate = sys.argv[1:]
os.environ["PIP_CONFIG_FILE"] = os.devnull
print(datetime.now(timezone.utc).isoformat(), platform.system(), platform.machine())
print("Python", platform.python_version())
for spec, expected in [("guardtrellis", stable), (f"guardtrellis=={candidate}", candidate)]:
    with tempfile.TemporaryDirectory() as directory:
        venv.create(directory, with_pip=True)
        python = Path(directory) / "bin" / "python"
        pip = [python, "-I", "-m", "pip", "--isolated", "--no-input",
               "--disable-pip-version-check", "--no-cache-dir"]
        subprocess.run(
            [*pip, "install", "--index-url", "https://pypi.org/simple", spec],
            cwd=directory, check=True,
        )
        subprocess.run([*pip, "check"], cwd=directory, check=True)
        probe = """
from importlib.metadata import version
import guardtrellis
print(version('pip'), version('guardtrellis'), guardtrellis.__version__)
"""
        result = subprocess.check_output([python, "-I", "-c", probe], cwd=directory, text=True)
        pip_version, installed, imported = result.split()
        print("pip", pip_version, spec, installed, imported)
        if installed != expected or imported != expected:
            raise SystemExit(f"Expected {expected} for {spec}")
PY
```

Record the two selected versions, Python and pip versions, platform and time alongside
the release checks. If a selection or import fails, pause the announcement and inspect
the public index and the verified upload. Do not repeat the upload.

## Failure and recovery

- A failed build, metadata/hash check, or installation cannot reach a publishing job. Fix
  the cause, review the new commit, and revalidate. Before any upload, workflow changes can
  be reverted without changing index state.
- If upload succeeded but index verification failed, inspect the recorded hashes and index
  state, then rerun only the failed verification job. Do not repeat a completed upload or
  a completed workflow; artifact names and uploaded filenames are deliberately not overwritten.
- If the bounded job-history check fails, review the complete history and obtain a separately
  reviewed recovery plan. Do not rerun a completed upload to work around the preflight limit.
- If an upload only partially succeeded, inspect the exact files before deciding on recovery.
  The workflow does not use `skip-existing` to hide mismatches. A new corrected version
  is the simple recovery path when the published candidate cannot be completed unchanged.
- If the commit changes or the recorded GitHub artifact is deleted or expires, automatic promotion stops.
  Do not substitute a rebuild for the verified files; prepare a new candidate/version or
  obtain a separately reviewed recovery plan. A replacement artifact with the same name
  does not replace the recorded artifact ID.
- For a defective PyPI release, document the problem and publish a corrected version. A
  maintainer can consider [yanking](https://docs.pypi.org/project-management/yanking/) the
  affected release; deletion or overwriting is not a rollback strategy.

Primary references: [Trusted Publishing](https://docs.pypi.org/trusted-publishers/using-a-publisher/),
[PyPA publishing action](https://github.com/pypa/gh-action-pypi-publish), and
[TestPyPI](https://packaging.python.org/en/latest/guides/using-testpypi/).
