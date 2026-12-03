# Private demo organisation migration

Prepared on 2026-11-24 for review. No transfer, publication, deployment or settings
change is authorized by this document. Cursor is outside this migration.

## Baseline and patch

- Source: private `sahilmathur254/guardtrellis-demo`, repository ID `1421165071`.
- Proposed destination: private `guardtrellis/guardtrellis-demo`; authenticated
  inspection returned 404 for that name. Recheck availability before cutover.
- Remote `main`: `33969a576fe160e5a9af96adb5d2471ba4bd6362`.
- Committed runtime: `guardtrellis[fastapi,gemini]==0.1.4`, Python 3.11–3.14.
- The patch updates three living SDK documentation links in README and adds this
  runbook. The historical extraction repository/commit in README stays unchanged.
  No SDK upgrade, lockfile update, provider change or demo feature is included.

The original local checkout contains separate uncommitted demo/provider work.
This patch starts from remote `main` in an isolated clone. Do not reset, stash,
overwrite or automatically reconcile that original work during transfer.

## Observed integration scope

Remote source contains no `.github` workflows or hosting/deployment configuration.
The app listens on loopback `127.0.0.1:8765`; that local address does not change with
repository ownership. The repository is not a package publisher and needs no
PyPI/TestPyPI publisher replacement. The SDK remains its pinned PyPI dependency.

API inventory found zero environments, workflows, repository Actions secret
names, webhooks, deploy keys and deployment records. Actions are enabled with all
actions allowed; token defaults are read-only with workflow PR approval disabled.
Configured artifact/log retention is 90 days. Private protection endpoints return
plan-related 403 responses; do not represent them as enforced protections.
The security-feature object was unavailable, so no secret-scanning feature state
is inferred. Variable values and environment files were not inspected.

## Private-plan decision before transfer

Decision recorded on 2026-11-24: keep the demo private and retain GitHub Free for
now. The plan limitations below remain in force.
This decision authorizes no upgrade, transfer, deployment or publication.

Keep the repository private. Accept the current limitations explicitly or choose
an organisation plan before relying on additional controls:

- GitHub Free organisations do not provide protected branches for private repos.
  A personal Pro subscription does not upgrade the organisation. Team supports
  private branch protection. See [protected branches](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches).
- Team provides private environments, environment secrets and deployment branch
  restrictions. It does not reproduce the public SDK's environment reviewer,
  wait-timer or administrator-bypass controls for a private repository; those
  controls require Enterprise. See [environment availability](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments)
  and [deployment protection availability](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments).
- Free organisation secrets and variables cannot be consumed by private repos.
  Repository-level credentials are a separate scope; this patch adds none.
  See [Actions secret availability](https://docs.github.com/en/actions/how-tos/write-workflows/choose-what-workflows-do/use-secrets).
- Review current billing and spending controls before adding private Actions runs.
  There is no existing CI to rerun, and adding a pipeline is a separate task.

## Cutover after separate authorization

1. Refresh the private administration/reference snapshot and confirm destination
   name, visibility, admin access and the accepted plan limitations. Keep snapshots
   outside the repository, without credential values or deploy-key material.
2. Transfer the existing repository rather than creating a replacement or copying
   its source. Verify repository ID, every pre-existing branch/tag, `main`, history
   and private visibility immediately afterward.
3. Compare Actions defaults, retention, integrations and available security states.
   Restore only previously enabled settings that the target plan supports under
   the approved preservation scope; escalate any unavailable protection.
4. Verify the already approved organisation ChatGPT Codex Connector installation
   can list and read this private repository. Its All repositories selection is
   not proof of successful access to the transferred repository.
5. Inspect the original checkout's dirty state again before an approved origin
   URL update to `https://github.com/guardtrellis/guardtrellis-demo.git`.
   Do not pull/rebase or modify its pending application changes. Reconcile this
   README-only link change separately if the pending README edits overlap.
6. Review and land this two-file documentation patch through separately authorized
   Git operations. Reproduce the offline checks below; native Windows/CodeQL
   evidence requires separately scoped CI, because none exists here today.
7. Leave provider credentials/models, loopback binding, live-call approval gates,
   SDK pin, historical evidence and Cursor unchanged. No public demo is deployed.

## Offline verification and recovery

Run the existing mock tests without environment-file loading or live-provider
credentials. No live-provider request is part of migration verification:

```sh
env -u GEMINI_API_KEY -u GUARDTRELLIS_GEMINI_LIVE \
  uv run --offline --no-env-file --frozen --group dev pytest tests/test_client_demo.py
uv run --offline --no-env-file --frozen --group dev ruff check .
uv run --offline --no-env-file --frozen --group dev ruff format --check .
git diff --check
```

The pinned remote-main baseline passed 33 tests locally; it emits an existing
Starlette/httpx deprecation warning. Preserve that qualification rather than
upgrading dependencies as part of this documentation patch.

If checks or access fail, stop subsequent repository moves and publication.
Preserve the transferred repository and diagnose the exact mismatch. Reversing a
transfer is another ownership change requiring authorization and a fresh target
name/access check; do not delete/recreate the repository as a shortcut. The local
patch can be revised or discarded in its isolated clone without disturbing the
original checkout.
