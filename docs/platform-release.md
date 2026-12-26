# Platform release review

**On hold.** The [workflow](../.github/workflows/release-platform.yml) runs only by
manual dispatch. Its [preflight](../scripts/platform_release.py) currently refuses
every request before the build, signing jobs or release environments. A separate
literal `publication: blocked` keeps the GitHub release job disabled. Neither hold
can be changed by an input or a repository variable.

## What the workflow covers

1. Check a protected `v<VERSION>` tag against the reviewed full commit, the workflow
   commit, the checkout and the current tip of `main`. Refuse another repository,
   another workflow or a rerun. Check the organisation publisher in the VS Code manifest.
2. Download only the evidence from a successful first run of `sdk.yml` on that same
   `main` commit. Require the Wave 3 [gate](runbook.md#wave-gates) with the existing
   thresholds. No build is imported from another run.
3. Call [binaries.yml](../.github/workflows/binaries.yml) for Linux x64 and arm64,
   macOS x64 and arm64, and Windows x64. Validate each unpacked build against its
   manifest before handing it to an approved native signing provider.
4. Check native signatures, regenerate the manifest, attest and sign both the executable
   and manifest, then repack. Generate the binary SBOM from the final archive and tree.
   Both macOS targets also require a signed, notarized and stapled installer.
5. Fetch the Sigstore trusted root, assemble the checksums and call
   [the dry run](../.github/workflows/release-dry-run.yml) in release mode. It builds
   all five platform VSIX files from these archives and renders the install scripts.
6. Check the release manifest and exact GitHub file list. Compare the entire CLI tree
   inside every VSIX with its archive. Rebuild each CLI inventory from the unpacked
   files and the SDK lockfile. Compare it with the archive inventory and the CLI
   components listed in the VSIX inventory. Check the platform, executable path
   and digest. Verify GitHub provenance and Sigstore signatures for the executable
   and manifest. Attest and sign the final assets, including installers and VSIX files.
7. A read-only job downloads the signed artifact by ID and repeats verification against
   the original release manifest. From those checked files it records the release security
   and distribution evidence, then requires the Wave 4 gate. PyPI counts only when every
   file of this version there carries provenance from `release.yml`. Only the publication job can write release contents.
   It checks the full file set by digest before upload and again after downloading the
   staged draft. A mismatch stops publication. This job does not check out the repository.

The proposed channel is **GitHub Releases**. The VSIX files are downloadable assets.
Marketplace, Open VSX, agent directories, package managers and the website each need
a separate decision. Only [release.yml](../.github/workflows/release.yml) publishes
the SDK to PyPI. No store token, registry upload or new repository is needed here.

## What must change before activation

- Confirm the `guardtrellis` publisher and namespace, complete the store checks, and
  remove the VS Code placeholder through review.
- Approve a provider for each native platform. The signed input step is deliberately
  absent. It must act on the verified unpacked build and sign nested native code as
  required. Supply the approved Apple team and Windows signer identity for verification.
  Provision installer signing and notarization for
  [build_pkg.py](../packaging/macos/build_pkg.py) on the Mac runners. Keep credentials
  out of the checkout, logs, packages and build artifacts. Unsigned previews cannot pass.
- Protect the release tag. Preconfigure `platform-signing` and `platform-publish` with
  the exact version tag as their sole deployment policy, independent required reviewers,
  self-review disabled and administrator bypass disabled. Review the tag and environment
  protections before each version. The workflow only reads these settings.
- Decide how the real-host trials reach the evidence run. Enforcement 7.0 needs trials in
  signed-in apps on this exact commit, which a GitHub runner cannot make, and `sdk.yml` has
  no input for them. Until that is decided and reviewed, the Wave 3 check stops every run.
  The three clean installations timed to first block need the same `main` run too: today it
  measures Linux only. Missing evidence stops the run. Never count
  a proposed channel or a simulated signature as shipped. Check trial dates and the
  [security model](security-model.md) with the owners.
- Require an owner decision before lifting the source hold. Review the actual
  five-target rehearsal, job permissions, notarization receipts, signature verification
  and install timings before separately considering the publication hold. Each
  decision, including a release decision for GitHub, needs its own approval.

## Review without dispatching

From the checkout with the SDK development and build dependencies installed, run

```sh
python scripts/check_workflows.py
python -m pytest -q tests/platform/test_platform_release.py tests/platform/test_release_*.py
python scripts/check_test_counts.py
```

The tests use synthetic files and substitute the external signing clients. They do
not establish that a provider, identity, protected environment or live upload works.

If a later approved run fails, retain the run ID, commit, failed check and file digests.
Do not reuse artifacts from another attempt. If a draft exists, leave it unpublished
and inspect it with an owner before any cleanup. For an already public version,
coordinate a corrected release under a new version and tag. Never replace signed files
under the old tag.
