# Verify a release channel

[Launch review](README.md) · [First use](beta.md) · [Release acceptance cases](https://github.com/guardtrellis/guardtrellis-platform/blob/2f1a61239df7005b55e56e407e96b225fe493d13/docs/spec/acceptance.md#wave-4--release-recovery-and-migration)

**Hold publication.** The SDK has a [manual release workflow](../../.github/workflows/release.yml).
At the reviewed commit, the platform signing workflow named in
[targets.toml](../../packaging/targets.toml) is still to be implemented. Inspection
packages and local rebuilds are useful for review. Neither can be promoted.

For a local Mac trial, [use a dedicated Python environment](macos-python.md).
That route covers individual agent hooks and the development extension.
The signed installers, bundled editor and first-use tests without Python
remain separate requirements.

## Before building

1. **Omkar** supplies the proposed version, full commit, tag plan, supported
   client versions, deployment targets and exceptions. Reconcile the approved
   commit with the build source. Keep the gate report, full matrix, mutation,
   code scanning, dependency review and fuzz results together. Recheck after
   any source change.
2. **Sahil** verifies channel access, a backup contact, public identity, terms,
   support destination and recovery route with each provider. Record confirmed,
   pending or unavailable and a date. Keep credentials and account details out
   of the issue. Resolve [licences and import history](../provenance.md)
   before redistribution. Compare [target-specific runtime notices](https://github.com/guardtrellis/guardtrellis/pull/167)
   with the libraries actually shipped.
3. **Sahil and a code owner** compare [review rules](../runbook.md) with actual
   checks on the target branch. Test that a current approval is required for
   protected changes and that a missing check, stale approval or author-only
   sign-off cannot advance them. Verify the deletion and force-push restrictions.
   Resolve mismatches before merge. Sahil controls promotion to `main`.
4. **Omkar** records each wave decision against the reviewed revision. A passed
   check or an unanswered request cannot authorise publication. Agree the list
   of channels before measuring distribution. Report the number verified live
   out of that total, including a measured zero when applicable.

## Check the build once, then verify each delivery

Omkar produces one set of artifacts from the approved source. A separate job
without signing access must download and verify each one. Sahil reviews the
evidence and repeats the consumer download after each approved publication.

- Match `VERSION`, tag, commit, workflow and build identity. Expect CLI targets
  `darwin-arm64`, `darwin-x64`, `linux-arm64`, `linux-x64` and `windows-x64`.
  Map the last to `win32-x64` in VS Code. Stop for any missing or extra target.
- Compare `guardtrellis-{version}-{target}{ext}` with verified `SHA256SUMS`.
  Compare its `guardtrellis-manifest.json` byte for byte with the published
  `guardtrellis-{version}-{target}.manifest.json` and check every listed file.
  Check the applicable signatures, build provenance and CycloneDX inventory
  (`.cdx.json`) for each deliverable. Exercise a mismatched test fixture and
  require rejection before installation.
- Verify the [workflow and tag](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations)
  for every platform download, including the installer, checksums and manifest.
  For example, **only after an approved v0.3.0 build exists**, verify a downloaded
  installer before execution.

```sh
gh attestation verify install.sh --repo guardtrellis/guardtrellis \
  --signer-workflow guardtrellis/guardtrellis/.github/workflows/release-platform.yml \
  --source-ref refs/tags/v0.3.0 --deny-self-hosted-runners
```

Use the [offline instructions](../../install/README.md) with an independently
obtained trust root when disconnected. A rehearsal that bypasses attestation
cannot satisfy the release check.

## Channel handoff

| Route | What Sahil confirms before approval | What to test on the delivered package |
| --- | --- | --- |
| TestPyPI → PyPI | Check [Trusted Publishing](https://docs.pypi.org/trusted-publishers/adding-a-publisher/) on both indexes for this organisation, repository, `release.yml` and the respective `testpypi` or `pypi` environment. Confirm required reviewers on GitHub separately. | Follow the [SDK procedure](../../sdk/docs/releasing.md). Require successful SDK push CI on the same `main` commit. Validate the wheel and sdist with strict Twine checks. Compare `release.json`, candidate ID, TestPyPI verification and retained bytes. Promote the same artifact ID by separate approval. Re-download both public files, match hashes and description, then install each in isolation. |
| GitHub Releases and Linux | Confirm tag ownership, workflow identity, independent verification and retention of attestations. | Follow the quickstart from the actual download on clean x64 and arm64 systems. Check the supported runtime, executable, doctor output and hook path. |
| macOS | Confirm [Developer ID](https://developer.apple.com/developer-id/) access. Agree Application signing for code and libraries and Installer signing for the package. | Verify the signed code, package identity `dev.guardtrellis.cli`, notarisation and stapled ticket. Check first launch, upgrade and offline use on Apple silicon and Intel. |
| Windows | Confirm the legal publisher and timestamping route. Check [SignPath Foundation eligibility](https://signpath.org/terms), including prior release in the form to be signed, before selecting that route. | On clean x64 Windows inspect `Get-AuthenticodeSignature` and run [SignTool](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool) with `verify /pa /all /v guardtrellis.exe`. Match the expected publisher, chain and timestamp. Check paths containing spaces. |
| Homebrew, winget and Scoop | Use [the existing repository](https://github.com/guardtrellis/guardtrellis/pull/165) with its explicit Git URL for Homebrew and Scoop. Promote `Formula/guardtrellis.rb` and `bucket/guardtrellis.json` together only after checking the signed downloads. Submit `GuardTrellis.GuardTrellis` to WinGet separately. | Use one channel per fresh machine. Install, upgrade, run a protected action, then remove. Check the path actually called by the hook after upgrade. Do not assume a package manager uses the installer’s default path. |
| VS Code Marketplace and Open VSX | Confirm [Marketplace publisher](https://code.visualstudio.com/api/working-with-extensions/publishing-extension) and [Open VSX namespace](https://github.com/eclipse-openvsx/openvsx/wiki/Publishing-Extensions) independently. [The editor review](https://github.com/guardtrellis/guardtrellis/pull/160) selects `SahilMathur.guardtrellis-vscode`. Check both manifests against this ID, [support](https://github.com/guardtrellis/guardtrellis/issues) and [private reporting](https://github.com/guardtrellis/guardtrellis/security/advisories/new). Verify the logo, Windows import provenance and [notices](../../arms/vscode/README.md). | Regenerate the manifest after signing. Build every VSIX from that target’s verified archive. Match the payload, include the binary inventory in the VSIX inventory, attest, then install through each store and verify the delivered identity. Try a trusted and a restricted workspace. Remove hooks before removing the stable CLI. |
| Claude Code | The [root listing](https://github.com/guardtrellis/guardtrellis/pull/168) selects `./arms/claude-code/plugin`. The [local marketplace](../../arms/claude-code/README.md) selects `./plugin`. Verify the [publisher and source](https://code.claude.com/docs/en/plugins/create-marketplace) on the actual release tag. | Test the tagged repository, local install and managed rollout in separate fresh profiles. Keep direct hooks separate from the plugin. Check one event per action, masking, failure limits, disable and removal. |
| Cursor | Review the proposed attribution, listing ownership, logo rights, licence and versioned [plugin](../../arms/cursor/README.md). Keep the older SDK helper separate. | Install from the listing. Observe a prompt, read, tool argument and result on the named desktop version. Record gaps. Keep this route experimental until verified. |
| Codex and Copilot | Review the [Codex trust step](../quickstart/codex.md) and the [Copilot routes](../../arms/copilot/README.md). Render the cloud template with final version and hashes. | Check human trust after install and upgrade. Test Copilot CLI user hooks and the portable project route separately. Use the default install location for the latter. Verify cloud setup and an actual cloud action independently. Exclude VS Code agent mode from the CLI result. |

## Rollout and recovery

- **Stage first.** After staging approval, verify TestPyPI, draft release files
  and each available preview route. Time [first use](beta.md) on fresh Linux,
  macOS and Windows machines without a Python prerequisite. Record three
  separate results, each under 300 seconds including download, verification,
  setup, a successful benign control and the first observed protected block.
- **Delay one channel.** Run old integration with new SDK and the reverse.
  Check compatible pairs, minimum-version and protocol failures, what reached
  the host, and whether the user can recover. Keep a pending listing hidden.
  Retry only the pending channel after comparing the already published IDs.
- **Rehearse a stop.** Before publication, quarantine a bad candidate. After
  partial publication, pause the remaining channels, record affected versions
  and routes, remove affected guidance and prepare an advisory. Follow the
  provider’s withdrawal procedure with approval. A [PyPI yank](https://docs.pypi.org/project-management/yanking/)
  leaves existing installations and exact pins to address. Try the
  [local recovery exercise](https://github.com/guardtrellis/guardtrellis-platform/tree/c2e996adc1b56f3395fc95e3161415c22da8dcfc/tools/recovery).
  Test a new patch on existing and clean installs, including the hook path.
  Keep signed assets immutable. Resume only after a new recorded decision.
- **Release in order.** After the release gate and explicit approvals, verify
  PyPI and GitHub first, then package managers, stores, plugins and templates.
  Advertise each route only when its download and first-use checks pass.
- **Verify monitoring.** In an approved test destination, exercise a client
  update, dependency finding, false positive, release note, gate result and
  daily digest. Record receipt and responsible person. A client change opens
  a compatibility review. On a phone, check that the owner sees the revision,
  evidence and blockers. Try missing evidence and an overdue reversible case.
  The [12-hour default](../runbook.md#decisions) cannot approve restricted work.

## Copy one record per route and target

```text
Channel / OS / architecture / client version
Status [pending | staged | verified live | paused | withdrawn]
UTC / responsible maintainer / reviewer / recovery owner
Version / commit / tag / producing workflow run / immutable artifact ID
Expected vs delivered SHA-256 or registry signing identity
Signature / attestation / provenance / inventory evidence
Verified URL / clean install / upgrade / first block seconds / removal
Delayed channel result / stop and recovery result / known limitations
Owner decision and evidence link / next check
```

Record public metadata only. Put sensitive findings in [private reporting](https://github.com/guardtrellis/guardtrellis/security/advisories/new).
