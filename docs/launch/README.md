# GuardTrellis 0.3.0 launch review

**23 December 2026 · [PR #148](https://github.com/guardtrellis/guardtrellis/pull/148) · [product 864ac38](https://github.com/guardtrellis/guardtrellis/tree/864ac38f1d9c05119594b3e6d141535c56693757)**

Keep the [Python SDK 0.2.1](https://pypi.org/project/guardtrellis/0.2.1/) as the public install. Hold the merge, invitations and publication for separate decisions. The candidate provides local checks through four agent integrations and an editor. Coverage depends on the individual action, host, policy and trust settings.

[Run a first-use trial](beta.md) · [Local timing worksheet](https://github.com/guardtrellis/guardtrellis-platform/tree/d26401f69362cf836a0f548c12ea09114ec5209b/tools/first-use) · [Report a problem](../../SUPPORT.md)

[Try Python on macOS](macos-python.md) · [Verify a release channel](distribution.md) · [Preview copy, demo and SDK upgrade](communications.md)

## Review queue

| Review | What changed | What the reviewer should check |
| --- | --- | --- |
| [Installer diagnostics #158](https://github.com/guardtrellis/guardtrellis/pull/158) | Rejected input stays out of diagnostics. Hooks keep a stable Homebrew path when it resolves to the running CLI. | After upgrading, remove the old installation and run the hook. Check that a mismatched link is ignored. Re-run the affected code scanning checks on the integration head. |
| [Installed client tests #159](https://github.com/guardtrellis/guardtrellis/pull/159) | Portable package, lifecycle, policy, tool and timeout checks. Fresh client processes send synthetic requests to a local recorder. | Compare the trusted and untrusted controls. A missing model call alone cannot distinguish a block from a broken client. |
| [Editor and demo #160](https://github.com/guardtrellis/guardtrellis/pull/160) | Set the extension ID and support links, clarify Copilot setup scope, check saved edits and verify what the offline model receives. | Compare the [two installed dialogs](https://github.com/guardtrellis/guardtrellis-platform/blob/a7c4191df1bce6b61253521e712b12a3c4daebba/tests/acceptance/runs/2026-12-22-pr148-macos.md#copilot-setup-in-the-installed-editor). Only the rebuilt extension explained all three scopes. |
| [Copilot setup #162](https://github.com/guardtrellis/guardtrellis/pull/162) | Run the final template check on stock macOS Bash and test arm64 paths. | Confirm absolute paths, home directories with spaces, version and protocol checks. The target runner is Linux. Cloud delivery remains open. |
| [Plugin descriptions #163](https://github.com/guardtrellis/guardtrellis/pull/163) | Narrow Claude Code and Cursor listings, setup and troubleshooting to the observed behavior. | Compare failed tools and file reads with the known limits before considering either listing. |
| [SDK migration #164](https://github.com/guardtrellis/guardtrellis/pull/164) | Keep 28 older documentation paths and three section links working. This review adds the [root contributor guide](../../CONTRIBUTING.md). | Follow both historical and current links from the published 0.2.1 wheel. Recheck after the platform reaches the default branch. |
| [Package managers #165](https://github.com/guardtrellis/guardtrellis/pull/165) | Stage the Homebrew formula and Scoop manifest in the existing product repository. | Check the explicit Git URL for both clients. Compare the signed downloads and hashes before promoting the two files together. |
| [Security support #166](https://github.com/guardtrellis/guardtrellis/pull/166) | Define the 0.2.x transition and response targets. | Verify the [upgrade wording](communications.md#what-existing-users-need-to-know). Confirm a backup responder before making public commitments. |
| [Runtime notices #167](https://github.com/guardtrellis/guardtrellis/pull/167) | Carry the target’s CPython licence into each CLI archive and its corresponding editor extension. | Compare all five notices with native builds. Check the Windows section even when assembling on another OS. |
| [Claude Code discovery #168](https://github.com/guardtrellis/guardtrellis/pull/168) | Add a root marketplace to this repository and keep the local install. | Use one route per fresh profile. Verify the release tag, managed setup, a single hook invocation per action and clean removal. |
| [Stripe examples #169](https://github.com/guardtrellis/guardtrellis/pull/169) | Exercise six suffixes across default, opt-in and legacy behavior. | Confirm the exact action and delivered text for known misses. Keep the evidence check in sync with the tests. |
| [CLI captures #170](https://github.com/guardtrellis/guardtrellis/pull/170) | Replay versioned hook inputs with ordinary, planted and audit cases. | Preserve the original documentation examples and both Copilot formats. Combine the SDK test-count increases from #158 and #170. |
| [Independent acceptance #21](https://github.com/guardtrellis/guardtrellis-platform/pull/21) | Separate the candidate commit from the catalogue overlay. Check ten workflow packages and preserve dated observations. | Reproduce the [package comparison](https://github.com/guardtrellis/guardtrellis-platform/blob/a7c4191df1bce6b61253521e712b12a3c4daebba/docs/review-pr148-builds.md) and inspect the [Mac trials](https://github.com/guardtrellis/guardtrellis-platform/blob/a7c4191df1bce6b61253521e712b12a3c4daebba/tests/acceptance/runs/2026-12-22-pr148-macos.md). |
| [Website preview #22](https://github.com/guardtrellis/guardtrellis-platform/pull/22) | Five guides, compatibility table, fixed examples, SDK setup, privacy and beta interest. | Review the claims and public issue handoff. Merging this separate change publishes the website. |

Product changes target the head branch of #148. The catalogue and site have separate histories and release paths. The tests above use the original packages unless explicitly described as a local rebuild. A review link is not evidence that a change has landed.

## Which users to invite first

The proposed first cohort is local Apple silicon users on the versions below. Require one approved installation route, a synthetic first check, understandable recovery, removal and a support contact before inviting anyone. Broaden by named operating system and action as evidence arrives.

| Route observed on macOS 27.0.1 arm64 | What a tester can check | Limit to put next to the setup instructions |
| --- | --- | --- |
| [Claude Code](../quickstart/claude-code.md) 2.1.335 | Direct user hooks or local plugin separately. Marked prompts and Bash arguments were blocked. Selected successful Read and Bash results were masked. Privacy blocked a fictional email with user hooks. | A failed command can send its error text. Changing a result cannot reverse execution. Other tools need their own controls. |
| [Codex CLI](../quickstart/codex.md) 0.173.0 and 0.177.4 | User hooks on a trusted invocation. Marked prompts, shell calls and marked shell output were stopped on the exercised paths. | Untrusted prompts reached the recorder. Verify human trust after setup and after changes. Native reads and hosted tools remain outside the claim. |
| [VS Code](../quickstart/vscode.md) 1.148.0 | Trusted local workspace with the matching VSIX. Prepare, review, copy or discard a draft. Automatic checks report findings. Privacy opts into personal data. | Diagnostics do not prevent edits. Chat, completions, agent mode, web and remote workspaces are excluded. |

**[One local MCP tool](https://github.com/guardtrellis/guardtrellis-platform/blob/a7c4191df1bce6b61253521e712b12a3c4daebba/tests/acceptance/runs/2026-12-22-pr148-boundaries.md#mcp-tool).** With Claude Code and trusted Codex CLI user hooks, a marked argument never reached the tool. The successful result reached the model with the detected value masked and the surrounding words intact. The original error text from a failed call reached the model on both clients. These trials cover one tool and use a local recorder. An explicit MCP checker sees only what someone sends it.

**Separate evaluations.** [Copilot CLI](../quickstart/copilot.md) 1.0.119 has user and portable project trials for selected tool actions. On both routes a pre-tool error exit stopped the action, while a timeout let it run. Prompts and failed-tool errors can pass through. Cloud delivery needs a separate run.

[Cursor](../quickstart/cursor.md) has only setup and simulated event checks. [B14](https://github.com/guardtrellis/guardtrellis-platform/blob/a7c4191df1bce6b61253521e712b12a3c4daebba/docs/spec/acceptance.md#b14) expects four draft checks. The [plugin commands](../../arms/cursor/plugin/commands/) cover setup, health and removal. Agree the intended scope before the desktop trial. Do not advertise installed protection or file-read denial.

A warning permits delivery. Keep the [policy table](../spec/decision-table.md), [security model](../security-model.md) and [privacy notes](../privacy.md) beside each claim. A client report on a new version or an earlier SDK preview cannot be transferred to a different package.

## Evidence and decisions

- **Original candidate.** On `864ac38`, 31 of [62 cases](https://github.com/guardtrellis/guardtrellis-platform/blob/a7c4191df1bce6b61253521e712b12a3c4daebba/docs/spec/acceptance.md) passed locally, one was incomplete and 30 had no local check. The [ledger](https://github.com/guardtrellis/guardtrellis-platform/blob/a2eff3edac6ca5e8740b66dbafd83ef74bfbee31/tests/acceptance/results.csv) has 106 installed observations across 27 of 36 app cases on that build. [Nine cases](https://github.com/guardtrellis/guardtrellis-platform/blob/a7c4191df1bce6b61253521e712b12a3c4daebba/tests/acceptance/runs/2026-12-22-pr148-boundaries.md#what-still-needs-evidence) still lack an installed row. The original VSIX failed B18 because its dialog omitted which Copilot clients the setup covers. It passed repeat setup and removal. A passing exposure control records a limitation.
- **Local detection checks.** On [#169 at 4e55302](https://github.com/guardtrellis/guardtrellis/tree/4e5530233bcca95d5ae28efdebadf67f2737d529), all 168 checks for A06 passed. The [rerun](https://github.com/guardtrellis/guardtrellis-platform/blob/a2eff3edac6ca5e8740b66dbafd83ef74bfbee31/tests/acceptance/runs/2026-12-23-pr148-cli.md#a06-local-checks) passed all 32 locally testable cases with zero incomplete. The other 30 have no local check. App cases overlap these counts. Recollect installed evidence on the integrated build.
- **Hook inputs.** [#170 at 05b7dc4](https://github.com/guardtrellis/guardtrellis/blob/05b7dc44321f38dd8d852a4f2d83cbf496421a2d/tools/capture/README.md) adds 14 examples from Claude Code, Codex and both Copilot CLI formats. The packaged Mac CLI passed all 140 conformance cases. A01 still needs Cursor desktop inputs, including MCP and Tab. Both Copilot formats came from the CLI. Test the cloud agent and VS Code agent mode independently.
- **Packaging.** All five CLI archives and five inspection VSIX packages matched their own workflow digests. On both Linux targets the separately built extension payload differed from the CLI in three files. Packaging from the actual archives resolved the comparison locally. Sign and re-verify the final bytes before distribution.
- **Later rehearsal.** With drafts #158–168 applied locally, all 46 artifacts passed 155 checks. The five [#167 CLI archives](https://github.com/guardtrellis/guardtrellis/actions/runs/51132982492) do not include #158’s hook change. The Mac test packages were unsigned. Rebuild all five targets from the integrated commit and verify them independently.
- **Merge.** At the review date #148 still required changes. Code scanning remained red. Sahil and another code owner should review the resulting head, the alert dispositions, the applicable branch rules and the scope of [#153](https://github.com/guardtrellis/guardtrellis/pull/153) with Omkar. A green child PR cannot clear the parent review.
- **Wave 3.** The [19 December run](https://github.com/guardtrellis/guardtrellis/actions/runs/50480191110/job/155767742336) passed Waves 1 and 2. Quality was 8.0 against 8.5. Run the current mutation suite and verify at least 85%. Enforcement was 5.5 against 7.0. Four verified, eight partial and four uncovered actions give 8.8 of 16 points. Verifying the two uncapped Cursor actions adds at most 0.8, reaching 6.0 of 10. Omkar needs a plan for the remaining protection gap. Keep the [thresholds](../../gates/thresholds.toml) intact.
- **Public launch.** Require fresh evidence on one revision across all nine dimensions, at least 8.0 overall and 7.0 each in detection, enforcement, robustness, installation and release security. Verify the complete first block in under 300 seconds on each of Linux, macOS and Windows. The Mac rehearsal used a prepared archive and skipped attestation. Neither that timing nor a placeholder distribution score qualifies.

## Record the decision

Use the [runbook](../runbook.md) and record the following on the relevant review or wave issue. A blank or superseded entry remains pending.

| Decision | Responsible | Record before proceeding |
| --- | --- | --- |
| Integrate the changes | Sahil and an eligible code owner | Reviewed head, resolved findings, required checks and branch controls |
| Advance a wave | Omkar | Gate report for that head, exclusions, unresolved risks and explicit decision |
| Invite a limited cohort | Sahil and Omkar | Version, OS, exact workflow, package identity, limits, first-use results, route for feedback and stop criteria |
| Publish a channel | Sahil after owner approval | Verified build, signing identity, channel access, rollback owner, live download and clean-install result |

Never attach real prompts, hook payloads, credentials, full local paths or unsanitized logs. Report security concerns through [private reporting](https://github.com/guardtrellis/guardtrellis/security/advisories/new).
