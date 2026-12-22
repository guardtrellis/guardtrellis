# Run a limited first-use trial

[Review and scope](README.md) · [Local timing worksheet](https://github.com/guardtrellis/guardtrellis-platform/tree/d26401f69362cf836a0f548c12ea09114ec5209b/tools/first-use) · [Public feedback form source](../../.github/ISSUE_TEMPLATE/preview_feedback.yml)

**Draft for review.** Invitations are on hold. Start with one workflow per
participant. Use a disposable project, a fresh profile, invented data and an
approved package. A reviewer should be able to tell which action worked, what
the person saw and what actually reached a recipient.

## Before inviting anyone

Sahil records the public commit, package digest, verified download, supported
client and OS, policy, setup steps, limits and recovery contact. Omkar confirms
the candidate and the permitted scope. Both record the decision separately
from public release approval. A PR build alone cannot start this trial.

Pick one row from the [tested Mac versions](README.md#which-users-to-invite-first).
Recruit people who already use that workflow, then include a first-time user
to check setup. Ask for no workspace access. Use the same instructions for
everyone on a route. Keep a list of outstanding invitations separate from
technical results. A team trial needs its own permission to use a disposable
workspace. Exclude managed settings, shared machines and production data.

## Invitation draft

> Would you try one GuardTrellis preview workflow in **[client and OS]**?
> We want to see whether you can **[action]**, understand the result and
> remove the integration without help. It covers **[exact scope]**.
> **[Most important limit]** can still reach the recipient. Please use only
> the fictional example in a disposable project. The trial is optional and
> you can stop at any time. Use **[verified download and guide]** and
> **[approved feedback route]**. We need the outcome, never your prompts,
> credentials, files or logs.

Replace each bracketed field. Omit a route while a field is unknown. Confirm
what the host itself may send before using it. Prefer a local recorder. Leave
delivery unobserved if there is no independent way to check it.

## The session

1. Record the version and expected digest in the [offline worksheet](https://github.com/guardtrellis/guardtrellis-platform/tree/d26401f69362cf836a0f548c12ea09114ec5209b/tools/first-use).
   Save each attempt locally. Start before the first download. If verification
   fails, stop before executing anything. Record which step failed.
2. Install **one** route. Ask the participant to explain which actions they
   expect it to cover and what a warning means. Record misunderstandings.
3. Perform a harmless action, then run its fictional counterpart from the
   approved guide. Stop the timer at the first observed block or failure.
   Keep observed messages, action counts and recipient outcomes separate.
4. Correct the input and repeat. Restart the host. Confirm the route is still
   active. Run only an approved upgrade. Check for duplicates or a trust
   request. Remove the integration and verify the old setup still works.
5. Ask which step was unclear, which limit surprised them and whether they
   could repeat the steps independently. Record any help needed.

| Trial | Harmless control and marked action | What to check during the debrief |
| --- | --- | --- |
| [Claude Code](../quickstart/claude-code.md) | Start a fresh session with direct user hooks. Send a harmless prompt once, then the guide's invented token prompt. | Check for a block and no delivery, then one clean retry. Errors from failed tools may reach the model. Test the plugin in a separate profile. |
| [Codex CLI](../quickstart/codex.md) | Review each installed command in `/hooks`. Proceed only if the participant trusts it. Compare a clean prompt and the marked prompt. | The host controls trust. Check it after restart and upgrade. Without trust, content can pass through. A successful doctor check alone cannot verify trust. |
| [VS Code](../quickstart/vscode.md) | In a trusted local window run **Check Setup**, then **Prepare Checked Draft** on a clean selection and the fictional sample. | Inspect the masked draft. Confirm unchanged source, discard it, then test an explicit copy with synthetic data. Warnings allow edits. This is an editor trial and cannot satisfy the timed block gate. |

Do not use a live secret to confirm removal. For direct hooks use the
guide's uninstall command. Remove any extension-installed hooks before
uninstalling the extension. Retain a shared binary if another integration
uses it. Compare the settings with the local baseline without submitting them.

## Review outcomes

Sahil groups attempts by candidate, OS, host version, scope, policy and
install route. For each group report attempts, completed unaided, verified
blocks, unknown outcomes, duplicates, successful removals, time range and
common sticking points. Count interrupted attempts in the denominator.
Keep retries separate. A clean download through verified first block must take
**under 300 seconds** on each required OS. Masking, warnings, editor previews
and prepared archives have separate results. Never pool OS timings.

Pause a route on an unexpected delivery, unexpected tool execution, failed
verification, unmanaged settings change or broken removal. Keep sensitive
details off GitHub issues. Route security concerns to
[private reporting](../../SECURITY.md). Omkar reproduces product failures
with synthetic examples. Sahil updates the instructions, follows up with
affected participants through the agreed channel and repeats the failed step
and its control on the replacement build before proposing a restart.

## What to send back

The worksheet runs locally and sends nothing. Review exports before sharing.
For a public [issue](https://github.com/guardtrellis/guardtrellis/issues/new/choose)
use the preview form when available. Otherwise use the short template below.
Posting exposes the author's GitHub identity. Do not upload the worksheet or
screenshots by default. Keep only the agreed result and delete scratch copies
after review under the participant's agreement.

```text
Client version, OS family, architecture and product revision
Install method, policy, scope, trust state and step
Clean control and marked result in the interface
Independent recipient outcome and tool count, or unobserved
Elapsed seconds, start point and any help needed
Retry, restart, upgrade and removal results
One thing to improve
```

Leave out prompts, files, local paths, account names, logs and personal
details. See [Support](../../SUPPORT.md) for help. A passing trial covers
only that workflow on that version.
