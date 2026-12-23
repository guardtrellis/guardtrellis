# What the 0.3.0 preview covers

[First use](beta.md) · [Try Python on macOS](macos-python.md) · [Verify a release channel](distribution.md) · [Preview copy and SDK upgrade](communications.md) · [Report a problem](../../SUPPORT.md)

The public install is the [Python SDK on PyPI](https://pypi.org/project/guardtrellis/).
The agent and editor integrations are a preview until 0.3.0 is released. Coverage depends on
the action, client, policy and trust settings.

## Which users to invite first

Start with local Apple silicon users on one of the first three rows. Agree an approved install
route, a synthetic first check, recovery, removal and a support contact before inviting anyone.

| Client | What a tester can check | Limit to put next to the setup instructions |
| --- | --- | --- |
| [Claude Code](../quickstart/claude-code.md) | Direct user hooks or the local plugin, separately. Marked prompts, Bash arguments and MCP arguments are stopped. Successful results can be masked. | A failed command can send its error text. Masking a result does not undo the action. |
| [Codex CLI](../quickstart/codex.md) | User hooks the person has trusted. Marked prompts, shell calls and shell output are stopped. | Without trust, prompts reach the model. Check trust after setup and after every change. Hosted tools are not covered. |
| [VS Code](../quickstart/vscode.md) | In a trusted local workspace, prepare, review, copy or discard a checked draft. | Diagnostics do not prevent edits. Chat, completions, agent mode, web and remote workspaces are excluded. |
| [Copilot CLI](../quickstart/copilot.md) | Selected tool calls and results, with user or portable project hooks. | Prompts and failed tools' errors can pass through. A hook timeout lets the tool call run. Cloud needs its own trial. |
| [Cursor](../quickstart/cursor.md) | Setup, health and removal. | Not yet tried in the signed-in desktop app. Do not advertise protection or file-read denial. |

A warning permits delivery. Keep the [policy table](../spec/decision-table.md),
[security model](../security-model.md) and [privacy notes](../privacy.md) beside each claim.
[Host capabilities](../spec/host-capabilities.md) records the client version behind each one.
A result on one version or package does not carry over to another.

## Where status lives

This page has no dates, scores or pull request status. Gate results come from the
[evidence run](../runbook.md) on the commit being reviewed. Review and release decisions are
recorded on the pull request or issue they belong to.

Never attach real prompts, hook payloads, credentials, full local paths or unsanitized logs.
Report security concerns through
[private reporting](https://github.com/guardtrellis/guardtrellis/security/advisories/new).
