# What the 0.3.0 preview covers

[First use](beta.md) · [Try Python on macOS](macos-python.md) · [Verify a release channel](distribution.md) · [Preview copy and SDK upgrade](communications.md) · [Report a problem](../../SUPPORT.md)

The public install is the [Python SDK on PyPI](https://pypi.org/project/guardtrellis/).
The agent and editor integrations are a preview until 0.3.0 is released. Coverage depends on
the action, client, policy and trust settings.

## Which users to invite first

Start with an approved local workflow on Apple silicon. Before inviting anyone, agree
on the install route, a synthetic first check, recovery, removal and a support contact.

| Client | What a tester can check | Limit to put next to the setup instructions |
| --- | --- | --- |
| [Claude Code](../quickstart/claude-code.md) | Test marked prompts, Bash arguments and MCP arguments with direct hooks. Test the local plugin separately with a prompt and Bash. Check masking on each supported result type. | A failed command can send its error text. Masking a result does not undo the action. |
| [Codex CLI](../quickstart/codex.md) | Review and trust the user hooks, then try a marked prompt, shell command and shell output. | Without trust, prompts reach the model. Check trust after setup and after every change. Check file tools separately. Hosted tools and failed-tool errors remain outside this trial. |
| [VS Code](../quickstart/vscode.md) | In a trusted local workspace, prepare, review, copy or discard a checked draft. | Diagnostics do not prevent edits. Chat, completions, agent mode, web and remote workspaces are excluded. |
| [Copilot CLI](../quickstart/copilot.md) | Prompts, selected tool calls and results, with user or portable project hooks. | Failed tools' errors can pass through. A machine that stops the hook's shell, or stalls for 30 seconds, lets the prompt or tool call through. Cloud needs its own trial. |
| [Cursor](../quickstart/cursor.md) | Try a fictional prompt, shell argument and local MCP argument with direct project hooks and a clean retry. Test the plugin separately. | The experimental route needs independent review. Shell output may expose the original value. A read refusal cannot establish that file content stayed out of context. |

A warning permits delivery. Keep the [policy table](../spec/decision-table.md),
[security model](../security-model.md) and [privacy notes](../privacy.md) beside each claim.
Compare [host capabilities](../spec/host-capabilities.md) with a trial on the exact
client version and package being offered.

## Where status lives

Check the [evidence run](../runbook.md) on the commit under review. Record each decision
on the relevant pull request or issue.

Never attach real prompts, hook payloads, credentials, full local paths or unsanitized logs.
Report security concerns through
[private reporting](https://github.com/guardtrellis/guardtrellis/security/advisories/new).
