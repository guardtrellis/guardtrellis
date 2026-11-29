# Host capabilities

What each agent host lets a hook see and do, checked against each host's hook reference on
29 Nov 2026. Every arm and every decision in `decision-table.json` is bound by this page.
The machine-readable form is the `host_events` section of `decision-table.json`; a test
keeps the two in step.

**Evidence tiers.** `docs` means the row is taken from the host's documentation only.
`captured` means a real payload from that host version is in `tests/fixtures/hosts/`.
`verified` means a Wave 3 trial showed the decision being enforced. Nothing is above
`docs` yet; `tools/capture/` is how rows move up.

## Claude Code

Source: [Claude Code hooks reference](https://code.claude.com/docs/en/hooks).

| Event | What the hook gets | What it can do | If the hook fails | Tier |
| --- | --- | --- | --- | --- |
| `UserPromptSubmit` | `prompt` | Block (`decision: "block"`, exit 2); add context; `suppressOriginalPrompt` hides the text from the block message, but the transcript can still hold it | Proceeds, unless the handler sets `onFailure: "block"` (2.1.295+) | docs |
| `PreToolUse` on `Read` | `file_path`, `offset`, `limit` only, never the content | Deny (`permissionDecision: "deny"`) by path | As above | docs |
| `PreToolUse` on `Bash`, `WebFetch`, MCP | `tool_input` (for Bash: `command`, `description`, `timeout`, `run_in_background`) | Deny; rewrite arguments with `updatedInput` | As above; a timed-out `PreToolUse` hook does not block unless `onFailure: "block"` | docs |
| `PostToolUse` | `tool_input`, `tool_response`, `tool_use_id` | Replace what the model sees with `updatedToolOutput`, which must match the tool's output shape; for built-in tools a mismatched value is ignored and the original is used. MCP output is not schema-checked | Exit 2 only shows stderr to the model, since the tool already ran | docs |
| `PostToolUseFailure` | `tool_input`, `error` (string), `is_interrupt` | Add context only; cannot change the error text | Same | docs |

Defaults: command hooks time out after 600 s, 30 s on `UserPromptSubmit`. Exit 0 applies the
JSON on stdout; exit 2 blocks on pre-events and prompts; any other code proceeds. Hook config
edits take effect in a running session, so self-protection is the SDK's job (WS1.3).

## Codex

Source: [Codex hooks](https://learn.chatgpt.com/docs/hooks).

| Event | What the hook gets | What it can do | If the hook fails | Tier |
| --- | --- | --- | --- | --- |
| `UserPromptSubmit` | `prompt`, plus `model`, `turn_id`, `permission_mode` | Block (`decision: "block"` or exit 2); add context | Proceeds | docs |
| `PreToolUse` | `tool_name` (`Bash`, `apply_patch`, `mcp__<server>__<tool>`), `tool_input` (`command` for Bash and `apply_patch`; arguments for MCP and local tools) | Deny (`permissionDecision: "deny"`); rewrite with `updatedInput`; `ask` is not supported | Proceeds | docs |
| `PostToolUse` | Same, plus `tool_response` | Cannot edit the result. `decision: "block"` with a `reason` replaces the result the model sees with that reason | Proceeds | docs |

There is no Read or WebFetch hook; hosted tools such as web search bypass hooks. Hooks are
skipped until trusted, and trust is tied to the hook's hash: a changed hook, or a changed
script a plugin bundles, needs a new review. Managed hooks (system, MDM, `requirements.toml`)
are trusted by policy. Default timeout 600 s.

## GitHub Copilot (CLI and cloud agent)

Source: [Copilot hooks reference](https://docs.github.com/en/copilot/reference/hooks-reference).

| Event | What the hook gets | What it can do | If the hook fails | Tier |
| --- | --- | --- | --- | --- |
| `userPromptSubmitted` | `prompt` | Nothing: config-file command hooks have their output dropped | Proceeds | docs |
| `preToolUse` | `toolName`, `toolArgs` (camelCase) or `tool_name`, `tool_input` (snake_case variant) | Deny (`permissionDecision: "deny"` with a reason, or exit 2); rewrite with `modifiedArgs`; on the cloud agent `ask` counts as deny | A crash or non-zero exit denies the call; a timeout lets it through | docs |
| `postToolUse` | `toolResult` with `resultType` and `textResultForLlm` (snake_case: `tool_result`, `result_type`, `text_result_for_llm`) | Replace the result with `modifiedResult` (`resultType`, `textResultForLlm`) | Proceeds | docs |

Config lives in `.github/hooks/*.json` (`version: 1`, `bash`/`powershell` commands, `timeoutSec`
default 30). It is committed with the repo, so every collaborator and the cloud agent load it.
VS Code's agent mode is listed only once a payload from it has been captured.

## Cursor

Source: [Cursor hooks](https://cursor.com/docs/agent/hooks).

| Event | What the hook gets | What it can do | If the hook fails | Tier |
| --- | --- | --- | --- | --- |
| `beforeSubmitPrompt` | `prompt`, `attachments` | Block (`continue: false`, `user_message`) | Proceeds unless `failClosed: true` | docs |
| `beforeReadFile` | `file_path`, `content`, `attachments` | Deny (`permission: "deny"`) | Proceeds unless `failClosed: true` | docs (deny not reliably enforced: open bug, Cursor forum thread 154377) |
| `beforeTabFileRead` | `file_path`, `content` | Deny | As above | docs |
| `beforeShellExecution` | `command`, `cwd`, `sandbox` | Deny, ask, or allow, with `user_message` and `agent_message` | As above | docs |
| `beforeMCPExecution` | `tool_name`, `tool_input` (JSON string), `mcp_server_name` | Deny, ask, or allow | As above | docs |
| `postToolUse` | `tool_name`, `tool_input`, `tool_output` (JSON string) | Replace MCP output with `updated_mcp_tool_output`; nothing for other tools | Proceeds | docs |
| `afterShellExecution` | `command`, `output` | Nothing: no output fields | — | docs |

For permission hooks, invalid JSON or a schema mismatch blocks the action, and exit 2 denies.
Other exit codes proceed unless `failClosed: true`. When several hooks run, deny beats ask,
and ask beats allow.

## What follows for the arms

| Channel | Claude Code | Codex | Copilot | Cursor |
| --- | --- | --- | --- | --- |
| Prompt | Block | Block | Not protected | Block |
| File read | Redact after reading; deny sensitive paths before | Not gated | Redact after the tool runs | Deny with content in hand (pending the bug) |
| Tool arguments | Deny | Deny (Bash, `apply_patch`, MCP) | Deny | Deny (shell, MCP) |
| Tool output | Redact | Block with a redacted reason | Redact | Redact MCP only; shell output not protected |
| Hook failure | Blocks with `onFailure` (2.1.295+) | Proceeds | Crash denies, timeout proceeds | Blocks with `failClosed` |
