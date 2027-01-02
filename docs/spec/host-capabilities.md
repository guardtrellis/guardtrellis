# Host capabilities

What each agent host lets a hook see and do, checked against each host's hook reference on
29 Nov 2026. Every arm and every decision in `decision-table.json` is bound by this page.
The machine-readable form is the `host_events` section of `decision-table.json`. A test
checks that every event there is named in its host's section below; whether the actions
match is checked by review, and by Wave 3's real-host trials.

**Evidence tiers.** `docs` means the row is taken from the host's documentation only.
`captured` means a real payload from that host version is in `tests/fixtures/hosts/`.
`verified` means a Wave 3 trial showed the decision being enforced. A capture records
the input shape only. Actions, failure behavior and any other tool variants stay at
`docs` unless separately verified.

[Capture procedure and limits](../../tools/capture/README.md) · [Host fixtures](../../tests/fixtures/hosts/).
The 23 December 2026 examples came from macOS on Apple silicon with synthetic inputs
and a local model recorder.

## Claude Code

Source: [Claude Code hooks reference](https://code.claude.com/docs/en/hooks).

| Event | What the hook gets | What it can do | If the hook fails | Tier |
| --- | --- | --- | --- | --- |
| `UserPromptSubmit` | `prompt` | Block (`decision: "block"`, exit 2); add context; `suppressOriginalPrompt` hides the text from the block message, but the transcript can still hold it | Proceeds, unless the handler sets `onFailure: "block"` (2.1.295+) | captured · 2.1.335 |
| `UserPromptSubmit` with an `@file` | The prompt as typed, never the file: Claude Code reads it itself, and no tool event fires for it | Block, as for any prompt. GuardTrellis reads the named file and judges its path and content | As above | captured · 2.1.335 |
| `PreToolUse` on `Read` | `file_path`, `offset`, `limit` only, never the content | Deny (`permissionDecision: "deny"`) by path | As above | captured · 2.1.335 (path only) |
| `PreToolUse` on `Bash`, `WebFetch`, MCP | `tool_input` (for Bash: `command`, `description`, `timeout`, `run_in_background`) | Deny; rewrite arguments with `updatedInput` | As above; a timed-out `PreToolUse` hook does not block unless `onFailure: "block"` | captured · 2.1.335 (Bash only) |
| `PostToolUse` | `tool_input`, `tool_response`, `tool_use_id` | Replace what the model sees with `updatedToolOutput`, which must match the tool's output shape; for built-in tools a mismatched value is ignored and the original is used. MCP output is not schema-checked. `decision: "block"` only adds a reason; the model still sees the output | Exit 2 only shows stderr to the model, since the tool already ran | captured · 2.1.335 (Bash only) |
| `PostToolUseFailure` | `tool_input`, `error` (string), `is_interrupt` | Add context only; cannot change the error text | Same | captured · 2.1.335 (Bash only) |

A separate [output check](../../tools/capture/README.md#claude-code-output-check)
on 2.1.335 observed the client accepting forced replacements for every built-in tool it
offers. It checks response shapes and the result sent to the model. Other versions and
unobserved variants remain a gap. What `Monitor` streams reaches the model as a prompt, so
`UserPromptSubmit` checks it.

Defaults: command hooks time out after 600 s, 30 s on `UserPromptSubmit`. Exit 0 applies the
JSON on stdout; exit 2 blocks on pre-events and prompts; any other code proceeds. Hook config
edits take effect in a running session, so self-protection is the SDK's job (WS1.3).

## Codex

Source: [Codex hooks](https://developers.openai.com/codex/hooks).

| Event | What the hook gets | What it can do | If the hook fails | Tier |
| --- | --- | --- | --- | --- |
| `UserPromptSubmit` | `prompt`, plus `model`, `turn_id`, `permission_mode` | Block (`decision: "block"` or exit 2); add context | Proceeds, unless the handler sets `onFailure: "block"` (0.173+) | captured · 0.173.0 |
| `PreToolUse` | `tool_name` (`Bash`, `apply_patch`, `mcp__<server>__<tool>`), `tool_input` (`command` for Bash and `apply_patch`; arguments for MCP and local tools) | Deny (`permissionDecision: "deny"`); rewrite with `updatedInput`; `ask` is not supported | Proceeds, unless the handler sets `onFailure: "block"` (0.173+) | captured · 0.173.0 (Bash and `view_image`) |
| `PostToolUse` | Same, plus `tool_response` | Cannot edit the result. `decision: "block"` with a `reason` replaces the result the model sees with that reason | Proceeds, unless the handler sets `onFailure: "block"` (0.173+) | captured · 0.173.0 (Bash only) |

On 25 December 2026 the local Codex 0.173.0 client offered `view_image` with a
`tool_input.path` on `PreToolUse`. The captured example retains the field types and
uses synthetic paths and IDs. The recorder received an image for each control and a
path denial for a sensitive file. The client did not offer a native text reader.
GuardTrellis also scans the original tool arguments. It does not inspect pixels.

The documented exceptions include hosted tools such as web search and calls sent
directly by an MCP app. With unified exec, `write_stdin` does not repeat the pre-hook
and output may arrive before `PostToolUse`. Shell reads use the shell tool checks.
This trial covered direct local image calls only. Hooks are
skipped until trusted, and trust is tied to the hook's hash: a changed hook, or a changed
script a plugin bundles, needs a new review. Managed hooks (system, MDM, `requirements.toml`)
are trusted by policy. Default timeout 600 s. Also documented and not used in protocol 1:
`PermissionRequest`, `PreModelRequest` and `PostModelRequest`; see `host_events_not_used`.

## GitHub Copilot (CLI and cloud agent)

Source: [Copilot hooks reference](https://docs.github.com/en/copilot/reference/hooks-reference).

| Event | What the hook gets | What it can do | If the hook fails | Tier |
| --- | --- | --- | --- | --- |
| `userPromptTransformed` | `prompt` as typed and `transformedPrompt`, what the model will receive | Replace what the model receives, in this turn and later ones (`modifiedTransformedPrompt`, not empty). It cannot stop the turn or show the user anything; the user's screen and Copilot's session files keep the prompt | Proceeds | captured · CLI 1.0.119 and 1.0.129 |
| `preToolUse` | `toolName`, `toolArgs` (camelCase) or `tool_name`, `tool_input` (snake_case variant) | Deny (`permissionDecision: "deny"` with a reason, or exit 2); rewrite with `modifiedArgs`; on the cloud agent `ask` counts as deny | A crash or non-zero exit denies the call; a timeout lets it through | captured · CLI 1.0.119 (shell only) |
| `preToolUse` on `view` | The same call; the file is in `path`. The snake_case format calls the tool `Read` | Deny by path | As above | captured · CLI 1.0.119 |
| `postToolUse` | `toolResult` with `resultType` and `textResultForLlm` (snake_case: `tool_result`, `result_type`, `text_result_for_llm`) | Replace the result with `modifiedResult` (`resultType: "success"`, `textResultForLlm`); a `modifiedResult` with any other `resultType` replaces nothing (`"failure"` routes it to `postToolUseFailure`). Add `additionalContext`, which the model sees after the tool output | Proceeds | captured · CLI 1.0.119 (shell only) |

Copilot CLI 1.0.119 produced both input formats. The example with camelCase
configuration keys sent `toolArgs` as an object. The JSON string examples from the
documentation remain for compatibility. PascalCase keys produced snake_case input.
The cloud agent and VS Code agent mode still need their own captures.

Config lives in `.github/hooks/*.json` in the repo (`version: 1`, `bash`/`powershell`
commands, `timeoutSec` default 30), which every collaborator and the cloud agent load; the
CLI also reads user-level hooks under `~/.copilot/` and policy-managed locations, which
`guardtrellis install copilot --scope user|managed` targets. Also documented and not used in
protocol 1: `postToolUseFailure` (adds guidance, cannot change the error text),
`userPromptSubmitted` (a config-file hook's output is dropped) and `permissionRequest`; see
`host_events_not_used`. `userPromptTransformed` is documented for the CLI and the cloud
agent. Before CLI 1.0.115 a message sent while the agent was working skipped prompt hooks,
so `guardtrellis doctor` warns below it. A warning on a prompt has nowhere to go and
degrades to `log`.
The "If the hook fails" column is Copilot's own rule. The command install writes answers for a
hook that fails, before that rule applies ([hook command](hook-cli.md), "Copilot's guard").
VS Code's agent mode is listed only once a payload from it has been captured.

## Cursor

Source: [Cursor hooks](https://cursor.com/docs/agent/hooks).

| Event | What the hook gets | What it can do | If the hook fails | Tier |
| --- | --- | --- | --- | --- |
| `beforeSubmitPrompt` | `prompt`, `attachments` | Block (`continue: false`, `user_message`) | Proceeds unless `failClosed: true` | docs |
| `preToolUse` on `Read` | `tool_input.file_path` | Deny by path (`permission: "deny"`) | Proceeds unless `failClosed: true` | captured · 3.34.8 (`Read` only) |
| `beforeReadFile` | `file_path`, `content`, `attachments` | Deny (`permission: "deny"`) | Proceeds unless `failClosed: true` | docs (deny not reliably enforced: open bug, Cursor forum thread 154377) |
| `beforeTabFileRead` | `file_path`, `content` | Deny | As above | docs |
| `beforeShellExecution` | `command`, `cwd`, `sandbox` | Deny, ask, or allow, with `user_message` and `agent_message` | As above | docs |
| `beforeMCPExecution` | `tool_name`, `tool_input` (JSON string), `mcp_server_name` | Deny, ask, or allow | As above | docs |
| `postToolUse` | `tool_name`, `tool_input`, `tool_output` (JSON string) | Replace MCP output with `updated_mcp_tool_output`; other tools' output cannot be replaced. For every tool, add `additional_context` for the model | Proceeds | docs |
| `afterShellExecution` | `command`, `output` | Nothing: no output fields | — | docs |
| Agent edits with Cursor's own edit tool | Nothing: no protocol-1 event runs before it (`preToolUse` matches `Read` only) | Cannot deny. Self-protection covers `beforeShellExecution` and `beforeMCPExecution` only; `guardtrellis doctor` detects changed or removed GuardTrellis entries | — | docs |

The early check sees the path alone. File attachments, Tab and reads through other
tools have no such guarantee. Keep the later content hooks and `.cursorignore`.
Protocol 1 leaves `postToolUseFailure` and `afterMCPExecution` unused. See
`host_events_not_used` in the JSON.

For permission hooks, invalid JSON or a schema mismatch blocks the action, and exit 2 denies.
Other exit codes proceed unless `failClosed: true`. When several hooks run, deny beats ask,
and ask beats allow.

## What follows for the arms

| Channel | Claude Code | Codex | Copilot | Cursor |
| --- | --- | --- | --- | --- |
| Prompt | Block | Block | Replace the whole prompt with a notice (1.0.115+) | Block |
| File read | Redact after reading; deny sensitive paths before, in commands and searches too; block a prompt whose `@` file is sensitive or holds a secret | Deny sensitive `view_image` paths and commands that print a sensitive file. Other shell reads are tool calls | Redact after the tool runs; deny sensitive paths before, in commands and searches too | Deny sensitive `Read` paths and commands that print a sensitive file early. Content denials can fail |
| Tool arguments | Deny | Deny (Bash, `apply_patch`, MCP) | Deny | Deny (shell, MCP) |
| Tool output | Redact, or replace the whole output | Block with a redacted reason | Redact, or replace the whole output | Redact or replace MCP output; other tools' output (shell included) is not protected, and the finding codes go in `additional_context` |
| Tool error text | Not protected (warn only) | Not hooked | Not protected | Not protected |
| Hook failure | Blocks with `onFailure` (2.1.295+) | Blocks with `onFailure` (0.173+) | Crash denies a tool call; a timeout, or a crash on a prompt or result, proceeds | Blocks with `failClosed` |

- Text inside images is not scanned: image pixel data is passed through unread (no OCR).
