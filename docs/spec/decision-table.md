# Decision table

What GuardTrellis does with each finding, on each event, on each host. The data is
`decision-table.json` (protected path); WS1.2 implements it, and a test generated from the
JSON checks the implementation on every pull request.

## How a decision is made

1. **Classify the event.** Each host event maps to one event kind (`host_events` in the JSON):
   `prompt`, `file_read_pre` (path only), `file_read_content`, `tool_args`, `tool_output`
   or `tool_error`.
2. **Classify each finding** into one class: `secret`, `secret_weak`, `pii`, `invisible`,
   `sensitive_path`, `coverage_partial`, `over_cap` or `scan_error`. Which detector code
   falls in which class is set by WS1.1 in `guardtrellis.detectors` and listed in the
   detector catalogue.
3. **Look up the wanted action** for the policy, event kind and class. A class missing from
   a row does not apply to that event kind (only path rules and scan errors apply before a
   read).
4. **Fit it to the host.** If the host event cannot take the wanted action, take the first
   action from `degrade` that it can. Redact falls back to block, then warn, then log; block
   falls back to warn, then log.
5. **Combine findings.** The most severe action wins: block, then redact, then warn, then log,
   then allow. A redaction covers every finding that asked for one.
6. **Fail closed.** A scan error is its own finding (`scan_error`), so in every blocking policy
   the SDK answers block when it cannot check. Only `audit` never blocks.

## What each action means

- **allow:** let it through, say nothing.
- **log:** let it through; record codes and counts in the local audit log (WS1.7).
- **warn:** let it through and attach a notice. Where the host has a channel the user sees
  (Cursor's `user_message`), the notice goes there; otherwise it goes into the model's
  context (`additionalContext` and its equivalents), so the agent can tell the user.
- **redact:** let it through with every finding masked. Tool output is scanned key and value
  alike; a finding in a key is masked as in a value. Past the finding cap (`over_cap`), each
  scan window that went over it is masked whole rather than finding by finding, or the output
  withheld where its masked parts cannot stand for the whole; invisible characters are still
  removed exactly.
- **block:** stop it. Before an action, that is the host's deny or block. After a tool ran,
  the host cannot un-run it, so block means replacing the whole output the model would see
  with a short notice (`block_via: replace_output`). A withheld answer keeps only
  GuardTrellis's closed set of output keys, at every depth, and of the original's values only
  enum values from a closed set. A post-tool `decision: "block"` is
  not used for this on Claude Code, because the model still sees the original output.
  Copilot cannot stop a prompt, so there block replaces the whole prompt the model would
  receive with a notice (`block_via: replace_prompt`).

Codex cannot edit a tool result, so on its `PostToolUse` a redaction travels as a block whose
reason is the redacted output (`redact_via: block_with_reason`).

On Claude Code, a replacement for a built-in tool's output (`updatedToolOutput`) must match
that tool's output shape exactly, or Claude Code ignores it and shows the original. The SDK
has [response examples](../../sdk/tests/hooks/fixtures/claude_code_tool_responses.json) for
every built-in tool of 2.1.335, and the [live check](../../tools/capture/README.md#claude-code-output-check)
tries each one in the client. A tool or a format that a later version adds stays unconfirmed
until that check has run on it.

Copilot's and Cursor's prompt hooks have nowhere to put a warning. There the decision keeps
the requested `warn` (`wanted`) and the audit log records the `log` that happened.

## Reads that are not a file read

A shell command that would print a sensitive file (`cat .env`, `grep KEY .env`,
`base64 < id_rsa`), or a search inside one, is decided as the host's own read of that path
(its `file_read_pre` row). The same holds inside `docker exec`, `kubectl exec`, `ssh`,
PowerShell and `cmd`. Commands that only name or use the file are left alone: `ls`,
`test -f .env`, `source .env`, `--env-file .env`, `env $(cat .env | xargs) CMD`,
`cp .env.example .env`, `git add`. A command that cannot be read within its budget is a
`scan_error`.

Claude Code reads a file named with `@` in a prompt itself, with no tool call, and a prompt
cannot be masked. The prompt hook reads that file and decides its path (as `PreToolUse:Read`)
and its content (`UserPromptSubmit:file`); either can only block the prompt.

## Policies

- **agent-default.** Block secrets going out; redact them coming back; warn on weaker
  evidence; leave PII alone except to warn on prompts.
- **secrets.** Secrets only; PII and invisible characters are ignored.
- **privacy.** agent-default plus PII: blocked in prompts, file reads and tool arguments,
  redacted coming back.
- **audit.** Never blocks; everything is a warning. For trying GuardTrellis out.

The library's `legacy-0.2` profile (the 0.2.1 detectors, kept so historical evaluations stay
true) is not a hook policy and is not in this table.

## What the table leaves unprotected

Derived from the host capabilities; the docs and the security-model page must say each of
these plainly.

| Host | Gap | Because |
| --- | --- | --- |
| Claude Code | A secret in a failed tool's error text reaches the model, with a warning | `PostToolUseFailure` can only add context |
| Claude Code | File content is judged after it is read, not before | `PreToolUse` on Read carries only the path |
| Claude Code | What the client adds to a prompt by itself is not checked, apart from files named with `@`: the output of a custom command's `!` lines, MCP resources and memory files such as `CLAUDE.md` | No hook GuardTrellis uses is given that text |
| Claude Code | A replacement that does not match a built-in tool's output shape is ignored | Claude Code validates `updatedToolOutput` against the tool's schema |
| Codex | Hosted tools, direct MCP app calls and `write_stdin` input to a running command bypass the tool checks. Early output may reach the model before the command ends | The hooks see the command start and finish. The native file check covers `view_image` paths only |
| Copilot | A secret in a failed tool's error text reaches the model | `postToolUseFailure` can only add guidance |
| Copilot | A machine that stops the shell that runs the hook, or stalls for 30 seconds, lets the prompt, tool call or tool output through | Copilot lets everything through when a hook times out. The installed command answers for a hook that crashes, hangs or cannot start, but not for its own shell. On Windows this is tested in PowerShell, not in Copilot itself |
| Copilot | Output of a command still running after 30 seconds, or of a command or agent in the background, reaches the model unchecked when it finishes | Copilot reads it into the conversation by itself and runs no hook |
| Cursor | Shell and other non-MCP tool output is not redacted; the model is told the finding codes (`additional_context`) | Only MCP output can be replaced |
| Cursor | A secret in a failed tool's error text reaches the model | `postToolUseFailure` cannot change the error |
| Cursor | Content-only denials can fail and attachments and Tab may bypass the early path check | Only `Read` reaches the `preToolUse` path check. Cursor can ignore `beforeReadFile` denials |
| Cursor | An agent can edit hook config with Cursor's own edit tool | No protocol-1 hook runs before it; `guardtrellis doctor` detects the change |
| All hosts | In a git repository, a GuardTrellis host config can be reverted by a branch or commit switch, `merge`, `pull`, `rebase`, `cherry-pick`, `revert`, `sparse-checkout`, `stash apply`/`pop`/`branch`, a discarding command after the change was staged, or by aliases, hooks, filters and programs set in a git config file, through `GIT_CONFIG_*` or with `-c` settings beyond the aliases and program settings it reads, or by an `ext::`/`fd::` transport; an untracked one can be removed by `git clean` or `git stash -u` when its ignore rules cannot be read. git run under another name, through an interpreter, or by a shell reading stdin is not followed. | Self-protection is best effort and precision first; `guardtrellis doctor` detects the change |
| All hosts | A sensitive file's contents can still be shown by a script or interpreter that opens it, a search of a whole folder, a copy under another name, or a command that loads it and then prints variables (`source .env; env`). Recognised secrets in the output are judged as tool output | The path checks read a call's command and arguments, not what a program opens |
| All hosts | Text inside images is not scanned | Image pixel data is passed through unread (no OCR) |

## Events not used yet

Documented events GuardTrellis does not hook in protocol 1, and why, are listed under
`host_events_not_used` in the JSON. Cursor's `preToolUse` is used only for `Read`. Other tool
variants and Codex's `PreModelRequest` still need separate trials.
