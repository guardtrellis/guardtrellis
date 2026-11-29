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

Codex cannot edit a tool result, so on its `PostToolUse` a redaction travels as a block whose
reason is the redacted output (`redact_via: block_with_reason`).

## Policies

- **agent-default.** Block secrets going out; redact them coming back; warn on weaker
  evidence; leave PII alone except to warn on prompts.
- **secrets.** Secrets only; PII and invisible characters are ignored.
- **privacy.** agent-default plus PII: blocked going out, redacted coming back.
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
| Codex | File reads and hosted tools are not gated | No Read or WebFetch hook; hosted tools bypass hooks |
| Copilot | Prompts are not checked | Config-file hooks' output on `userPromptSubmitted` is dropped |
| Copilot | A hook timeout lets the tool call through | Timeouts fail open on every event |
| Cursor | Shell output is not redacted | Only MCP output can be replaced |
| Cursor | A denied file read may still happen | Open bug in Cursor's `beforeReadFile` deny |
