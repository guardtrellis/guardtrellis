---
description: Explain how to remove the GuardTrellis plugin, or switch to installed hooks
---

Explain these steps to the user. Do not uninstall anything yourself: GuardTrellis denies an
agent disabling or uninstalling its own plugin, so the user runs these in a terminal.

- **Remove the plugin:** `/plugin`, then uninstall `guardtrellis@guardtrellis`, or in a
  terminal `claude plugin uninstall guardtrellis@guardtrellis`. Its hooks stop with it, and
  nothing else in the user's settings changes. Restart running Claude Code sessions.
- **Switch to installed hooks** (for example on Windows, or to pin a policy per scope):
  remove or disable the plugin first, then run `guardtrellis install claude-code` (add
  `--scope project` for this repository only). Install refuses while the plugin is enabled,
  so the two routes never run together.
- **Remove the binary** too, if nothing else uses it: delete
  `${XDG_DATA_HOME:-$HOME/.local/share}/guardtrellis` (see the install README). Do this
  last: while the plugin is enabled and the binary is missing, every prompt and tool call is blocked.

The audit log is separate from the binary. On macOS it is
`~/Library/Logs/GuardTrellis/audit.jsonl`. On Linux it is
`${XDG_STATE_HOME:-$HOME/.local/state}/guardtrellis/audit.jsonl`. On Windows it is
`%LOCALAPPDATA%\GuardTrellis\logs\audit.jsonl`.
It records finding codes and counts without the matched text. Other integrations
can share the log. Keep installation receipts while other hooks still use them.
