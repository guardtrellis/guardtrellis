---
description: Check that GuardTrellis protects Claude Code on this machine, and explain any fix it names
---

Run GuardTrellis's read-only checks for Claude Code with the Bash tool. Ask the user before
running it, and run exactly this command:

```sh
"${XDG_DATA_HOME:-$HOME/.local/share}/guardtrellis/bin/guardtrellis" doctor --host claude-code
```

Then explain the result line by line. Every line starts with `ok`, `warn` or `info`, and a
`warn` line ends with `-- fix:` and the command that fixes it. Do not run a fix yourself:
show it and let the user decide.

What the common lines mean:

- `claude-code hooks: provided by the GuardTrellis plugin`: this plugin is the route that
  runs GuardTrellis. Nothing else to do.
- `claude-code hooks: two routes run GuardTrellis's hooks`: GuardTrellis was also installed
  with `guardtrellis install claude-code`, so every event is checked twice. Keep one route:
  disable this plugin with `/plugin`, or run the `guardtrellis uninstall` command the fix
  names.
- `claude-code plugin: the GuardTrellis plugin in ... is not a working route`: this plugin
  does not run, and the line says why: it is disabled in a settings file, or no settings
  file enables it (`claude plugin enable guardtrellis@guardtrellis`), `disableAllHooks` is on, managed settings set
  `allowManagedHooksOnly`, or its hooks are not the ones GuardTrellis ships (reinstall it).
- `claude-code plugin: its hooks call ..., which is missing`: the binary is not installed
  at its stable path, so every action is blocked. Run `/guardtrellis:setup`.
- `claude-code version`: GuardTrellis needs Claude Code 2.1.295 or later, where a hook that
  fails blocks the action instead of letting it through.
- `claude-code settings: disableAllHooks is on`: no hook runs, GuardTrellis's included.

If the command is not found, the GuardTrellis binary is not installed at its stable path.
While it is missing, every prompt and tool call is blocked, because the plugin's hooks fail
closed. Run `/guardtrellis:setup` for the install steps.

Never paste file contents, prompts or tool output into a support request: doctor's output
holds finding codes and counts only, never matched text.
