---
name: guardtrellis-health
description: Check that GuardTrellis protects Cursor on this machine, and explain any fix it names
---

Run GuardTrellis's read-only checks for Cursor in the terminal. Ask the user before running
it, and run exactly this command:

```sh
"${XDG_DATA_HOME:-$HOME/.local/share}/guardtrellis/bin/guardtrellis" doctor --host cursor
```

Then explain the result line by line. Every line starts with `ok`, `warn` or `info`, and a
`warn` line ends with `-- fix:` and the command that fixes it. Do not run a fix yourself:
show it and let the user decide.

- `cursor hooks: provided by the GuardTrellis plugin`: this plugin is the route that runs
  GuardTrellis. Nothing else to do.
- `cursor plugin: the GuardTrellis plugin in ... is not a working route`: a plugin named
  guardtrellis-cursor is installed whose hooks are not the ones GuardTrellis ships, such as
  the earlier advisory preview (its one prompt hook warns and blocks nothing). Remove it and
  install the current plugin.
- `cursor hooks: two routes run GuardTrellis's hooks`: GuardTrellis was also installed with
  `guardtrellis install cursor`, so every event is checked twice. Keep one: remove this
  plugin, or run the `guardtrellis uninstall` command the fix names.

If the command is not found, the binary is not installed at its stable path. While it is
missing, this plugin's hooks fail closed and block every action. Run `/guardtrellis-setup`.

Never paste file contents, prompts or tool output into a support request: doctor's output
holds finding codes and counts only, never matched text.
