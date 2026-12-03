---
name: guardtrellis-remove
description: Explain how to remove the GuardTrellis plugin, or switch to installed hooks
---

Explain these steps to the user. Do not uninstall anything yourself: GuardTrellis denies an
agent deleting or editing its own plugin's folder, so the user does this.

- **Remove the plugin** from Cursor's plugin settings, then restart Cursor. Its hooks stop
  with it; nothing else in the user's hook files changes.
- **Switch to installed hooks** (for example on Windows, or to add the `.cursorignore` list
  to a repository): remove the plugin first, then run `guardtrellis install cursor` (add
  `--scope project` for this repository only). Install refuses while the plugin is
  installed, so the two routes never run together.
- **Remove the binary** too, if nothing else uses it: delete
  `${XDG_DATA_HOME:-$HOME/.local/share}/guardtrellis`. Do this last: while the plugin is
  installed and the binary is missing, its hooks block every action.

GuardTrellis's audit log (`~/.local/state/guardtrellis/`) holds finding codes and counts,
never matched text; delete it if it is no longer wanted.
