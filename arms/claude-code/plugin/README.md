# GuardTrellis for Claude Code

This plugin runs GuardTrellis on every prompt you submit, every tool call before it runs and
every tool result before the model sees it. A prompt or tool call carrying a secret is
blocked, a secret in tool output is masked, and a read of a secret store such as `.env` is
denied. The checks run on your machine, in the GuardTrellis binary; nothing is sent anywhere.

The plugin holds hook configuration and three commands, nothing else: no detection code.
Its hooks call the binary at delivery's stable path,
`${XDG_DATA_HOME:-$HOME/.local/share}/guardtrellis/bin/guardtrellis`, so install the
binary first (macOS and Linux), then add the GuardTrellis marketplace and install the plugin
from it (`guardtrellis@guardtrellis`); the steps are in the arm's README linked below.
Until the binary is installed, the hooks fail closed: every prompt and tool call is blocked.

| Command | What it does |
| --- | --- |
| `/guardtrellis:setup` | The verified binary install, and the one-route rule |
| `/guardtrellis:doctor` | Runs `guardtrellis doctor --host claude-code` and explains it |
| `/guardtrellis:remove` | Removing the plugin, or switching to `guardtrellis install claude-code` |

Requires Claude Code 2.1.295 or later. On Windows, use `guardtrellis install claude-code`
instead of this plugin. What is protected, what is not, and organisation rollout:
[arms/claude-code/README.md](https://github.com/guardtrellis/guardtrellis/blob/main/arms/claude-code/README.md).
Licensed under Apache-2.0.
