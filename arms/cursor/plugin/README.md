# GuardTrellis for Cursor

This plugin runs GuardTrellis on every prompt you submit, every file the agent reads, every
shell command and MCP call before it runs, and every tool result before the model sees it.
A prompt, read, command or MCP call carrying a secret is blocked, and a secret in MCP output
is masked. The checks run on your machine, in the GuardTrellis binary; nothing is sent
anywhere.

The plugin holds hook configuration and three commands, nothing else: no detection code.
Its hooks call the binary at its stable path,
`${XDG_DATA_HOME:-$HOME/.local/share}/guardtrellis/bin/guardtrellis`, and fail closed, so
install the binary first (macOS and Linux; on Windows use `guardtrellis install cursor`
instead of this plugin). Until it is installed, every action is blocked.

| Command | What it does |
| --- | --- |
| `/guardtrellis-setup` | The verified binary install, and the one-route rule |
| `/guardtrellis-health` | Runs `guardtrellis doctor --host cursor` and explains it |
| `/guardtrellis-remove` | Removing the plugin, or switching to `guardtrellis install cursor` |

Not protected: shell and other non-MCP tool output (the model is told the finding codes
instead), failed tools' error text, text in images, and file reads where Cursor does not
enforce the deny. What is protected, the full list of gaps, and organisation rollout:
[arms/cursor/README.md](https://github.com/guardtrellis/guardtrellis/blob/main/arms/cursor/README.md).
Licensed under Apache-2.0; see [NOTICE](NOTICE).
