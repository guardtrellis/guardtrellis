# GuardTrellis for Cursor

This preview sends selected Cursor events to the local GuardTrellis binary. The hooks
can request a block on a prompt, shell command or MCP call. Only supported MCP output
can be replaced. Installed behavior still needs verification on each client version.

Treat ordinary and Tab file reads as exposed. Cursor can ignore a denial. Shell output,
other non-MCP results and error text can reach the model. A warning permits delivery.

The plugin provides hook settings and three commands. Its hooks call the binary at
`${XDG_DATA_HOME:-$HOME/.local/share}/guardtrellis/bin/guardtrellis`. On macOS and Linux,
install the binary first. A missing binary can interrupt supported actions. On Windows
use `guardtrellis install cursor` instead of this plugin. Choose only one route.

| Command | What it does |
| --- | --- |
| `/guardtrellis-setup` | The verified binary install, and the one-route rule |
| `/guardtrellis-health` | Runs `guardtrellis doctor --host cursor` and explains it |
| `/guardtrellis-remove` | Removing the plugin, or switching to `guardtrellis install cursor` |

Text inside images is outside coverage. See the full list of limits and rollout steps in
[arms/cursor/README.md](https://github.com/guardtrellis/guardtrellis/blob/main/arms/cursor/README.md).
Licensed under Apache-2.0. See [NOTICE](NOTICE).
