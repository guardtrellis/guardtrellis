# GuardTrellis for Claude Code

The local GuardTrellis binary checks the events Claude Code sends to this plugin.
It can block prompts, Bash commands and MCP calls that carry a secret, deny reads of
secret stores such as `.env`, and mask supported successful tool results. A warning allows delivery. Failed-tool
errors can reach the model, and Claude Code may ignore a result replacement whose
format does not match the tool. A result check cannot undo a tool's actions.

The plugin provides hook settings and three commands. Its hooks call the binary at
`${XDG_DATA_HOME:-$HOME/.local/share}/guardtrellis/bin/guardtrellis`, so install the
binary first (macOS and Linux), then add the GuardTrellis marketplace and install the plugin
from it (`guardtrellis@guardtrellis`); the steps are in the arm's README linked below.
Until the binary is installed, prompts and Bash calls can be blocked.

| Command | What it does |
| --- | --- |
| `/guardtrellis:setup` | The verified binary install, and the one-route rule |
| `/guardtrellis:doctor` | Runs `guardtrellis doctor --host claude-code` and explains it |
| `/guardtrellis:remove` | Removing the plugin, or switching to `guardtrellis install claude-code` |

Requires Claude Code 2.1.295 or later. On Windows, use `guardtrellis install claude-code`
instead of this plugin. What is protected, what is not, and organisation rollout:
[arms/claude-code/README.md](https://github.com/guardtrellis/guardtrellis/blob/main/arms/claude-code/README.md).
Licensed under [Apache-2.0](LICENSE).
