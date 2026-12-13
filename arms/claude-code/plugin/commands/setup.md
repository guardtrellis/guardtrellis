---
description: Explain how to install the GuardTrellis binary this plugin's hooks call, and how to check it
---

Explain these steps to the user. Do not run downloads or installers yourself: the user runs
them in a terminal, outside this session, because until the binary is installed this
plugin's hooks block every tool call.

1. **Install the binary** at its stable path with the verified install script (macOS and
   Linux). Never pipe a download into a shell: download the script, verify it, then run it.

   ```sh
   curl -fsSLO https://github.com/guardtrellis/guardtrellis/releases/download/v<VERSION>/install.sh
   gh attestation verify install.sh --repo guardtrellis/guardtrellis \
     --signer-workflow guardtrellis/guardtrellis/.github/workflows/release-platform.yml \
     --source-ref refs/tags/v<VERSION>
   sh install.sh
   ```

   The script checks the release's `SHA256SUMS` and the archive's attestation, and prints
   the path hooks call: `${XDG_DATA_HOME:-$HOME/.local/share}/guardtrellis/bin/guardtrellis`.
   This plugin calls exactly that path, so install with the script's default location (no
   `--prefix`).

2. **Use one route.** This plugin is one way to run GuardTrellis in Claude Code; the other is
   `guardtrellis install claude-code`, which writes the same hooks into `settings.json`.
   Do not use both: `guardtrellis install claude-code` refuses while this plugin runs, and
   doctor warns when both run.

3. **Check it** with `/guardtrellis:doctor`.

On Windows, this plugin's hooks cannot find the binary (Claude Code runs them through Git
Bash or PowerShell, and the Windows install lives under `%LOCALAPPDATA%`), so they block
every action. On Windows, disable this plugin and use `guardtrellis install claude-code`
instead.

The plugin's hooks run the configured policy, `agent-default` unless the user chose another
one (`secrets`, `privacy`, or `audit`, which never blocks) in GuardTrellis's user config,
`~/.config/guardtrellis/config.toml`:

```toml
schema_version = 1

[policy]
name = "privacy"
```
