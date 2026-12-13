---
name: guardtrellis-setup
description: Explain how to install the GuardTrellis binary this plugin's hooks call, and the one-route rule
---

Explain these steps to the user. Do not run downloads or installers yourself: the user runs
them in a terminal, because until the binary is installed this plugin's hooks block every
prompt, file read and shell or MCP call.

1. **Install the binary** at its stable path with the verified install script (macOS and
   Linux). Never pipe a download into a shell: download the script, verify it, then run it.

   ```sh
   curl -fsSLO https://github.com/guardtrellis/guardtrellis/releases/download/v<VERSION>/install.sh
   gh attestation verify install.sh --repo guardtrellis/guardtrellis \
     --signer-workflow guardtrellis/guardtrellis/.github/workflows/release-platform.yml \
     --source-ref refs/tags/v<VERSION>
   sh install.sh
   ```

   This plugin's hooks call `${XDG_DATA_HOME:-$HOME/.local/share}/guardtrellis/bin/guardtrellis`,
   the script's default location, so install there (no `--prefix`).

2. **Use one route.** This plugin is one way to run GuardTrellis in Cursor; the other is
   `guardtrellis install cursor`, which writes the same hooks into `~/.cursor/hooks.json`
   (or, with `--scope project`, the repository's `.cursor/hooks.json` plus a list of
   sensitive files in `.cursorignore`). Never both: `guardtrellis install cursor` refuses
   while this plugin is installed, and doctor warns when both run. An earlier
   guardtrellis-cursor preview, which only advised, does not count: remove it.

3. **Check it** with `/guardtrellis-health`, then restart Cursor so it loads the hooks.

On Windows, Cursor runs hook commands through PowerShell, which cannot expand this plugin's
path, so its hooks block every action. On Windows, remove this plugin and use
`guardtrellis install cursor` instead.

Cursor's deny on file reads is not reliably enforced (an open Cursor bug). For a repository,
add GuardTrellis's sensitive-file list to `.cursorignore` so Cursor does not read those files
at all; the list is in the GuardTrellis repository at `arms/cursor/templates/cursorignore`.
