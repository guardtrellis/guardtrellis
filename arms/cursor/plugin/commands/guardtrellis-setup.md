---
name: guardtrellis-setup
description: Explain how to install the GuardTrellis binary this plugin's hooks call, and the one-route rule
---

Explain these steps to the user. Do not run downloads or installers yourself: the user runs
them in a terminal. A missing binary can interrupt hooked actions. File reads may
still go through even if the hook requests denial.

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

On Windows, PowerShell cannot expand this plugin's path. Remove the plugin and use
`guardtrellis install cursor` instead.

Treat file reads as exposed even if the hook requests denial. Review the sensitive-file
list in `arms/cursor/templates/cursorignore` for the repository's `.cursorignore`.
This extra precaution cannot guarantee that sensitive files stay private.
