# Getting help

## Start here

- **Check your setup:** `guardtrellis doctor` says what is wrong and how to fix it, one line
  per check; `guardtrellis version --json` shows the version, protocols and build.
- **Install, upgrade, uninstall:** [install/README.md](install/README.md).
- **Your editor or agent:** the README of its arm under [arms/](arms/) (the VS Code extension
  also has its own [support page](arms/vscode/SUPPORT.md)).
- **What GuardTrellis protects and what it does not:** the
  [security model](docs/security-model.md). **What it stores:** [privacy](docs/privacy.md).
- **The Python library:** [sdk/README.md](sdk/README.md) and [sdk/docs/](sdk/docs/).

## Ask a question or report a bug

Open an issue on [the issue tracker](https://github.com/guardtrellis/guardtrellis/issues).
Include `guardtrellis version --json`, how you installed it, your OS, the agent host and
its version, the policy, and what `guardtrellis doctor` says.

Reproduce with **made-up** secrets and personal data. Never paste real credentials, text
GuardTrellis blocked, or audit log lines from a real machine beyond finding codes and counts.

Security problems go privately, as [SECURITY.md](SECURITY.md) describes, never in an issue.

## What to expect

GuardTrellis is maintained by a small team on a best-effort basis: there is no support
contract or guaranteed response time. Fixes go into the supported series listed in
[SECURITY.md](SECURITY.md); please upgrade to its latest release before reporting a bug.
