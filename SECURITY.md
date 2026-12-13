# Security policy

GuardTrellis keeps secrets and personal data out of what AI coding agents read and send.
What it protects, what it does not, and how it fails are in the
[security model](docs/security-model.md). A way around anything that page says holds is a
vulnerability. A gap it lists is known, but a worse consequence of one is still worth
reporting privately.

## Report a vulnerability privately

Use GitHub's private vulnerability reporting:
[report a vulnerability](https://github.com/guardtrellis/guardtrellis/security/advisories/new).
Do not open a public issue, pull request or discussion about an undisclosed vulnerability.

If private reporting is not available to you, write to
**`[security contact address: to be set by the owner]`** with the subject "GuardTrellis
security", or open an issue asking for a private contact. Leave out every detail of the
vulnerability; we will reply with a private channel.

Please include:

- what you ran: `guardtrellis version --json`, how you installed it (install script,
  Homebrew, Scoop, winget, macOS package, VS Code extension, PyPI), your OS, the agent host
  and its version, and the policy;
- a minimal reproduction with **made-up** secrets and personal data, what you expected and
  what happened;
- what an attacker controls (a repository, a file the agent reads, a tool's output, the
  agent itself), what else must be true, and the impact.

Never send real credentials, real personal data or audit logs from a real machine. Test
only on systems you own or may test.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.3.x | Yes: fixes ship in the next 0.3 patch release |
| 0.2.x | Until 0.3.0 is published on PyPI (fixes in a 0.2 patch release); then upgrade |
| 0.1.x and earlier | No: upgrade to the latest release |

> **Draft for the owner to confirm:** how long 0.2.x stays supported once 0.3.0 is out.

The binary, the Python package, the VS Code extension and the agent-host plugins share one
version, so a fix ships in all of them together. This policy replaces the supported versions
and reporting route in the SDK's own [sdk/SECURITY.md](sdk/SECURITY.md), which keeps the
library's trust boundaries.

## What we aim for

> **Draft for the owner to confirm.** These are targets, not promises, until the owner
> replaces this note.

| Step | Target |
| --- | --- |
| Acknowledge your report | 3 business days |
| First assessment (accepted, need more information, or not a vulnerability) | 10 business days |
| Fix or mitigation for a critical or high-severity issue | 30 days |
| Fix for a medium or low-severity issue | the next release, within 90 days |
| Public advisory | after the fix ships, crediting you unless you ask us not to |

We coordinate disclosure with you through the private report. If a fix takes longer than 90
days, we agree a date with you rather than stay silent.

## Scope

In scope: the SDK (`sdk/`), the `guardtrellis` command and its hooks, the editor and agent
arms (`arms/`), the install scripts (`install/`), the packaging and release scripts and
workflows (`packaging/`, `scripts/release/`, `.github/workflows/`), and every artifact we
publish. For example:

- a secret or personal detail reaching the model where the security model says it is
  blocked or masked;
- GuardTrellis allowing something when it could not check it, under any policy but `audit`;
- matched text in GuardTrellis's output, error messages, deny reasons or audit log;
- GuardTrellis writing through a link, outside its own locations, or over the network;
- a repository or an agent weakening GuardTrellis's configuration or hooks beyond what the
  security model lists;
- a published artifact that does not match its build manifest, `SHA256SUMS` or
  attestation.

Not vulnerabilities: a secret format the [detector catalogue](sdk/docs/detector_catalogue.md)
does not list (open an issue), and flaws in the agent hosts themselves (report them to
their vendor; tell us if GuardTrellis should document them). Using the SDK as a library has
its own trust boundaries, described in [sdk/SECURITY.md](sdk/SECURITY.md).
