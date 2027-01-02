# Security policy

GuardTrellis checks text locally for secrets and personal data. Agent hooks see only
what the host sends them. The policy and host determine whether a finding blocks an
action, masks text or warns while allowing delivery. A tool may already have run
when its output is checked.

The [security model](docs/security-model.md) describes coverage, gaps and failure modes.
Please report any bypass of a documented protection privately. Also report a known
gap if its consequences are more severe than documented.

## Report a vulnerability privately

Use GitHub's private vulnerability reporting:
[report a vulnerability](https://github.com/guardtrellis/guardtrellis/security/advisories/new).
Do not open a public issue, pull request or discussion about an undisclosed vulnerability.

If the private reporting form is unavailable, open an issue asking for a private contact
without including vulnerability details; we will reply with a private channel.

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
| 0.3.x | Yes, from 0.3.0: fixes ship in the next 0.3 patch release |
| 0.2.x | Until 0.3.0 is published on PyPI: security fixes in a 0.2 patch release. After that: critical and high-severity fixes for 90 days, or until 0.3.1 is published, whichever is later. Then upgrade |
| 0.1.x and earlier | No: upgrade to the latest release |

The binary, the Python package, the VS Code extension and the agent-host plugins share one
version, so a fix ships in all of them together. This policy replaces the supported versions
and reporting route in the SDK's own [sdk/SECURITY.md](sdk/SECURITY.md), which keeps the
library's trust boundaries.

## What we aim for

These are best-effort targets for a small maintainer team. If we are going to miss one, we
say so in your report thread.

| Step | Target |
| --- | --- |
| Acknowledge your report | 3 business days |
| First assessment (accepted, need more information, or not a vulnerability) | 10 business days |
| Fix or mitigation for a critical or high-severity issue | 30 days |
| Fix for a medium or low-severity issue | the next release, within 90 days |
| Public advisory | after the fix ships, crediting you unless you ask us not to |

How we rate severity:

- **Critical:** GuardTrellis allows an action it could not check, under any policy but `audit`,
  or runs code it should not.
- **High:** a secret or personal detail reaches the model where the
  [security model](docs/security-model.md) says it is blocked or masked.
- **Medium or low:** everything else in scope.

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
