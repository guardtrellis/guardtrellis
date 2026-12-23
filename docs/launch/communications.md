# Explain the preview and the SDK upgrade

[Launch review](README.md) · [Invitation draft](beta.md#invitation-draft) · [Channel verification](distribution.md) · [Support](../../SUPPORT.md)

**Draft copy for review.** Recheck the release, store links and client versions
on the day of use. Replace bracketed fields only after the corresponding
[channel record](distribution.md#copy-one-record-per-route-and-target) is complete.

## Preview announcement

> GuardTrellis checks for secrets and personal data on your machine. We're
> testing it with Claude Code, Codex CLI and VS Code. What happens depends on
> the action. A supported hook can stop a prompt. A checked draft can mask
> an email address. Some actions still send the original text.
>
> The [Python SDK 0.2.1](https://pypi.org/project/guardtrellis/0.2.1/) is
> available today. The agent and editor integrations are under review.
> [Compare the tested workflows and limits](README.md#which-users-to-invite-first)
> before deciding whether to try a preview.

### Short listing drafts

Use only the line for an approved channel. Link the matching guide, versions,
policy, recovery steps and exclusions beside the install action.

| Listing | Draft description |
| --- | --- |
| Claude Code | Check prompts and selected tool calls locally. Mask selected successful results. Failed commands can still expose text. |
| Codex CLI | Check selected prompts and shell actions with trusted local hooks. Review trust after setup and upgrades. Tool errors can still reach the model. |
| VS Code | Check selected text locally, review a masked draft and choose what to copy. Diagnostics leave your files unchanged. |
| Copilot CLI | Check selected tool calls and results. Prompt checks can report a finding while the prompt still reaches the model. |
| Cursor | Experimental setup for testing hooks with fictional input. Installed desktop coverage is still being evaluated. |

Keep Cursor out of an availability announcement until there is installed
evidence. Do not describe an explicit check, warning, editor diagnostic or
MCP tool as continuous protection.

## One-minute preview walkthrough

Use the [website preview](https://github.com/guardtrellis/guardtrellis-platform/pull/22)
offline. Its decision record is a set of fixed illustrations. Use the
[installed observations](https://github.com/guardtrellis/guardtrellis-platform/blob/2f1a61239df7005b55e56e407e96b225fe493d13/tests/acceptance/runs/2026-12-22-pr148-macos.md)
for the separate question of what a client actually delivered.

| Time | Show | Say |
| --- | --- | --- |
| 0–10s | Claude Code, Privacy | “This fictional email would stop this prompt under the tested Privacy policy.” |
| 10–20s | VS Code | “Here I can review a masked draft. My original file stays unchanged.” |
| 20–30s | Copilot CLI | “This same prompt can reach the model. The CLI can check selected tool actions.” |
| 30–43s | Find your tool → Installed trials | “Read across the row for the client version, the actions we tried and the gaps.” |
| 43–50s | Awaiting a trial | “Cursor still needs a desktop trial before we can describe installed coverage.” |
| 50–60s | Try the Python SDK | “The published SDK runs a local example with no model key. The platform is still in review.” |

## What existing users need to know

**Keep current projects pinned while evaluating.** Python callers can keep
`guardtrellis==0.2.1`. Existing imports stay the same. The source package moves
to `sdk/`. Under the [proposed support policy](https://github.com/guardtrellis/guardtrellis/pull/166),
0.2.x receives security fixes until 0.3.0 is published on PyPI. Support ends
at that point. Check the [security policy](../../SECURITY.md) on the released
revision and verify the PyPI version before announcing the change.

For Mac user hooks and the development editor, follow the
[locked Python trial](macos-python.md) in its own environment.

**Reviewers only.** With Git and Python 3.11–3.14, use a fresh disposable
environment to compare the [reviewed source](https://github.com/guardtrellis/guardtrellis/tree/864ac38f1d9c05119594b3e6d141535c56693757/sdk)
with 0.2.1. Do this outside your normal project. The commit identifies an
unreleased build. It does not install or activate agent hooks.

```sh
python -m pip install "guardtrellis @ git+https://github.com/guardtrellis/guardtrellis.git@864ac38f1d9c05119594b3e6d141535c56693757#subdirectory=sdk"
python -m pip check
python -c "from importlib.metadata import version; print(version('guardtrellis'))"
```

The expected version is `0.3.0`. For an existing integration, retain its extra
before the `@`, for example `guardtrellis[fastapi] @ git+https://…`. Keep the
same full commit and `#subdirectory=sdk` suffix. For an older root-level SDK
tag use its own [versioned instructions](https://github.com/guardtrellis/guardtrellis/blob/v0.2.1/README.md).

| Upgrade check | What to expect |
| --- | --- |
| Python scanners | More formats are recognised by default. A warning can still deliver text. Compare the selected action and the exact text passed to a local stand-in. Use `profile="legacy-0.2"` on both scanners for the older detector set. |
| Existing terminal scripts | The plain `guardtrellis check` command keeps the old detectors in 0.3.x. Opt in with `--profile default`. Check the exit status before consuming output. Agent and editor protocol calls use their own policies. |
| Old project links | Try the former repository URL, an existing issue, a release, PyPI project links and the old documentation anchors. The [compatibility pages](https://github.com/guardtrellis/guardtrellis/pull/164) and [contributor guide](../../CONTRIBUTING.md) need a second check on the default branch after promotion. |
| Earlier Cursor helper | The [0.1.0-preview.4 helper](https://github.com/guardtrellis/guardtrellis-cursor/releases/tag/v0.1.0-preview.4) expects SDK 0.1.9. Keep its environment separate. Neither 0.2.1 nor this 0.3.0 candidate is a drop-in replacement. Confirm the new listing and removal instructions before redirecting users or retiring anything. |

On 22 December, a clean Git install on Python 3.12 resolved the pinned commit.
Against the published wheel and the candidate, both the SDK and plain CLI
allowed ordinary text and masked a fictional email under the tested settings.
A synthetic Stripe fixture passed through 0.2.1 and the candidate's legacy
profile. The new SDK defaults and CLI with `--profile default` blocked it.
See the [migration guide](../../sdk/docs/migrating-0.2-to-0.3.md) for the full
set of changes. Re-run representative examples before changing a production pin.

## If a channel is delayed or paused

> **[Channel] [version] is [pending / paused].** This affects [client, OS and
> action]. [Verified alternative or instruction to pause use]. If you already
> installed [version], follow [approved recovery guide] and check [expected
> result]. We'll update [status location] by [time and time zone]. For help,
> share the version and a fictional example only. Use
> [private reporting](https://github.com/guardtrellis/guardtrellis/security/advisories/new)
> for suspected exposure.

Sahil verifies the links and support route. Omkar confirms the affected builds,
cause and recovery steps. Publish a correction only after owner approval and
verification of a clean installation and an upgrade from the affected version.
