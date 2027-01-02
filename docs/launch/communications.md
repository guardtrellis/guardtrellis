# Explain the preview and the SDK upgrade

[Coverage](README.md) · [Invitation draft](beta.md#invitation-draft) · [Channel verification](distribution.md) · [Support](../../SUPPORT.md)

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
> available for a local trial. The agent and editor integrations are under review.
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
| Copilot CLI | Check prompts and selected tool calls and results. A prompt with a secret is replaced by a notice for the model; the turn still runs. |
| Cursor | Experimental setup for testing hooks with fictional input. Installed desktop coverage is still being evaluated. |

Announce a Cursor route only after an independent review of that exact package
and client. An explicit check, warning, editor diagnostic or MCP tool cannot
demonstrate continuous protection.

## One-minute preview walkthrough

Label fixed illustrations as examples. For an installed result show the tested
client version and route, the clean control and the observed outcome. Use only
invented data. Leave out any result that has no matching [record](distribution.md#copy-one-record-per-route-and-target).

| Time | Show | Say |
| --- | --- | --- |
| 0–10s | Claude Code, Privacy | “This fictional email would stop this prompt under the tested Privacy policy.” |
| 10–20s | VS Code | “Here I can review a masked draft. My original file stays unchanged.” |
| 20–30s | Copilot CLI | “The model receives a notice instead of this prompt. The CLI can also check selected tool actions.” |
| 30–43s | Find your tool → Installed trials | “Read across the row for the client version, the actions we tried and the gaps.” |
| 43–50s | Cursor limits | “Shell output can still contain the original text. A file-read refusal alone cannot establish what reached the model.” |
| 50–60s | Try the Python SDK | “The published SDK runs a local example with no model key. The platform is still in review.” |

## What existing users need to know

**Keep current projects pinned while evaluating.** Python callers can keep
`guardtrellis==0.2.1`. Existing imports stay the same. The source package moves
to `sdk/`. After 0.3.0 is on PyPI, 0.2.x keeps getting critical and high-severity
security fixes for 90 days, or until 0.3.1 is published, whichever is later. Check the
[security policy](../../SECURITY.md) on the released revision before announcing the change.

`guardtrellis[langgraph]` is planned for a later release and is not part of 0.3.0.

For Mac user hooks and the development editor, follow the
[locked Python trial](macos-python.md) in its own environment.

**Reviewers only.** With Git and Python 3.11–3.14, use a fresh disposable
environment to compare the reviewed source with 0.2.1. Replace `FULL_COMMIT` with the
40-character commit under review. Do this outside your normal project. The commit identifies an
unreleased build. It does not install or activate agent hooks.

```sh
python -m pip install "guardtrellis @ git+https://github.com/guardtrellis/guardtrellis.git@FULL_COMMIT#subdirectory=sdk"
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
| Old project links | Try the former repository URL, an existing issue, a release, PyPI project links and the old documentation anchors. The [compatibility guide](../compatibility.md) and [contributor guide](../../CONTRIBUTING.md) need a second check on the default branch after promotion. |
| Earlier Cursor helper | The [0.1.0-preview.4 helper](https://github.com/guardtrellis/guardtrellis-cursor/releases/tag/v0.1.0-preview.4) expects SDK 0.1.9. Keep its environment separate. Neither 0.2.1 nor this 0.3.0 candidate is a drop-in replacement. Confirm the new listing and removal instructions before redirecting users or retiring anything. |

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

Verify the links and support route. Confirm the affected builds, cause and
recovery steps with the release owner. Publish a correction only after owner approval and
verification of a clean installation and an upgrade from the affected version.
