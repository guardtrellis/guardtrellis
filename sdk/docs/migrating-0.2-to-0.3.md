# Migrating from 0.2 to 0.3

This page is for code and scripts written for GuardTrellis `0.2.1`. The full list of
detection changes is in [What changes for callers in 0.3.0](compatibility_0.3.md).

## In short

- The package name, the import name and every `0.2.1` public name stay the same. Python
  3.11 to 3.14 is supported, and the runtime dependencies have not changed.
- `SecretScanner()` and `PIIScanner()` find more by default. Some new findings only warn,
  and a warning delivers the text.
- `profile="legacy-0.2"` keeps the `0.2.1` detectors exactly.
- `guardtrellis check` keeps the `0.2.1` decisions by default in `0.3.x`. The new
  detection is opt-in there, with `--profile default`.
- New in `0.3.0`: hooks for coding agents, an editor protocol, and standalone binaries.

## Installing

Check [PyPI](https://pypi.org/project/guardtrellis/) for current availability.
While 0.3 is in review, use a separate environment and the
[pinned source instructions](../../docs/launch/communications.md#what-existing-users-need-to-know)
to try the candidate. Once a 0.3 release is available on PyPI, install it with

```sh
python -m pip install 'guardtrellis>=0.3,<0.4'
```

To stay on 0.2, install `'guardtrellis<0.3'`. Its README and guides, with examples that
match it, are at the
[v0.2.1 tag](https://github.com/guardtrellis/guardtrellis/blob/v0.2.1/README.md).

For development from source, check out a revision with the `sdk/` directory.
Replace `<commit>` with the reviewed commit ID and work from that directory.
These commands install the full development environment, including the LangGraph
example dependencies. Review the [orjson advisory](https://github.com/advisories/GHSA-x24x-6cph-g679)
before continuing. For a CLI trial on macOS, use the [isolated setup](../../docs/launch/macos-python.md).

```sh
git clone https://github.com/guardtrellis/guardtrellis.git
cd guardtrellis
git switch --detach "<commit>"
cd sdk
uv sync --all-extras --group dev
uv run pytest
```

Its guides are now under `sdk/docs/`, its examples under `sdk/examples/` and its
evaluations under `sdk/evaluation/`. A GitHub link to `docs/<page>.md` becomes
`sdk/docs/<page>.md`.

Coding agents need the standalone binary, not the Python package. Install it with the
install script or the VS Code extension; the
[quickstarts](../../docs/quickstart/) show how for each host. Hooks call the binary at one
path that stays the same across upgrades: `~/.local/share/guardtrellis/bin/guardtrellis`
(under `$XDG_DATA_HOME` when it is set), or
`%LOCALAPPDATA%\Programs\GuardTrellis\current\guardtrellis.exe` on Windows.

## LangGraph

`guardtrellis[langgraph]` is not available in `0.3.0`. LangGraph always installs `orjson`,
which has open security advisories, one of them critical
([GHSA-x24x-6cph-g679](https://github.com/advisories/GHSA-x24x-6cph-g679)), and no patched
release. We plan to bring the extra back in a later release.

GuardTrellis itself never imported LangGraph, so your code keeps working if you install it
yourself, after weighing those advisories:

```sh
python -m pip install 'guardtrellis>=0.3,<0.4' 'langgraph>=1,<2' 'langsmith>=0.3,<1'
```

The [LangGraph example](../examples/langgraph_app.py) is still in the repository.

## Detector defaults

| What | `0.2.1` | `0.3.0` default | `legacy-0.2` |
| --- | --- | --- | --- |
| Secret formats | GitHub tokens, AWS access key IDs, PEM private keys | Also OpenAI, Anthropic, Slack, GitLab, Stripe live keys and more ([catalogue](detector_catalogue.md)) | As `0.2.1` |
| Weak findings, which warn | None | Google API keys, JWTs, AWS secret keys, Datadog keys, generated values of names such as `DB_PASSWORD`, `Authorization: Bearer` tokens | None |
| Stripe keys | Only with `stripe_keys=True` | Live keys (`sk_live_` or `rk_live_` and 24 or more letters and digits) by default; test keys with `stripe_keys=True` | As `0.2.1` |
| Personal data | E-mail, phone, US SSN | Also payment cards and IBANs; Aadhaar, PAN and Indian mobile numbers with their word nearby | As `0.2.1` |
| Disguised text | Not read | Escapes, percent-encoding, invisible characters and base64 are read | Not read |
| Published examples, such as AWS's documented key ID | Blocked | Not reported | As `0.2.1` |

## A warning still delivers the text

With its default action, `SecretScanner` in `0.2.1` blocked or allowed. In `0.3.0` it also
warns on the weak findings above. `require_text()` returns the text for `ALLOW`, `WARN` and
`REDACT`, as before, so a warned value reaches your model unchanged.

To block weak findings:

```python
from guardtrellis import Action, SecretScanner

SecretScanner(weak_action=Action.BLOCK)
```

One more warning does not depend on `weak_action`: `coverage_partial_encoded`, when the
check of base64 text ran out of its budget (256 encoded runs, or 1 MB of decoded text). To
withhold every warning, check first and pass the text on only when it did not warn:

```python
from guardtrellis import Action, Guard, SecretScanner

guard = Guard(input_scanners=[SecretScanner()])
check = guard.scan(text)
if check.action is Action.WARN:
    raise RuntimeError("withheld: " + ",".join(f.code for f in check.findings))
reply = model(check.require_text())
```

## Keeping 0.2.1 detection: `legacy-0.2`

```python
SecretScanner(profile="legacy-0.2")
SecretScanner(profile="legacy-0.2", connection_strings=True)
SecretScanner(profile="legacy-0.2", stripe_keys=True)
PIIScanner(profile="legacy-0.2")
```

`legacy-0.2` is the `0.2.1` detection path. It raises `ValueError` for options that did not
exist in `0.2.1`, such as `credential_assignments`, `extended_uris`, `normalize=True`, a
`weak_action` other than `WARN`, or the `card` format, instead of ignoring them.

## The `guardtrellis check` command

In `0.3.x`, `guardtrellis check` without `--protocol` keeps the `0.2.1` decisions by
default: it uses the `legacy-0.2` detectors, so a `0.2.1` command line reaches the same
decision on `0.3`. The `--policy` values are still `secrets` and `privacy`. The expanded
`0.3.0` detection is opt-in with `--profile default`. `--stripe-keys` opts in to Stripe
keys, test keys included. Exit status and output for each are in the
[CLI guide](cli.md). As before, use checked text on stdout only after exit status 0.

## Policy names

The SDK itself has no named policies: you choose scanners and their actions, as in
`0.2.1`.

Agent hooks use the policies of the
[decision table](../../docs/spec/decision-table.md): `agent-default` (the default),
`secrets`, `privacy` and `audit`. `audit` never blocks. The editor protocol
(`guardtrellis check --protocol 1`) decides with the same table. The hooks' `secrets` and
`privacy` are not the `check` command's policies of the same name: under the hooks, weak
findings warn in prompts, file reads and tool arguments, and are masked in tool output.

## Reports

- `guardtrellis check --format json` still writes `"report_version":1` with the same
  fields. Only `sdk_version` changes. With `--profile default` or `--stripe-keys` the
  report is version 2, which records the option.
- `Result.diagnostics()` keeps its shape. The new `coverage_partial_encoded` finding has
  `start` and `end` set to `None`. Code that expects every finding to have a span should
  check for this.
- New: `guardtrellis check --protocol 1` answers the editor protocol
  ([schema](../../docs/spec/protocol-v1.schema.json)). It returns no text from an
  incomplete check. Agent hooks answer in each host's own format and write a local audit
  log of finding codes and counts.

## What 0.3 adds

Hooks for Claude Code, Codex, GitHub Copilot and Cursor, and a VS Code extension. They run
the standalone binary and decide with the decision table. What each host lets GuardTrellis
protect, and what it cannot stop, is in the
[security model](../../docs/security-model.md).
