# GuardTrellis

GuardTrellis checks for secrets and personal data locally. Depending on the host, action
and policy, it can block a request, mask a result or issue a warning that allows delivery.
Agent hooks can check only the text the host sends them. See the
[security model](docs/security-model.md) for coverage and gaps.

This repo holds the whole platform: the Python SDK that does all detection, and thin
integrations ("arms") for VS Code, Cursor, Claude Code, Codex and GitHub Copilot that call it.
The platform is being built in four waves; this layout is on the `feat/platform` branch until
it is ready for `main`.

| Path | What it is | Status |
| --- | --- | --- |
| `sdk/` | The `guardtrellis` Python package and CLI: the only place detection logic lives | Moved from the repo root with its history (v0.2.1) |
| `arms/` | Editor and agent integrations; UI, packaging and host config only | Wave 2 |
| `examples/demo/` | A review app on the workspace SDK, for anyone evaluating GuardTrellis | Wave 2 |
| `docs/spec/` | Host capabilities, decision table, protocol schema, hook CLI | Wave 1 |
| `gates/` | Thresholds and baseline every gate checks | Wave 1 |
| `scripts/` | Readiness score, protected-path and version checks | Wave 1 |

## Quickstart

**Python.** Install the SDK and check text before it reaches a model. Everything stays on
your machine; `model` is a local stand-in for your model call.

```sh
python -m pip install guardtrellis
```

```python
from guardtrellis import Guard, PIIScanner, SecretScanner

guard = Guard(
    input_scanners=[SecretScanner(), PIIScanner()],
    output_scanners=[SecretScanner(), PIIScanner()],
)


def model(text: str) -> str:  # a local stand-in for your model call
    return f"Received: {text}"


accepted = guard.run("Contact casey@example.org", model)
print(accepted.action.value, accepted.require_text())

rejected = guard.run("Deploy with ghp_QuickstartExampleTokenNotReal1234567", model)
print(rejected.action.value, rejected.text)
```

It prints:

```text
redact Received: Contact [PII]
block None
```

The e-mail address is masked before `model` sees it, and the made-up GitHub token is
blocked, so `model` is never called. More, including the terminal command and why a
warning still delivers the text: [sdk/README.md](sdk/README.md#quickstart).

**Coding agents and VS Code.** These integrations are under review. The published Python
package alone does not install the preview hooks. Check the [tested versions and known
gaps](docs/launch/README.md) before following a candidate guide.
[Claude Code](docs/quickstart/claude-code.md), [Codex](docs/quickstart/codex.md),
[GitHub Copilot CLI](docs/quickstart/copilot.md), [Cursor](docs/quickstart/cursor.md) and
[VS Code](docs/quickstart/vscode.md). What each host lets GuardTrellis protect, and what it
cannot stop, is in the [security model](docs/security-model.md).

## Working on this repository

Start with [docs/runbook.md](docs/runbook.md) for how work flows, and
[docs/provenance.md](docs/provenance.md) for where each part came from.
Before syncing the SDK for tests, check the [development dependency note](sdk/CONTRIBUTING.md#set-up-a-contribution)
on LangGraph and `orjson`.

```sh
python scripts/readiness_score.py            # today's readiness score
cd sdk && uv sync --group dev && uv run pytest
```

Licensed under Apache-2.0.
