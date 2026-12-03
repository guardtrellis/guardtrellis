# GuardTrellis

GuardTrellis keeps secrets and personal data out of what AI coding agents read and send.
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

Start with [docs/runbook.md](docs/runbook.md) for how work flows, and
[docs/provenance.md](docs/provenance.md) for where each part came from.

```sh
python scripts/readiness_score.py            # today's readiness score
cd sdk && uv sync --group dev && uv run pytest
```

Licensed under Apache-2.0.
