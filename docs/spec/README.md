# Specs

The contracts every workstream builds against. All of `docs/spec/` is a protected path.

| File | What it fixes |
| --- | --- |
| [host-capabilities.md](host-capabilities.md) | What each agent host lets a hook see and do, with evidence tiers |
| [decision-table.md](decision-table.md) and [decision-table.json](decision-table.json) | Which action each finding gets, per policy, event and host |
| [protocol-v1.schema.json](protocol-v1.schema.json) | The editor protocol between VS Code and `guardtrellis check` |
| [hook-cli.md](hook-cli.md) | The `guardtrellis` command: `hook`, `check`, `install`, `doctor`, `version` |
| [hosts/](hosts/) | JSON Schemas for each host's hook payloads |
| [latency.md](latency.md) | Start-up cost per hook call, and what to do about it |

Payload fixtures live in `tests/fixtures/hosts/`; `tools/capture/` records real ones.
Contract tests: `sdk/tests/contracts/test_spec_contracts.py`.
