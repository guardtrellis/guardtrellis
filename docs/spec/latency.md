# Hook latency: first measurement

Every hook event starts a fresh `guardtrellis` process, so start-up cost is paid on every
prompt, tool call and tool result. Budget (`gates/thresholds.toml`, `[latency]`): p95 for a
10 KB event at or under 150 ms on Linux and macOS, 300 ms on Windows.

## Linux, 29 Nov 2026

2-core x86_64 sandbox, Python 3.12, SDK 0.2.1. The stand-in for `guardtrellis hook` is
`guardtrellis check --stdin --stage tool --policy secrets --format json`, which loads the
same package and scanners. 50 runs after 3 warm-ups (`scripts/measure_latency.py`).

| Build | p50 | p95 | Within 150 ms? |
| --- | --- | --- | --- |
| Interpreter (`python -m guardtrellis`) | 199 ms | 240 ms | No |
| Frozen one-folder binary (PyInstaller) | 182 ms | 223 ms | No |

Where the time goes (median of 30 process starts):

| Step | Time |
| --- | --- |
| Bare interpreter start | 12 ms |
| `import jsonschema` alone | 103 ms |
| `import guardtrellis` today | 140 ms |
| `import guardtrellis.scanners` with `json_check` and `tools` deferred | 74 ms |

## Decision

- **Lazy imports first (WS1.4b).** `guardtrellis/__init__.py` imports `json_check` and
  `tools` eagerly, which pulls in `jsonschema` for every call. Loading them on first use
  (module-level `__getattr__`) halves import time; the `secrets`, `privacy` and
  `agent-default` hook policies never need `jsonschema`.
- **One-folder, never one-file.** A one-file binary unpacks itself on every start.
- **Fallback, chosen now.** If lazy imports still miss the budget on the macOS or Windows
  runners, `guardtrellis hook` becomes a thin client to a per-user helper process that stays
  loaded, started on first use and stopped after idle time. It costs a second moving part and
  a socket to secure, so it is only built if the measurements say so.
- **Next measurement.** `.github/workflows/latency.yml` measures on Linux, macOS and
  Windows runners once the repo is on GitHub; WS1.4b turns it into a gate.
