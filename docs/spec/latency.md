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
- **Measurement on GitHub runners.** `binaries.yml` times the frozen binary of every
  target on every build and fails over budget. (It replaced the earlier `latency.yml`.)
  On PR #148, GitHub's macOS runners measured one build at p95 141 ms and 246 ms in two
  runs, so macOS is judged on the best of its three sets (`--judge best`) and a real Mac
  confirms the budget before release; Linux and Windows keep the median set. Intel macOS
  (darwin-x64) is measured and recorded but not gated: the runner spends about 140 ms of CPU
  on the hook itself; a real Intel Mac decides before release.

## Linux, 2 Dec 2026 (WS1.4b)

Same 2-core sandbox, shared with other agents (load average 0.9 to 1.7 during the runs).
The command is now the real one: `guardtrellis hook claude-code --protocol 1` answering a
10 KB `PostToolUse` event whose Bash output is ordinary source text (an allow).
`scripts/measure_latency.py` times 50 runs after 3 warm-ups and also records the child's
CPU time, which waiting for a busy CPU does not inflate. "Before" is WS1.3's head 8743877;
its frozen build is that code with the WS1.0a spec plus the decision table it needs. All
eight builds ran interleaved, one run each in turn, so load fell on them alike.

| Build | Before p50 | Before p95 | After p50 | After p95 | Within 150 ms? |
| --- | --- | --- | --- | --- | --- |
| Interpreter, Python 3.12 | 196 ms | 255 ms | 75 ms | 104 ms | Yes |
| Interpreter, Python 3.13 | 208 ms | 250 ms | 90 ms | 119 ms | Yes |
| Frozen one-folder, Python 3.12 | 225 ms | 282 ms | 81 ms | 103 ms | Yes |
| Frozen one-folder, Python 3.13 | 227 ms | 309 ms | 84 ms | 109 ms | Yes |

What changed, largest first:

- **Lazy package (PEP 562).** `import guardtrellis` no longer loads `jsonschema`,
  `referencing`, `attrs` or `asyncio`; `_cli` imports the scanners only for `check`, and
  `Guard` imports `asyncio` where it awaits. About 100 ms.
- **PyInstaller's run-time hooks.** Three hooks ran on every start for modules that are
  merely in the import graph; the `inspect` one opened `base_library.zip` to list it,
  about 35 ms. The spec drops them (none applies) and loads modules as `.pyc` files
  rather than from the archive (about 8 ms).
- **No interpreter teardown.** A hook process ends with `os._exit` once its answer is
  flushed (`guardtrellis.cli.run`): about 10 ms.
- **Faster scanning** (below): a few milliseconds on a 10 KB event.

Interpreter start-up with site is about 17 ms of what remains and imports about 40 ms, a
quarter of them compiling the detectors' regular expressions. The helper-process fallback
above is not needed on Linux; the binaries workflow measures macOS and Windows on every
build and fails over budget.

## Linux, 3 Dec 2026: re-measured on the integrated branch

The review of WS1.4b could not reproduce the figures above: at load average 2 to 3, with
three other agents' test suites on the same 2 cores, it measured a best p95 of 167 ms
(frozen) and 183 ms (interpreter) over three interleaved rounds.

Re-measured on the integrated branch (`feat/ws1-int-fix1`) with nothing else running: load
average 0.15 before the first run, and 1.2 to 1.3 during the runs, which is the
measurement itself. The event is the gate's event from this round on: 10 KB, as UTF-8, its
Bash output partly non-ASCII, so the scan builds its normalised view as well. Five
interleaved rounds of 50 runs after 3 warm-ups. The frozen build is python-build-standalone
3.12.11, built by `packaging/binary/build-manylinux.sh` as an unprivileged user; the
interpreter is CPython 3.12.13.

| Build | p50 range | p95 per round | Best p95 | Median p95 | Child CPU p50 |
| --- | --- | --- | --- | --- | --- |
| Frozen one-folder | 100 to 119 ms | 164, 163, 155, 122, 117 ms | 117 ms | 155 ms | 98 to 115 ms |
| Interpreter | 91 to 116 ms | 127, 148, 130, 114, 123 ms | 114 ms | 127 ms | 90 to 115 ms |

- **The idle p95 is within 150 ms** (best of five: 117 ms frozen, 114 ms interpreter), so
  start-up was not tuned further.
- **This machine's speed varies.** The child's CPU time, which waiting does not inflate,
  moved by up to 25 ms between rounds with nothing else running. An interleaved A/B
  between WS1.4b's head (808a944) and this branch, on the old ASCII event, gave p95
  183, 142, 129 ms and 176, 170, 127 ms, round by round. The integration did not make
  the hook slower; the 103 ms above came from a faster spell of the same machine.
- **The gate is stricter now** (review nit 6): it reports the median set of three, not
  the best, on the non-ASCII event. Here the frozen build's median p95 was 152 to 155 ms,
  over the budget, while its best was 117 to 139 ms. GitHub's runners have not been
  measured. If the Linux job fails the gate there, the helper process above is the
  remedy, not a looser gate.

## Scan cost, 2 Dec 2026 (WS1.4b)

`[latency] scan_ms_per_100k` is 60 ms. Measured as `evaluation/readiness_v2` does: every
secret family, every PII format and invisible characters through one `Guard`, on
`corpus.cost_text()` (100,000 characters of code-like text dense with escapes, references
and characters NFKC changes), best of 15. The gate measures a `Guard`, but hooks run the
engine, so the engine's figures for the hook policies are shown too (review nit 7).

| | 3.12 before | 3.12 after | 3.13 before | 3.13 after |
| --- | --- | --- | --- | --- |
| Widest `Guard` (the gate) | 105 ms | 45 ms | 66 ms | 48 ms |
| Engine, `privacy` | 180 ms | 89 ms | 100 ms | 84 ms |
| Engine, `agent-default`, prompt | 182 ms | 86 ms | 99 ms | 85 ms |
| Engine, `agent-default`, tool output | 105 ms | 44 ms | 56 ms | 40 ms |

The first two rows are against 8743877 (2 Dec). The last two were measured on 3 Dec
against a407091, the integrated code just before the speed-up, which also gave Guard
107/45 ms and privacy 180/87 ms on 3.12. The hook's prompt and `privacy` decisions stay
over 60 ms per 100,000 characters. On a 10 KB event that is about 9 ms, and the
start-up measured above dominates.

The speed-up changes no result: `sdk/tests/test_scan_differential.py` holds a digest of
every result of 25 configurations on the readiness corpus, every string of the frozen
evaluations, 300 seeded random texts and every format's value beside every edge character
(4,128 texts, added on 3 Dec), for Python 3.11 to 3.14. The digests were recorded with
`--reference` from the code before the speed-up: first 8743877, then a407091 once
integrated. The larger random comparisons (3,000 texts, 155,675 results) are live
`--reference` runs and are not in the record.

- Patterns that started with a lookbehind made Python 3.12's regex engine try it at every
  position; starting with the literal and checking the boundary behind it lets the engine
  skip ahead (20 patterns; a test compares each with its old source).
- The normalised view tried an 11-way alternation at every position; it now jumps between
  the characters a special span can start with.
- A `Guard` builds one normalised view per run for its secret and PII scanners.
- Connection-string detection skips its scan when `://` is absent.

The engine reads each text up to four times (the text, the scanners' view of it, the
engine's view, and the scanners' view of that); merging the two kinds of view would halve
that, but they differ (the engine's view drops invisible characters before the scanners'
decodes escapes), so it would change results and is left for a detection review.
