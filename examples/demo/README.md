# GuardTrellis demo

Loopback review app that runs the same workflow with and without GuardTrellis and shows
every boundary decision. It runs on the **workspace SDK**: `guardtrellis[fastapi,gemini]`
is an editable path dependency on [`../../sdk`](../../sdk), so the demo always runs, and
its header shows, the SDK version in this checkout. It holds no detection or policy logic;
every decision is the SDK's. No SDK detector changes. No credentials, provider responses,
uploads, or run history are persisted by the server.
One pending comparison is held in memory for preview/continuation; its approval expires
after 10 minutes and it is replaced on the next preview or consumed on submission. Browser exports
are explicit and include candidate/outgoing payloads for comparisons: use synthetic data.

## Launch

From this directory (`examples/demo/`), with [uv](https://docs.astral.sh/uv/) (CI pins
0.8.17, `scripts/ci-requirements.txt`):

```sh
uv sync --locked
uv run --locked python -m client_demo.app
```

Open http://127.0.0.1:8765. In a remote cloud workspace, use an authenticated local
port tunnel that preserves the loopback Host; there is deliberately no public listener,
hosting, or deployment configuration. Run one server process, without reload/workers.
Existing environment alternative: `.venv/bin/python -m client_demo.app`.

Editing the SDK's code needs no step here: the install is editable. After a change to
`sdk/pyproject.toml` (dependencies, extras or version) or `VERSION`, set `version` in this
`pyproject.toml` to `VERSION` and run `uv lock` here; `--locked` fails until then, and
`tests/test_workspace_sdk.py` checks that the SDK, the demo and its lock carry `VERSION`.

Select a synthetic example, edit text or upload UTF-8 `.txt`/`.md` (8,000 bytes max),
choose the PII action and workflow, then run. Markdown is plain text, never rendered.
PDF, DOCX, archives and OCR are intentionally unsupported. Invalid files clear the editor.
The examples live in `client_demo/fixtures/samples.json`; every token, address and
password there is fabricated. Two show the 0.3.0 detector pack: a key split by a
zero-width space and a PostgreSQL connection string with a password are both blocked
before any model call, while the unprotected lane sends them. Keys disguised by common
encodings (base64, `%XX`, `\u` escapes, HTML references, fullwidth forms) are blocked too.

Both lanes execute the same orchestration. Protected input rejection makes zero model
calls. Secrets (the SDK's default pack, plus its opt-in connection-string families)
block before PII redaction; invisibles warn and remain allowed. In the
agent workflow, the first checked model response and checked retrieval are composed
into the second prompt, which is checked again. Retrieval is a fixed synthetic local
lookup, not an autonomous model-selected tool. Retrieval rejection prevents the second
call, but cannot undo the first. Complete provider outputs are checked before reuse.
Every step exposes candidates, checked text, diagnostics, and actual adapter-bound
`contents` text. HTTP envelopes and credentials are never shown. Calls count attempts,
including failures; no automatic fallback, retry, streaming, or tool execution.

## Live Gemini

The adapter `client_demo/gemini.py` (the SDK's `sdk/examples/gemini_app.py` adapter at
0.3.0: Google Gen AI SDK 3 over HTTPX2) fixes the provider, model
(`gemini-3.5-flash-lite`), 20-second request timeout, one attempt, no tools, and 128
output-token cap. Provider availability/account access must be verified separately.
Configure `GEMINI_API_KEY` privately in the process environment and set
`GUARDTRELLIS_GEMINI_LIVE=1` only after account and spend approval. Never paste keys
into the editor, command history, reports, or source. Select Live Gemini and check the
per-run synthetic transmission/spend confirmation. No live calls were made during
implementation: credential and spend authorization have not been established.

Live accepts edited synthetic text and UTF-8 TXT/Markdown uploads. Select Live Gemini,
click **Preview exact outgoing text**, inspect both lanes, and confirm that all shown
payloads are synthetic and authorized for Google and that you approve the spend.
The unprotected lane sends the original data; WARN also allows transmission.
Preview itself makes zero provider calls. Every round needs a fresh explicit confirmation.
An agent's second payload depends on the first response, so execution pauses again
for exact payload review before its second round. Output and retrieval checks and
final composed-input rechecks remain real GuardTrellis checks.

Approvals are server-issued, single-use, bound to text/policy/workflow, and expire after
10 minutes. Editing or uploading clears browser approval; a changed request, repeated
submission, or provider error requires fresh approval. One pending comparison is kept
per server, so another tab's preview replaces the previous one. Input is limited to
8,000 UTF-8 bytes and composed outbound text to 32,000 bytes. Up to 2 calls per
single-step comparison or 4 per agent comparison, with a 20-attempt session budget.
The UI displays remaining calls. Output is capped at 128 tokens per call; input has a
byte limit, not an exact token cap. These limits are not a currency budget. Restart only
with renewed spend approval. No automatic provider retries or live repeated benchmarks.
The prototype serializes runs and returns 409 while busy; UI controls disable during
uploads, previews, and runs. Provider errors suppress exception details.

## Measurements

```sh
uv run --locked python -m client_demo.benchmark \
  --runs 100 --example redact --output /tmp/guardtrellis-demo-new.json
```

A new output file is required. UI supports 5–200 paired repetitions and JSON export.
Three protected warmups precede measurement; alternating lane order reduces systematic
order bias. Guard timing combines inspection and redaction (the public API performs
them together), summed over all boundaries. Model timing encloses only callback calls; preview/confirmation wait is excluded from total timing;
mock timing is deterministic-response computation, **not network/provider latency**.
Total encloses guard construction, orchestration, inspection and model calls. UTF-8
document extraction is measured separately on upload, excluded from workflow totals.
Browser/network/render latency is excluded. Differences in total time include prevented
calls and changed workflow/output paths; they are not pure guard overhead. Guard time is
the direct inspection/redaction overhead measurement. Timings themselves are not deterministic.

Reports contain raw samples, n, median, nearest-rank p95, and p99 only at n >= 100
(exploratory, not a reliable production tail estimate), version, policy, input byte/char
size and digest, Python/OS/architecture, and paired total differences. CLI additionally
records timestamp, runner source digests and lockfile digest. Benchmark exports omit
raw input and response text; comparison exports include it. Historical evaluation
`0.1.0a1` results are unchanged and must not be relabelled as results of a later version.

## Scope and verification

This protects explicit boundaries inside this application, not desktop applications.
Cloud/server checks happen after browser-to-server transfer. Format-based detectors
are incomplete; WARN permits content, and arbitrary regex is unsupported. Read the SDK's
[limitations](../../sdk/docs/limitations.md), [resource limits](../../sdk/docs/resource_limits.md),
[detector catalogue](../../sdk/docs/detector_catalogue.md) and
[evaluation methodology](../../sdk/evaluation/README.md).

```sh
uv run --locked pytest
uv run --locked ruff check .
uv run --locked ruff format --check .
```

The tests make no network calls: providers are mocked (an in-memory HTTPX2 transport or a
plain callable), `tests/conftest.py` makes any socket connection or host lookup fail, and
provider credentials are removed from the environment for each test. CI runs them on
Linux, Python 3.12 (`.github/workflows/demo.yml`).

This is a single-user,
loopback review app, not a production authenticated multi-tenant service. Browser state
and exported traces expose the synthetic data by design. No public deployment is authorized.

## Origin

Imported from guardtrellis/guardtrellis-demo (private, Apache-2.0) at commit
`9492c882dc1b7ec39d3a7084240309e9574a1f12`, squashed; its history stays in that repo. That
repo was extracted from the client-demo work on `sahilmathur254/guardtrellis` at commit
`a5cf9f06376a595924e9b18c1ef59de062673c98`. Same licence as this repo; see LICENSE.

Changed on import, to run on the workspace SDK (0.3.0):

- Layout: `examples/client_demo/` is now `client_demo/`, and `examples/gemini_app.py` is
  `client_demo/gemini.py`. The private repo's organisation-migration runbook was dropped.
- Dependencies: the PyPI pin `guardtrellis[fastapi,gemini]==0.1.4` became the editable
  path dependency on `../../sdk`; `uv.lock` was regenerated with uv 0.8.17, keeping the
  versions in `sdk/uv.lock`. The demo's version follows `VERSION`.
- Gemini: the adapter now matches the SDK's own at 0.3.0 (Google Gen AI SDK 3 over
  HTTPX2, as the `gemini` extra requires since 0.2.0; `automatic_continuation=False`; the
  HTTPX2 backend only). Its standalone smoke command stays in the SDK
  (`sdk/examples/gemini_app.py`).
- Detection: secrets now use the SDK's opt-in connection-string families too; the
  synthetic inputs moved to `client_demo/fixtures/samples.json`, with two new examples
  (a disguised key, a connection string). The header shows the SDK version.
- Tests: mocks use HTTPX2; `tests/conftest.py` blocks the network; new smoke and
  workspace-SDK tests.
