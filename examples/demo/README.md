# GuardTrellis demo

Standalone review app depending on the published `guardtrellis==0.1.4` SDK. No SDK detector changes. No credentials,
provider responses, uploads, or run history are persisted by the server.
One pending comparison is held in memory for preview/continuation; its approval expires
after 10 minutes and it is replaced on the next preview or consumed on submission. Browser exports
are explicit and include candidate/outgoing payloads for comparisons: use synthetic data.

## Launch

From the repository root:

```sh
uv sync --frozen --group dev
uv run --frozen python -m examples.client_demo.app
```

Open http://127.0.0.1:8765. In a remote cloud workspace, use an authenticated local
port tunnel that preserves the loopback Host; there is deliberately no public listener,
hosting, or deployment configuration. Run one server process, without reload/workers.
Existing environment alternative: `.venv/bin/python -m examples.client_demo.app`.

Select a synthetic example, edit text or upload UTF-8 `.txt`/`.md` (8,000 bytes max),
choose the PII action and workflow, then run. Markdown is plain text, never rendered.
PDF, DOCX, archives and OCR are intentionally unsupported. Invalid files clear the editor.

Both lanes execute the same orchestration. Protected input rejection makes zero model
calls. Secrets block before PII redaction; invisibles warn and remain allowed. In the
agent workflow, the first checked model response and checked retrieval are composed
into the second prompt, which is checked again. Retrieval is a fixed synthetic local
lookup, not an autonomous model-selected tool. Retrieval rejection prevents the second
call, but cannot undo the first. Complete provider outputs are checked before reuse.
Every step exposes candidates, checked text, diagnostics, and actual adapter-bound
`contents` text. HTTP envelopes and credentials are never shown. Calls count attempts,
including failures; no automatic fallback, retry, streaming, or tool execution.

## Live Gemini

The existing `examples/gemini_app.py` adapter fixes the provider, model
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
uv run --frozen python -m examples.client_demo.benchmark \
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
`0.1.0a1` results are unchanged and must not be relabelled as 0.1.4 results.

## Scope and verification

This protects explicit boundaries inside this application, not desktop applications.
Cloud/server checks happen after browser-to-server transfer. Format-based detectors
are incomplete; WARN permits content, and arbitrary regex is unsupported. Read the upstream [limitations](https://github.com/guardtrellis/guardtrellis/blob/main/docs/limitations.md), [resource limits](https://github.com/guardtrellis/guardtrellis/blob/main/docs/resource_limits.md), and [evaluation methodology](https://github.com/guardtrellis/guardtrellis/blob/main/evaluation/README.md).

```sh
uv run --frozen pytest tests/test_client_demo.py
uv run --frozen ruff check .
uv run --frozen ruff format --check .
```

This is a single-user,
loopback review app, not a production authenticated multi-tenant service. Browser state
and exported traces expose the synthetic data by design. No public deployment is authorized.

## Origin

Extracted from the client-demo work on `sahilmathur254/guardtrellis`, based on
commit `a5cf9f06376a595924e9b18c1ef59de062673c98`. The Gemini adapter is
reused with import formatting adjusted for the standalone project. Upstream code is Apache-2.0 licensed; see LICENSE.
The SDK is a pinned dependency, not a copied or modified detector implementation.
