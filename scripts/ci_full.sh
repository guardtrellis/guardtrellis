#!/usr/bin/env bash
# The sdk workflow's test job (.github/workflows/sdk.yml), as one script in the repo.
#
# Every event runs it from the checked-out tree: a pull request and a push from their own
# commit, the nightly from the trunk. GitHub starts scheduled runs from main's copy of
# sdk.yml, so keeping the steps here, not in the workflow, means the nightly always runs
# the trunk's steps against the trunk's code; main's copy only checks the trunk out and
# calls this file. Ported from the SDK's own CI (sdk/.github/workflows/ci.yml at e45c759).
#
# Environment: GT_OS (the matrix OS label) and GT_PYTHON (the matrix Python), set by the
# workflow; RUNNER_TEMP for reports (a temporary directory when run by hand).
# Usage (from anywhere):  GT_OS=ubuntu-latest GT_PYTHON=3.12 bash scripts/ci_full.sh
set -euo pipefail

: "${GT_OS:?set GT_OS to the matrix OS label}"
: "${GT_PYTHON:?set GT_PYTHON to the matrix Python version}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
out="${RUNNER_TEMP:-$(mktemp -d)}"
# Contract tests skip outside a platform checkout; in CI a missing spec is a failure.
export GT_REQUIRE_SPEC=1
cd "$here/../sdk"

step() { echo "::endgroup::"; echo "::group::$*"; }
echo "::group::Install uv (pinned, with hashes)"
python -m pip install --require-hashes --only-binary :all: -r "$here/ci-requirements.txt"

step "Check release version agreement"
python scripts/release_artifacts.py check

step "Install locked dependencies and optional examples"
uv sync --frozen --all-extras --group dev --group build --group observability --python "$GT_PYTHON"

step "Verify fresh disabled and constrained observability recipe profiles"
uv run --frozen --group observability python scripts/check_observability_profile.py --profile disabled
uv run --frozen --group observability python scripts/check_observability_profile.py --profile minimum --regressions
uv run --frozen --group observability python scripts/check_observability_profile.py --profile locked --regressions

step "Verify fresh constrained Gemini-only dependency profiles"
uv run --frozen python scripts/check_gemini_profile.py --profile minimum
uv run --frozen python scripts/check_gemini_profile.py --profile locked

step "Verify fresh constrained OpenAI and Azure dependency profiles"
uv run --frozen python scripts/check_openai_profile.py --profile minimum --regressions
uv run --frozen python scripts/check_openai_profile.py --profile locked --regressions

if [ "$GT_OS" = ubuntu-latest ] && [ "$GT_PYTHON" = 3.11 ]; then
  step "Verify declared Gemini minima with focused regressions"
  uv run --frozen python scripts/check_gemini_profile.py --profile minimum --regressions
fi

step "Test behavior and runnable examples"
uv run --frozen --group observability pytest

step "Check lint, formatting, and types"
uv run --frozen ruff check .
uv run --frozen ruff format --check .
uv run --frozen mypy
uv run --frozen mypy examples/retrieval_tools.py examples/policy_operations.py examples/decoded_query.py examples/decoded_contact.py examples/tool_result_handoff.py examples/cli_ci.py
uv run --frozen mypy examples/openai_app.py examples/azure_openai_app.py examples/gemini_app.py
uv run --frozen --group observability mypy examples/tool_result_metrics.py

step "Reproduce frozen evaluations"
# Each runner exits non-zero when its own checks fail.
uv run --frozen python evaluation/run.py --report-dir "$out/eval-smoke"
uv run --frozen python evaluation/run.py --corpus evaluation/challenges/unicode_pii_v1.jsonl --report-dir "$out/eval-unicode-pii"
uv run --frozen python evaluation/policy_combinations/run.py --report-dir "$out/eval-policy-combinations"
uv run --frozen python evaluation/policy_combinations/run.py --corpus evaluation/policy_combinations/detection_coverage_v1.jsonl --report-dir "$out/eval-detection-coverage"
uv run --frozen python evaluation/decoded_contact/run.py --report-dir "$out/eval-decoded-contact"
uv run --frozen python evaluation/formatted_phone/run.py --resources --report-dir "$out/eval-formatted-phone"
uv run --frozen python evaluation/concurrency/run.py --smoke --report-dir "$out/eval-concurrency"
uv run --frozen python evaluation/scan_performance/run.py --smoke --report-dir "$out/eval-scan-performance"
uv run --frozen python evaluation/connection_strings/run.py --report-dir "$out/eval-connection-strings"
uv run --frozen python evaluation/connection_strings/run_supplement.py --report-dir "$out/eval-connection-contract"
uv run --frozen python evaluation/connection_strings/run_supplement.py --corpus evaluation/connection_strings/boundaries_v1.jsonl --report-dir "$out/eval-connection-boundaries"
uv run --frozen python evaluation/connection_strings/opt_in.py --resources --report-dir "$out/eval-connection-opt-in"
uv run --frozen python evaluation/detector_delivery/run.py --report-dir "$out/eval-detector-delivery"
uv run --frozen python evaluation/retrieval_tool_policy/run.py --report-dir "$out/eval-retrieval-tool-policy"
uv run --frozen python evaluation/stripe_keys/run.py --report-dir "$out/eval-stripe-keys"
uv run --frozen python evaluation/stripe_keys/run.py --compare --report-dir "$out/eval-stripe-comparison"

step "Summarise frozen measurement and contract reports"
# Informational: the runners above already failed the job on a failed check. The scan
# performance report's child_reaped is not part of its pass flag (a WS1.4b candidate).
GT_REPORTS="$out" python - <<'PY'
import json
import os
from pathlib import Path

out = Path(os.environ["GT_REPORTS"])
scan = json.loads((out / "eval-scan-performance" / "results.json").read_text())
print(json.dumps({
    "measurement_checks_passed": scan["measurement_checks_passed"],
    "cells": len(scan["summary"]),
    "expected_samples": sum(row["expected_samples"] for row in scan["summary"]),
    "observed_samples": sum(row["observed_samples"] for row in scan["summary"]),
    "matching_samples": sum(row["matching_samples"] for row in scan["summary"]),
    "all_children_reaped": all(row.get("child_reaped") for row in scan["runs"]),
}, sort_keys=True))
policy = json.loads((out / "eval-retrieval-tool-policy" / "results.json").read_text())
print(json.dumps({
    "contract_checks_passed": policy["contract_checks_passed"],
    "summary": policy["summary"],
    "all_children_reaped": all(row["child_reaped"] for row in policy["runs"]),
}, sort_keys=True))
PY

step "Build and install both distributions outside the checkout"
uv build --offline --no-build-isolation
uv run --frozen python scripts/smoke_dist.py

if [ "$GT_OS" = ubuntu-latest ] && [ "$GT_PYTHON" = 3.11 ]; then
  step "Verify both distributions with declared Gemini minima"
  uv run --frozen python scripts/smoke_dist.py --gemini-only --gemini-profile minimum
fi

step "Verify both distributions with declared OpenAI minima"
uv run --frozen python scripts/smoke_dist.py --openai-only --openai-profile minimum
echo "::endgroup::"
