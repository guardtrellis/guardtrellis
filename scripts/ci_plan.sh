#!/usr/bin/env bash
# The sdk workflow's plan job (.github/workflows/sdk.yml): which matrix an event runs.
#
# Run from the checked-out tree, so the nightly (started from main's copy of sdk.yml, which
# checks the trunk out first) picks the trunk's matrix, never main's.
#   pull request        Linux, Python 3.12
#   push, nightly, run by hand   Linux, macOS and Windows on Python 3.11 to 3.14
# The nightly is skipped when the trunk's tip is more than 30 hours old: every push to the
# trunk already ran the full matrix, so the nightly only re-checks recent work against
# fresh runner images and dependencies.
#
# Environment: EVENT (github.event_name); GITHUB_OUTPUT receives matrix, skip and ref.
set -euo pipefail

: "${EVENT:?set EVENT to the GitHub event name}"
: "${GITHUB_OUTPUT:?set GITHUB_OUTPUT to the step output file}"

cells() {
  local list="" os python
  for os in "$@"; do
    for python in 3.11 3.12 3.13 3.14; do
      list="$list{\"os\":\"$os\",\"python\":\"$python\"},"
    done
  done
  echo "{\"include\":[${list%,}]}"
}
linux_one='{"include":[{"os":"ubuntu-latest","python":"3.12"}]}'
full="$(cells ubuntu-latest macos-26 windows-2025)"

skip=false
ref=""
case "$EVENT" in
  pull_request) matrix="$linux_one" ;;
  push) matrix="$full" ;;
  schedule)
    matrix="$full"
    # Every cell tests the commit seen here, even if the trunk moves mid-run.
    ref="$(git rev-parse HEAD)"
    # 30 hours, not 24, so a late cron run never skips a day's commits.
    if [ -z "$(git log -1 --since='30 hours ago' --format=%H)" ]; then skip=true; fi ;;
  workflow_dispatch) matrix="$full" ;;
  *) echo "::error::no matrix for the $EVENT event" >&2; exit 1 ;;
esac
{
  echo "matrix=$matrix"
  echo "skip=$skip"
  echo "ref=$ref"
} >> "$GITHUB_OUTPUT"
