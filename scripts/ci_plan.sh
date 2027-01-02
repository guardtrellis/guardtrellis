#!/usr/bin/env bash
# The sdk workflow's plan job (.github/workflows/sdk.yml): which matrix an event runs.
#   pull request        Linux, Python 3.12
#   push, run by hand   Linux, macOS and Windows on Python 3.11 to 3.14
# The nightly is a workflow_dispatch run: sdk.yml's scheduled run only starts the workflow
# on the trunk, so the schedule event never reaches this script.
#
# Environment: EVENT (github.event_name); GITHUB_OUTPUT receives matrix.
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

case "$EVENT" in
  pull_request) matrix="$linux_one" ;;
  push) matrix="$full" ;;
  workflow_dispatch) matrix="$full" ;;
  *) echo "::error::no matrix for the $EVENT event" >&2; exit 1 ;;
esac
echo "matrix=$matrix" >> "$GITHUB_OUTPUT"
