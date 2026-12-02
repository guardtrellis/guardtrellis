#!/usr/bin/env bash
# Build the Linux one-folder binary inside a manylinux2014 container (glibc 2.17), so it
# runs on every Linux from CentOS 7 / Ubuntu 18.04 on. Called by .github/workflows/
# binaries.yml as:
#   docker run --user <runner uid:gid> -e HOME=/tmp/home ... manylinux2014_<arch>@sha256:...
#     bash <this> <target>
# It runs as the runner's user, so everything it writes into the checkout stays the
# runner's (review S2). The image's /opt/python is root's: pip and uv go into a venv under
# HOME, and uv keeps its cache and Pythons there too.
#
# PyInstaller needs a shared libpython, which the container's own Pythons do not have, so
# the build interpreter is uv's python-build-standalone 3.12 (shared libpython, built for
# glibc 2.17). build.py then refuses a bundle that needs a newer glibc than 2.17.
set -euo pipefail

target="${1:?usage: build-manylinux.sh <target>}"
seed_python=/opt/python/cp312-cp312/bin/python3.12
# The python-build-standalone release that the pinned uv (scripts/ci-requirements.txt,
# 0.8.17) resolves 3.12 to. Named exactly, so a uv bump cannot move it; bump it on purpose.
python_version=3.12.11

: "${HOME:?HOME must be set to a writable directory}"
mkdir -p "$HOME"
"$seed_python" -m venv "$HOME/seed"
seed="$HOME/seed/bin/python"
"$seed" -m pip install --quiet --require-hashes --only-binary :all: \
  -r scripts/ci-requirements.txt
export UV_PYTHON_PREFERENCE=only-managed
cd sdk
"$seed" -m uv sync --frozen --no-default-groups --group binary --python "$python_version"
"$seed" -m uv run --frozen --no-default-groups --group binary \
  python ../packaging/binary/build.py --target "$target" --max-glibc 2.17
