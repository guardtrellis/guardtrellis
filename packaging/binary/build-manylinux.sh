#!/usr/bin/env bash
# Build the Linux one-folder binary inside a manylinux2014 container (glibc 2.17), so it
# runs on every Linux from CentOS 7 / Ubuntu 18.04 on. Called by .github/workflows/
# binaries.yml as: docker run ... quay.io/pypa/manylinux2014_<arch> bash <this> <target>
#
# PyInstaller needs a shared libpython, which the container's own Pythons do not have, so
# the build interpreter is uv's python-build-standalone 3.12 (shared libpython, built for
# glibc 2.17). build.py then refuses a bundle that needs a newer glibc than 2.17.
set -euo pipefail

target="${1:?usage: build-manylinux.sh <target>}"
seed_python=/opt/python/cp312-cp312/bin/python3.12

"$seed_python" -m pip install --quiet --require-hashes --only-binary :all: \
  -r scripts/ci-requirements.txt
export UV_PYTHON_PREFERENCE=only-managed
cd sdk
"$seed_python" -m uv sync --frozen --no-default-groups --group binary --python 3.12
"$seed_python" -m uv run --frozen --no-default-groups --group binary \
  python ../packaging/binary/build.py --target "$target" --max-glibc 2.17
