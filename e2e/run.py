#!/usr/bin/env python3
"""Run the GuardTrellis end-to-end suite.

    python e2e/run.py [--binary PATH|COMMAND] [--tier fast|full|real-hosts]
                      [--junit FILE] [--report FILE] [--readiness FILE] [--seed N]
                      [-- extra pytest arguments]

- ``--binary``: a frozen binary or release candidate, or a command line such as
  ``"uv run --project /path/to/sdk guardtrellis"``. Default: ``uv run --project sdk
  guardtrellis`` from this checkout.
- ``--tier``: ``fast`` (stratified sample, a few minutes; pull requests), ``full`` (every
  scenario; trunk and nightly) or ``real-hosts`` (drivers for installed agent hosts).
- ``--junit``: JUnit XML for CI. ``--report``: the markdown host x event matrix (all results
  as JSON beside it). ``--readiness``: enforcement evidence for scripts/readiness_score.py.

Needs Python 3.11+ and pytest. Without pytest, it re-runs itself through ``uv run --with
pytest`` when uv is on PATH. Exit status is pytest's.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

E2E = Path(__file__).resolve().parent


def main(argv: list[str] | None = None) -> int:
    args_in = list(sys.argv[1:] if argv is None else argv)
    extra: list[str] = []
    if "--" in args_in:
        index = args_in.index("--")
        args_in, extra = args_in[:index], args_in[index + 1 :]
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--binary", default=None)
    parser.add_argument("--tier", choices=["fast", "full", "real-hosts"], default="fast")
    parser.add_argument("--junit", default=None)
    parser.add_argument("--report", default=None)
    parser.add_argument("--readiness", default=None)
    parser.add_argument("--seed", type=int, default=None)
    parser.add_argument("-k", dest="keyword", default=None, help="pytest -k expression")
    parser.add_argument("-q", dest="quiet", action="store_true")
    args = parser.parse_args(args_in)
    if sys.version_info < (3, 11):  # noqa: UP036 (run.py may be started by an older python)
        print("e2e/run.py needs Python 3.11 or newer", file=sys.stderr)
        return 2
    try:
        import pytest
    except ImportError:
        uv = shutil.which("uv")
        if uv and not os.environ.get("GT_E2E_REEXEC"):
            env = dict(os.environ, GT_E2E_REEXEC="1")
            command = [
                uv,
                "run",
                "--no-project",
                "--with",
                "pytest>=8.3,<10",
                "python",
                __file__,
                *(argv or sys.argv[1:]),
            ]
            return subprocess.call(command, env=env)
        print("e2e/run.py needs pytest: python -m pip install 'pytest>=8.3,<10'", file=sys.stderr)
        return 2
    # Third-party plugins from whatever environment runs the suite stay out of it.
    os.environ.setdefault("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
    pytest_args = [
        str(E2E / "tests"),
        "-c",
        str(E2E / "pyproject.toml"),
        "--rootdir",
        str(E2E),
        f"--e2e-tier={args.tier}",
    ]
    if args.binary:
        pytest_args.append(f"--e2e-binary={args.binary}")
    if args.junit:
        pytest_args.append(f"--junitxml={args.junit}")
    if args.report:
        pytest_args.append(f"--e2e-report={args.report}")
    if args.readiness:
        pytest_args.append(f"--e2e-readiness={args.readiness}")
    if args.seed is not None:
        pytest_args.append(f"--e2e-seed={args.seed}")
    if args.keyword:
        pytest_args += ["-k", args.keyword]
    if args.quiet:
        pytest_args.append("-q")
    return int(pytest.main(pytest_args + extra))


if __name__ == "__main__":
    sys.exit(main())
