#!/usr/bin/env python3
"""Run the GuardTrellis end-to-end suite.

    python e2e/run.py [--binary PATH|COMMAND] [--tier fast|full|real-hosts]
                      [--junit FILE] [--report FILE] [--readiness FILE] [--seed N]
                      [--with-real-hosts] [--allow-missing] [-- extra pytest arguments]

- ``--binary``: a frozen binary or release candidate, or a command line such as
  ``"uv run --frozen --project /path/to/sdk guardtrellis"``. Default: ``uv run --frozen
  --project sdk guardtrellis`` from this checkout (never re-locks).
- ``--tier``: ``fast`` (stratified sample, a few minutes; pull requests), ``full`` (every
  scenario; trunk and nightly) or ``real-hosts`` (drivers for installed agent hosts).
- ``--with-real-hosts`` (or ``GT_E2E_WITH_REAL_HOSTS=1``): also run the real-host drivers
  in the fast or full tier, so one run's readiness file can hold both kinds of result.
- ``--allow-missing``: skip, instead of failing, tests of commands the binary lacks. Local
  use only; CI never passes it, so a broken or mistyped binary fails the run.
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
    parser.add_argument(
        "--allow-missing",
        action="store_true",
        help="skip the tests of commands the binary lacks instead of failing them (local use only; CI never passes it)",
    )
    parser.add_argument(
        "--with-real-hosts", action="store_true", help="also run the real-host drivers in the fast or full tier"
    )
    parser.add_argument("-k", dest="keyword", default=None, help="pytest -k expression")
    parser.add_argument("-q", dest="quiet", action="store_true")
    args = parser.parse_args(args_in)
    if sys.version_info < (3, 11):  # noqa: UP036 (run.py may be started by an older python)
        print("e2e/run.py needs Python 3.11 or newer", file=sys.stderr)
        return 2
    home = _fresh_home()
    try:
        return _run(args, argv, extra)
    finally:
        if home is not None:
            shutil.rmtree(home, ignore_errors=True)  # fs-ok: the run's own fresh home under the temp dir


FRESH = (
    ("XDG_CONFIG_HOME", ".config"),
    ("XDG_STATE_HOME", ".local/state"),
    ("XDG_DATA_HOME", ".local/share"),
    (
        "XDG_CACHE_HOME",
        ".cache",
    ),
)


def _fresh_home() -> Path | None:
    """Every E2E run gets a fresh HOME and XDG_* (common.md), so nothing the suite or a tool it
    starts writes through them can land in the real home. The real home stays known as
    GT_E2E_REAL_HOME, for the isolation checks. Removed when the run ends."""
    if os.environ.get("GT_E2E_FRESH_HOME"):  # already done (a re-exec, or a nested run)
        return None
    import tempfile

    home = Path(tempfile.mkdtemp(prefix="gt-e2e-home-"))
    os.environ.setdefault("GT_E2E_REAL_HOME", os.path.expanduser("~"))
    os.environ["HOME"] = str(home)
    os.environ["GT_E2E_FRESH_HOME"] = str(home)
    for variable, relative in FRESH:
        (home / relative).mkdir(parents=True, exist_ok=True)  # fs-ok: the run's own fresh home under the temp dir
        os.environ[variable] = str(home / relative)
    return home


def _run(args: argparse.Namespace, argv: list[str] | None, extra: list[str]) -> int:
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
    if args.allow_missing:
        pytest_args.append("--e2e-allow-missing")
    if args.with_real_hosts or os.environ.get("GT_E2E_WITH_REAL_HOSTS") == "1":
        pytest_args.append("--e2e-with-real-hosts")
    if args.keyword:
        pytest_args += ["-k", args.keyword]
    if args.quiet:
        pytest_args.append("-q")
    return int(pytest.main(pytest_args + extra))


if __name__ == "__main__":
    sys.exit(main())
