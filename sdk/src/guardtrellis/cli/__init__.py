"""The arms' single door: ``guardtrellis check | hook | install | uninstall | upgrade |
self-install | doctor | version | fingerprint``. The contract is docs/spec/hook-cli.md.

``main`` only looks at the first argument and imports the command it names, so the hook
path loads nothing heavy before it has read its event. ``check`` without ``--protocol`` is
the 0.2.1 command, unchanged (``guardtrellis._cli``); ``check --protocol 1`` serves the
editor protocol (``guardtrellis.protocol``).

Until the console script points here (``guardtrellis.cli:main``), ``guardtrellis._cli:main``
delegates to this function, so both launchers behave the same.

Implemented by WS1.3 Hooks and CLI.
"""

from __future__ import annotations

import io
import os
import sys
from collections.abc import Sequence
from typing import NoReturn

__all__ = ["COMMANDS", "main", "run"]

# Commands other than check; each lives in a module of the same name, imported on use.
COMMANDS = (
    "hook",
    "install",
    "uninstall",
    "upgrade",
    "self-install",
    "doctor",
    "version",
    "fingerprint",
)


def _protocol_requested(args: Sequence[str]) -> bool:
    return any(item == "--protocol" or item.startswith("--protocol=") for item in args)


def main(argv: Sequence[str] | None = None) -> int:
    """Run one command and return its exit status."""
    args = list(sys.argv[1:] if argv is None else argv)
    command = args[0] if args else None
    if command == "hook":
        from . import hook

        return hook.main(args[1:])
    if command in ("install", "uninstall", "upgrade"):
        from . import install

        return install.main(command, args[1:])
    if command == "self-install":
        from . import self_install

        return self_install.main(args[1:])
    if command == "doctor":
        from . import doctor

        return doctor.main(args[1:])
    if command == "fingerprint":
        from . import fingerprint

        return fingerprint.main(args[1:])
    if command == "version":
        from . import version

        return version.main(args[1:])
    if command == "check" and _protocol_requested(args[1:]):
        from . import check

        return check.main(args[1:])
    from .. import _cli

    return _cli.check_main(args)


def _escape_what_stdout_cannot_encode() -> None:
    """Text a command prints that stdout's encoding cannot hold (a path in a script the
    Windows code page lacks, a POSIX file name that is not valid UTF-8) comes out escaped,
    as Python already does on stderr, instead of raising and losing the whole output.
    Protocol answers are bytes and never pass through here."""
    stream = sys.stdout
    if isinstance(stream, io.TextIOWrapper) and stream.errors == "strict":
        try:
            stream.reconfigure(errors="backslashreplace")
        except Exception:
            pass  # stdout as it was: no worse than before


def run() -> NoReturn:
    """The process entry: ``python -m guardtrellis`` and the frozen binary.

    A ``hook`` process ends with ``os._exit`` once its answer is out: interpreter teardown
    would cost every agent event about 10 ms and has nothing left to do (the response goes
    out whole through ``os.write``, or the hook returns 2; the audit record goes out in one
    ``os.write``; the deadline timer is a daemon thread, waited for once it has answered).
    A hook that raises anyway exits 2. Every other command exits normally.
    """
    args = sys.argv[1:]
    hook = args[:1] == ["hook"]
    _escape_what_stdout_cannot_encode()
    try:
        status = main(args)
    except BaseException:
        if not hook:
            raise
        status = 2  # never the exit 1 that Claude Code and Codex let through (review B1)
    if hook:
        for stream in (sys.stdout, sys.stderr):
            try:
                stream.flush()
            except Exception:
                pass  # the response was written whole, and checked, when it was sent
        os._exit(status)
    sys.exit(status)
