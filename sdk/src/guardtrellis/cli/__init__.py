"""The arms' single door: ``guardtrellis check | hook | install | uninstall | upgrade |
doctor | version | fingerprint``. The contract is docs/spec/hook-cli.md.

``main`` only looks at the first argument and imports the command it names, so the hook
path loads nothing heavy before it has read its event. ``check`` without ``--protocol`` is
the 0.2.1 command, unchanged (``guardtrellis._cli``); ``check --protocol 1`` serves the
editor protocol (``guardtrellis.protocol``).

Until the console script points here (``guardtrellis.cli:main``), ``guardtrellis._cli:main``
delegates to this function, so both launchers behave the same.

Implemented by WS1.3 Hooks and CLI.
"""

from __future__ import annotations

import sys
from collections.abc import Sequence

__all__ = ["COMMANDS", "main"]

# Commands other than check; each lives in a module of the same name, imported on use.
COMMANDS = ("hook", "install", "uninstall", "upgrade", "doctor", "version", "fingerprint")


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
