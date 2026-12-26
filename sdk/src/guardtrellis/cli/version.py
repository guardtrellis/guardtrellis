"""``guardtrellis version [--json]``. Arms read ``--json`` on start-up and refuse a binary
whose ``protocols`` does not contain theirs (docs/spec/hook-cli.md)."""

from __future__ import annotations

import json
import platform
import sys
from collections.abc import Sequence
from typing import Any

PROTOCOLS = (1,)
HOSTS = ("claude-code", "codex", "copilot", "cursor")


def info() -> dict[str, Any]:
    """The ``version --json`` object."""
    from .. import __version__, policies
    from .._semver import to_semver
    from ._delivery import target

    return {
        "version": to_semver(__version__),
        "protocols": list(PROTOCOLS),
        "hosts": list(HOSTS),
        "policies": list(policies.policy_names()),
        "build": {
            "frozen": bool(getattr(sys, "frozen", False)),
            "python": platform.python_version(),
            "platform": target(),
        },
    }


def main(args: Sequence[str]) -> int:
    if list(args) == ["--json"]:
        text = json.dumps(info(), separators=(",", ":")) + "\n"
    elif not args:
        from .. import __version__
        from .._semver import to_semver

        text = f"guardtrellis {to_semver(__version__)}\n"
    else:
        try:
            sys.stderr.write("guardtrellis: usage: guardtrellis version [--json]\n")
        except (OSError, ValueError):
            pass
        return 2
    try:
        sys.stdout.write(text)
        sys.stdout.flush()
    except (OSError, ValueError):
        return 3
    return 0
