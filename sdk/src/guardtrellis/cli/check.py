"""``guardtrellis check --protocol N``: the editor protocol (docs/spec/protocol-v1.schema.json).

WS1.2's ``guardtrellis.protocol.serve`` is the whole exchange: one request on stdin, one
response line on stdout. This module parses the flag and loads the effective config for the
working directory and the request's policy as a hook does (``_config.load``), so managed
floors, the allowlist and inline suppressions apply to editor checks too. A protocol this
binary does not speak is answered like a scan error (``action: "error"``) whose code says
so, with the binary version to install on stderr, and exit 2.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Sequence
from typing import Any

SUPPORTED = (1,)
_USAGE = "guardtrellis: usage: guardtrellis check --protocol 1 (one request on stdin)\n"


def _parse(args: Sequence[str]) -> str | None:
    """The requested protocol, or None when the arguments are not exactly one --protocol."""
    if len(args) == 1 and args[0].startswith("--protocol="):
        return args[0].partition("=")[2]
    if len(args) == 2 and args[0] == "--protocol":
        return args[1]
    return None


def _failure_response(code: str) -> dict[str, Any]:
    from .. import __version__
    from .._semver import to_semver

    return {
        "version": 1,
        "sdkVersion": to_semver(__version__),
        "action": "error",
        "findings": [{"code": code, "start": 0, "end": 0}],
    }


def _answer(code: str, message: str) -> int:
    from .. import protocol

    try:
        sys.stderr.write(message)
        sys.stderr.flush()
    except (OSError, ValueError):
        pass
    try:
        stdout = sys.stdout.buffer
        stdout.write(protocol.encode(_failure_response(code)))
        stdout.flush()
    except (OSError, ValueError, AttributeError):
        pass
    return 2


def _load_config(policy: str) -> Any:
    """The effective config for this working directory and ``policy``, or None without
    WS1.6. A failure propagates: the protocol answers ``runtime_error``."""
    from . import _config

    try:
        cwd: str | None = os.getcwd()
    except OSError:
        cwd = None
    return _config.load(cwd, policy).config


def main(args: Sequence[str]) -> int:
    requested = _parse(args)
    if requested is None:
        return _answer("invalid_command", _USAGE)
    if not requested.isdigit() or int(requested) not in SUPPORTED:
        from .. import __version__

        return _answer(
            "unsupported_protocol",
            f"guardtrellis: this binary ({__version__}) speaks editor protocol 1 only; "
            "install the GuardTrellis version your extension names\n",
        )
    from .. import protocol

    return protocol.serve(sys.stdin.buffer, sys.stdout.buffer, load_config=_load_config)
