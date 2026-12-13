"""``guardtrellis fingerprint``: print the salted fingerprint of a value for an allowlist.

The value is read from stdin (typed without echo at a terminal, or piped), never taken as
an argument (it would land in shell history and process lists), and never printed. The
fingerprint is WS1.6's (``guardtrellis.config.fingerprint``): HMAC-SHA256 under this
install's salt, ``gt1:`` and 64 hex digits, for ``[allowlist] fingerprints``.
"""

from __future__ import annotations

import sys
from collections.abc import Sequence

_HELP = (
    "usage: guardtrellis fingerprint < value\n"
    "Reads one value from stdin (typed without echo at a terminal) and prints its salted\n"
    "fingerprint for [allowlist] fingerprints in a GuardTrellis config file. The value is\n"
    "never printed and is never accepted as an argument.\n"
)


def _err(text: str) -> None:
    try:
        sys.stderr.write(text)
        sys.stderr.flush()
    except (OSError, ValueError):
        pass


def main(args: Sequence[str]) -> int:
    if list(args) in (["--help"], ["-h"]):
        sys.stdout.write(_HELP)
        return 0
    if args:
        _err("guardtrellis fingerprint: give the value on stdin, not as an argument\n")
        return 2
    from . import _config

    api = _config.fingerprint_api()
    if api is None:
        _err("guardtrellis fingerprint: this build has no config support (allowlists)\n")
        return 2
    read_value, fingerprint, error_type = api
    try:
        result = fingerprint(read_value())
    except error_type as error:
        # FingerprintError never carries the value.
        _err(f"guardtrellis fingerprint: {error}\n")
        return 2
    except (OSError, EOFError, KeyboardInterrupt):
        _err("guardtrellis fingerprint: could not read the value\n")
        return 2
    try:
        sys.stdout.write(f"{result}\n")
        sys.stdout.flush()
    except (OSError, ValueError):
        return 3
    return 0
