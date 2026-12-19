"""Constraints the detectors put on whoever feeds them text (the engine's chunking).

MAX_CHUNK_CHARS: connection-string and Stripe detection refuse longer input (the
scanner answers ERROR with *_limit_exceeded), whatever the caller's max_chars. An engine
that scans larger text must split it into chunks of at most this many characters.

MAX_MATCH_CHARS: the longest span a bounded detector reports (a private-key envelope:
header, 16,384 characters of body, footer; a JWT is at most about 16,000). Chunks that
overlap by at least this much keep every such match whole in some chunk. The encoded
(base64) pass is best-effort and not bounded by it.
"""

from __future__ import annotations

from typing import Final

from .secrets import MAX_PEM_CHARS

MAX_CHUNK_CHARS: Final = 100_000
MAX_MATCH_CHARS: Final = MAX_PEM_CHARS + 128
