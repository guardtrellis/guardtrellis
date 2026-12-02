"""Allowlist fingerprints: HMAC-SHA256 of a normalised value, keyed by a per-install salt.

Config files store fingerprints (``gt1:`` and 64 hex digits), never values. The salt is 32
random bytes created on first use in the user config directory, readable only by its
owner (0600), so a fingerprint made on one machine matches nothing on another, and a
repository cannot ship a fingerprint that allowlists a value on a reader's machine.

The value is normalised before hashing so the same credential matches however it was
written: Unicode NFKC, line breaks as ``\\n``, format and control characters (other than
tab and newline) removed, surrounding whitespace stripped. ``gt1`` names this recipe; a
different one would get a new prefix.
"""

from __future__ import annotations

import os
import re
import sys
import unicodedata
from pathlib import Path
from typing import TextIO

from . import _locations

__all__ = [
    "FINGERPRINT_PREFIX",
    "FingerprintError",
    "fingerprint",
    "normalise_value",
    "parse_fingerprint",
    "read_salt",
    "read_value",
]

FINGERPRINT_PREFIX = "gt1:"
# Compiled on first use (re caches them).
_FINGERPRINT = r"gt1:([0-9a-f]{64})"
_SALT = r"[0-9a-f]{64}"
MAX_VALUE_CHARS = 1_000_000


class FingerprintError(ValueError):
    """The salt or a value could not be used. Never carries the value."""


def normalise_value(value: str) -> str:
    """The form of ``value`` that is fingerprinted."""
    if not isinstance(value, str):
        raise TypeError("value must be text")
    text = unicodedata.normalize("NFKC", value).replace("\r\n", "\n").replace("\r", "\n")
    kept = (
        char
        for char in text
        if char in "\t\n" or unicodedata.category(char) not in ("Cc", "Cf", "Cs")
    )
    return "".join(kept).strip()


def parse_fingerprint(text: object) -> bytes | None:
    """The 32-byte digest a ``gt1:`` fingerprint names, or None if it is not one."""
    if not isinstance(text, str):
        return None
    match = re.fullmatch(_FINGERPRINT, text)
    return bytes.fromhex(match.group(1)) if match else None


def digest(salt: bytes, value: str) -> bytes:
    import hashlib
    import hmac

    return hmac.new(salt, normalise_value(value).encode("utf-8"), hashlib.sha256).digest()


def _check_owner_only(path: Path) -> None:
    import stat

    info = os.lstat(path)
    if not stat.S_ISREG(info.st_mode):
        raise FingerprintError(f"{path}: the salt must be a regular file, not a link")
    if os.name == "posix":
        if info.st_mode & 0o077:
            raise FingerprintError(f"{path}: the salt must be readable by its owner only (0600)")
        if info.st_uid != os.getuid():
            raise FingerprintError(f"{path}: the salt must belong to the current user")


def read_salt(user_dir: Path | None = None) -> bytes | None:
    """The install's salt, or None when none has been made yet. FingerprintError when the
    file is not a 0600 regular file of the current user or does not hold a salt."""
    path = (user_dir or _locations.user_config_dir()) / _locations.SALT_FILE
    try:
        _check_owner_only(path)
    except FileNotFoundError:
        return None
    except OSError as error:
        raise FingerprintError(f"{path}: the salt cannot be read ({error.strerror})") from None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
        with os.fdopen(descriptor, "rb") as handle:
            raw = handle.read(256)
    except OSError as error:
        raise FingerprintError(f"{path}: the salt cannot be read ({error.strerror})") from None
    text = raw.decode("ascii", "replace").strip()
    if not re.fullmatch(_SALT, text):
        raise FingerprintError(f"{path}: the file does not hold a salt")
    return bytes.fromhex(text)


def _create_salt(user_dir: Path) -> None:
    import secrets

    user_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    final = user_dir / _locations.SALT_FILE
    temporary = user_dir / f".{_locations.SALT_FILE}.{os.getpid()}.{secrets.token_hex(4)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(temporary, flags, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write((secrets.token_bytes(32).hex() + "\n").encode("ascii"))
            handle.flush()
            os.fsync(handle.fileno())
        try:
            # Atomic and never overwrites: a concurrent first use keeps one salt.
            os.link(temporary, final)
        except FileExistsError:
            pass
        except OSError:
            # No hard links on this filesystem: exclusive create is the next best thing.
            try:
                with open(final, "xb") as handle, open(temporary, "rb") as source:
                    os.chmod(final, 0o600)
                    handle.write(source.read())
            except FileExistsError:
                pass
    finally:
        try:
            os.unlink(temporary)
        except OSError:
            pass


def fingerprint(value: str, *, user_dir: Path | None = None) -> str:
    """The allowlist fingerprint of ``value`` on this install (``gt1:`` + 64 hex digits),
    creating the install's salt on first use. ``user_dir`` replaces the user config
    directory, for tests."""
    if not isinstance(value, str):
        raise TypeError("value must be text")
    if not normalise_value(value):
        raise FingerprintError("the value is empty")
    directory = user_dir or _locations.user_config_dir()
    salt = read_salt(directory)
    if salt is None:
        _create_salt(directory)
        salt = read_salt(directory)
    if salt is None:
        raise FingerprintError("the salt could not be created")
    return FINGERPRINT_PREFIX + digest(salt, value).hex()


def read_value(
    stream: TextIO | None = None, *, prompt: str = "Value to fingerprint (not shown): "
) -> str:
    """Read the value to fingerprint without echoing it.

    From a terminal it is typed at a prompt with echo off; from a pipe or file the whole
    input is read and one trailing line break dropped. The value is never printed.
    """
    stream = sys.stdin if stream is None else stream
    try:
        interactive = stream.isatty()
    except (AttributeError, ValueError, OSError):
        interactive = False
    if interactive:
        import getpass

        value = getpass.getpass(prompt)
    else:
        value = stream.read(MAX_VALUE_CHARS + 1)
        if len(value) > MAX_VALUE_CHARS:
            raise FingerprintError(f"the value is longer than {MAX_VALUE_CHARS} characters")
        if value.endswith("\r\n"):
            value = value[:-2]
        elif value.endswith("\n"):
            value = value[:-1]
    if not normalise_value(value):
        raise FingerprintError("the value is empty")
    return value
