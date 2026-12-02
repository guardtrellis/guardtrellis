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


def _user_dir(user_dir: Path | None) -> Path:
    directory = user_dir or _locations.user_config_dir()
    if directory is None:
        raise FingerprintError("the account has no home directory entry to keep a salt in")
    return directory


def read_salt(user_dir: Path | None = None) -> bytes | None:
    """The install's salt, or None when none has been made yet. FingerprintError when the
    file is not a 0600 regular file of the current user or does not hold a salt, or when
    there is no user config directory."""
    path = _user_dir(user_dir) / _locations.SALT_FILE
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


def _missing_parents(directory: Path) -> None:
    """Create the missing directories above ``directory`` (0700), never through a link:
    each is made by ``mkdir``, which does not follow one."""
    missing = []
    probe = directory
    while not os.path.lexists(probe) and probe != probe.parent:
        missing.append(probe)
        probe = probe.parent
    for path in reversed(missing):
        try:
            os.mkdir(path, 0o700)
        except FileExistsError:
            pass


_NO_FOLLOW_DIRECTORY = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)


def _open_salt_directory(user_dir: Path) -> int:
    """A descriptor on the salt directory, made 0700 if missing. Neither it nor its parent
    may be a symbolic link (GuardTrellis writes through no link it did not create), and
    it must belong to the current user. FingerprintError otherwise."""
    refusal = f"{user_dir}: refusing to write the salt through a link or into something else"
    if not (os.mkdir in os.supports_dir_fd and os.open in os.supports_dir_fd):
        # Windows: no directory descriptors, so check each name before using it.
        _missing_parents(user_dir)
        for directory in (user_dir.parent, user_dir):
            if os.path.lexists(directory) and (
                os.path.islink(directory) or not os.path.isdir(directory)
            ):
                raise FingerprintError(refusal)
        try:
            os.mkdir(user_dir, 0o700)
        except FileExistsError:
            pass
        if os.path.islink(user_dir):
            raise FingerprintError(refusal)
        return -1
    _missing_parents(user_dir.parent)
    try:
        parent = os.open(user_dir.parent, _NO_FOLLOW_DIRECTORY)
    except OSError:
        raise FingerprintError(refusal) from None
    try:
        try:
            os.mkdir(user_dir.name, 0o700, dir_fd=parent)
        except FileExistsError:
            pass
        try:
            descriptor = os.open(user_dir.name, _NO_FOLLOW_DIRECTORY, dir_fd=parent)
        except OSError:
            raise FingerprintError(refusal) from None
    finally:
        os.close(parent)
    if os.name == "posix" and os.fstat(descriptor).st_uid != os.getuid():
        os.close(descriptor)
        raise FingerprintError(f"{user_dir}: the salt directory must belong to the current user")
    return descriptor


def _create_salt(user_dir: Path) -> None:
    """Write a new salt: a temporary file made exclusively (never through a link) in the
    salt directory, then linked into place, which never replaces an existing name, so a
    concurrent first use keeps one salt and a planted link is never written through."""
    import secrets

    directory = _open_salt_directory(user_dir)
    at = {"dir_fd": directory} if directory >= 0 else {}
    base = user_dir if directory < 0 else Path()
    temporary = f".{_locations.SALT_FILE}.{os.getpid()}.{secrets.token_hex(4)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(base / temporary, flags, 0o600, **at)
        try:
            with os.fdopen(descriptor, "wb") as handle:
                handle.write((secrets.token_bytes(32).hex() + "\n").encode("ascii"))
                handle.flush()
                os.fsync(handle.fileno())
            try:
                if directory >= 0:
                    os.link(
                        temporary, _locations.SALT_FILE, src_dir_fd=directory, dst_dir_fd=directory
                    )
                else:
                    os.link(base / temporary, base / _locations.SALT_FILE)
            except FileExistsError:
                pass
            except OSError:
                # No hard links on this filesystem: exclusive create, born 0600, instead.
                try:
                    created = os.open(base / _locations.SALT_FILE, flags, 0o600, **at)
                except FileExistsError:
                    pass
                else:
                    source = os.open(
                        base / temporary, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), **at
                    )
                    with os.fdopen(created, "wb") as handle, os.fdopen(source, "rb") as reader:
                        handle.write(reader.read())
                        handle.flush()
                        os.fsync(handle.fileno())
        finally:
            try:
                os.unlink(base / temporary, **at)
            except OSError:
                pass
    finally:
        if directory >= 0:
            os.close(directory)


def fingerprint(value: str, *, user_dir: Path | None = None) -> str:
    """The allowlist fingerprint of ``value`` on this install (``gt1:`` + 64 hex digits),
    creating the install's salt on first use. ``user_dir`` replaces the user config
    directory, for tests."""
    if not isinstance(value, str):
        raise TypeError("value must be text")
    if not normalise_value(value):
        raise FingerprintError("the value is empty")
    directory = _user_dir(user_dir)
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
