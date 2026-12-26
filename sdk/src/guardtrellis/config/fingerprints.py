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
import stat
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
    info = os.lstat(path)
    if not stat.S_ISREG(info.st_mode):
        raise FingerprintError(f"{path}: the salt must be a regular file, not a link")
    if os.name == "posix":
        if info.st_mode & 0o077:
            raise FingerprintError(f"{path}: the salt must be readable by its owner only (0600)")
        if info.st_uid != os.getuid():  # type: ignore[attr-defined,unused-ignore]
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
_NO_FOLLOW_READ = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
# The bit of a Windows reparse tag that marks a name standing for another (symbolic links
# and directory junctions, which anyone may create).
_NAME_SURROGATE = 0x20000000


def _is_link(path: Path) -> bool:
    """A symbolic link, or a Windows junction or other name surrogate, which
    ``os.path.islink`` does not report."""
    try:
        info = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_reparse_tag", 0) & _NAME_SURROGATE)


def _link_acceptable(link: os.stat_result, target: os.stat_result, uid: int) -> bool:
    """Whether a symbolic link may be followed to a config directory: the user's own link
    to the user's own directory, which only the user can write (dotfile managers link
    ``~/.config`` this way). Never for root: root owns the system's files, so ownership
    cannot show that a link leads to root's own config rather than into the system."""
    return (
        uid != 0
        and link.st_uid == uid
        and stat.S_ISDIR(target.st_mode)
        and target.st_uid == uid
        and not target.st_mode & 0o022
    )


def _open_directory(name: str | Path, at: int | None, shown: Path) -> int:
    """A descriptor on a directory, following a symbolic link only when
    ``_link_acceptable`` allows it."""
    refusal = f"{shown}: refusing to write the salt through a link or into something else"
    where = {"dir_fd": at} if at is not None else {}
    try:
        info = os.lstat(name, **where)
        if not stat.S_ISLNK(info.st_mode):
            return os.open(name, _NO_FOLLOW_DIRECTORY, **where)
        descriptor = os.open(name, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0), **where)
    except OSError:
        raise FingerprintError(refusal) from None
    if not _link_acceptable(info, os.fstat(descriptor), os.getuid()):  # type: ignore[attr-defined,unused-ignore]
        os.close(descriptor)
        raise FingerprintError(refusal)
    return descriptor


def _open_salt_directory(user_dir: Path) -> int:
    """A descriptor on the salt directory, made 0700 if missing. Neither it nor its parent
    may be a symbolic link, unless it is the user's own link to the user's own private
    directory (GuardTrellis writes through no other link). The directory must belong to the
    current user and be writable by no one else. FingerprintError otherwise."""
    refusal = f"{user_dir}: refusing to write the salt through a link or into something else"
    if not (os.mkdir in os.supports_dir_fd and os.open in os.supports_dir_fd):
        # Windows: no directory descriptors, so check each name before using it, and make
        # the salt directory only once its parent is known not to be a link (making it with
        # the parents created it through a linked parent before anything was checked).
        _missing_parents(user_dir.parent)
        for directory in (user_dir.parent, user_dir):
            if os.path.lexists(directory) and (_is_link(directory) or not os.path.isdir(directory)):
                raise FingerprintError(refusal)
        try:
            os.mkdir(user_dir, 0o700)
        except FileExistsError:
            pass
        if _is_link(user_dir) or not os.path.isdir(user_dir):
            raise FingerprintError(refusal)
        return -1
    _missing_parents(user_dir.parent)
    parent = _open_directory(user_dir.parent, None, user_dir.parent)
    try:
        try:
            os.mkdir(user_dir.name, 0o700, dir_fd=parent)
        except FileExistsError:
            pass
        descriptor = _open_directory(user_dir.name, parent, user_dir)
    finally:
        os.close(parent)
    info = os.fstat(descriptor)
    problem = None
    if info.st_uid != os.getuid():  # type: ignore[attr-defined,unused-ignore]
        problem = f"{user_dir}: the salt directory must belong to the current user"
    elif info.st_mode & 0o022:
        problem = f"{user_dir}: other users can write to the salt directory; make it 0700"
    if problem is not None:
        os.close(descriptor)
        raise FingerprintError(problem)
    return descriptor


def _identity(info: os.stat_result) -> tuple[int, int]:
    return info.st_dev, info.st_ino


def _create_salt(user_dir: Path) -> None:
    """Write a new salt: a temporary file made exclusively (never through a link) in the
    salt directory, then hard-linked into place without following links, which never
    replaces an existing name, so a concurrent first use keeps one salt. What was placed is
    then checked to be that same regular file of the user's; anything else is removed again
    and the salt is not created."""
    import secrets

    directory = _open_salt_directory(user_dir)
    at: dict[str, int] = {"dir_fd": directory} if directory >= 0 else {}
    base = user_dir if directory < 0 else Path()
    temporary = base / f".{_locations.SALT_FILE}.{os.getpid()}.{secrets.token_hex(4)}"
    final = base / _locations.SALT_FILE
    content = (secrets.token_bytes(32).hex() + "\n").encode("ascii")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    mine: tuple[int, int] | None = None
    try:
        descriptor = os.open(temporary, flags, 0o600, **at)
        with os.fdopen(descriptor, "wb") as handle:
            mine = _identity(os.fstat(handle.fileno()))
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        placed: tuple[int, int] | None = None
        try:
            _link(temporary, final, directory)
            placed = mine
        except FileExistsError:
            pass  # another first use won: read_salt checks its salt
        except OSError:
            # No hard links on this filesystem: exclusive create, born 0600, instead.
            try:
                created = os.open(final, flags, 0o600, **at)
            except FileExistsError:
                pass
            else:
                with os.fdopen(created, "wb") as handle:
                    placed = _identity(os.fstat(handle.fileno()))
                    handle.write(content)
                    handle.flush()
                    os.fsync(handle.fileno())
        if placed is not None and not _is_ours(final, placed, at):
            try:
                os.unlink(final, **at)  # the name this call just made
            except OSError:
                pass
            raise FingerprintError("the salt could not be created safely; try again")
    finally:
        if mine is not None and _is_ours(temporary, mine, at):
            try:
                os.unlink(temporary, **at)
            except OSError:
                pass
        if directory >= 0:
            os.close(directory)


def _link(source: Path, target: Path, directory: int) -> None:
    """Hard-link ``source`` to ``target`` in the salt directory, never following a link
    that replaced ``source``."""
    options: dict[str, object] = {}
    if directory >= 0:
        options.update(src_dir_fd=directory, dst_dir_fd=directory)
    if os.link in os.supports_follow_symlinks:
        options["follow_symlinks"] = False
    os.link(source, target, **options)  # type: ignore[arg-type]


def _is_ours(name: Path, identity: tuple[int, int], at: dict[str, int]) -> bool:
    """Whether ``name`` is, without following a link, the regular file ``identity`` names
    and belongs to the current user."""
    try:
        descriptor = os.open(name, _NO_FOLLOW_READ, **at)
    except OSError:
        return False
    try:
        info = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    owner_ok = os.name != "posix" or info.st_uid == os.getuid()  # type: ignore[attr-defined,unused-ignore]
    return _identity(info) == identity and stat.S_ISREG(info.st_mode) and owner_ok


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
