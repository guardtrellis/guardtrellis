"""Allowlist fingerprints (WS1.6): HMAC-SHA256 with a per-install 0600 salt; config keeps
fingerprints, never values."""

from __future__ import annotations

import hashlib
import hmac
import io
import os
import random
import re
import stat
import string
import sys
from pathlib import Path

import pytest

from guardtrellis.config import FingerprintError, fingerprint, read_value
from guardtrellis.config import fingerprints as fp
from tests.config_layers import (
    Layers,
    home_in_tmp,  # noqa: F401 (autouse: HOME and XDG_* in tmp)
)


def token() -> str:
    alphabet = string.ascii_letters + string.digits
    return "ghp_" + "".join(random.SystemRandom().choice(alphabet) for _ in range(36))


@pytest.fixture
def layers(tmp_path):
    return Layers(tmp_path)


def test_fingerprint_is_an_hmac_of_the_value_under_a_new_0600_salt(tmp_path):
    user_dir = tmp_path / "u"
    value = token()
    first = fingerprint(value, user_dir=user_dir)
    assert re.fullmatch(r"gt1:[0-9a-f]{64}", first)
    salt_file = user_dir / "fingerprint-salt"
    if os.name == "posix":
        assert stat.S_IMODE(salt_file.stat().st_mode) == 0o600
        assert stat.S_IMODE(user_dir.stat().st_mode) == 0o700
    salt = bytes.fromhex(salt_file.read_text().strip())
    assert len(salt) == 32
    expected = hmac.new(salt, value.encode(), hashlib.sha256).hexdigest()
    assert first == "gt1:" + expected
    assert fingerprint(value, user_dir=user_dir) == first
    assert value not in first and value not in salt_file.read_text()
    assert list(user_dir.iterdir()) == [salt_file]


def test_each_install_has_its_own_salt(tmp_path):
    value = token()
    assert fingerprint(value, user_dir=tmp_path / "a") != fingerprint(
        value, user_dir=tmp_path / "b"
    )


def test_the_value_is_normalised_first(tmp_path):
    value = token()
    same = [
        value,
        f"  {value}\n",
        value[:10] + "\u200b" + value[10:],
        "".join(chr(ord(c) + 0xFEE0) for c in value),  # fullwidth
    ]
    prints = {fingerprint(v, user_dir=tmp_path) for v in same}
    assert len(prints) == 1
    block = "-----BEGIN KEY-----\nabc\n-----END KEY-----"
    assert fingerprint(block, user_dir=tmp_path) == fingerprint(
        block.replace("\n", "\r\n"), user_dir=tmp_path
    )
    assert fingerprint(value.lower(), user_dir=tmp_path) not in prints


@pytest.mark.parametrize("value", ["", "   ", "\u200b\n"])
def test_an_empty_value_has_no_fingerprint(tmp_path, value):
    with pytest.raises(FingerprintError):
        fingerprint(value, user_dir=tmp_path)


@pytest.mark.skipif(os.name != "posix", reason="POSIX modes")
def test_a_salt_others_can_read_is_refused(tmp_path):
    fingerprint(token(), user_dir=tmp_path)
    salt_file = tmp_path / "fingerprint-salt"
    salt_file.chmod(0o644)
    with pytest.raises(FingerprintError, match="owner only"):
        fingerprint(token(), user_dir=tmp_path)


def test_a_linked_or_garbled_salt_is_refused(tmp_path):
    other = tmp_path / "known"
    other.write_text("0" * 64 + "\n")
    other.chmod(0o600)
    user_dir = tmp_path / "u"
    user_dir.mkdir()
    (user_dir / "fingerprint-salt").symlink_to(other)
    with pytest.raises(FingerprintError, match="not a link"):
        fingerprint(token(), user_dir=user_dir)
    (user_dir / "fingerprint-salt").unlink()
    (user_dir / "fingerprint-salt").write_text("not a salt")
    (user_dir / "fingerprint-salt").chmod(0o600)
    with pytest.raises(FingerprintError, match="does not hold a salt"):
        fingerprint(token(), user_dir=user_dir)


def test_concurrent_first_use_keeps_one_salt(tmp_path, monkeypatch):
    # Another process wins the race between our check and our link: its salt stays.
    value = token()
    real_create = fp._create_salt

    def racing(user_dir):
        other = tmp_path / "other"
        real_create(other)
        user_dir.mkdir(parents=True, exist_ok=True)
        os.link(other / "fingerprint-salt", user_dir / "fingerprint-salt")
        real_create(user_dir)

    monkeypatch.setattr(fp, "_create_salt", racing)
    first = fingerprint(value, user_dir=tmp_path / "u")
    monkeypatch.undo()
    assert first == fingerprint(value, user_dir=tmp_path / "other")
    assert sorted(p.name for p in (tmp_path / "u").iterdir()) == ["fingerprint-salt"]


def test_read_value_from_a_pipe_drops_one_line_break():
    assert read_value(io.StringIO("s3cr3t\n")) == "s3cr3t"
    assert read_value(io.StringIO("s3cr3t\r\n")) == "s3cr3t"
    assert read_value(io.StringIO("a\nb\n")) == "a\nb"
    with pytest.raises(FingerprintError):
        read_value(io.StringIO("\n"))


def test_read_value_from_a_terminal_does_not_echo(monkeypatch, capsys):
    class Terminal(io.StringIO):
        def isatty(self):
            return True

    asked = []

    def getpass(prompt):
        asked.append(prompt)
        return "typed-value"

    import getpass as module

    monkeypatch.setattr(module, "getpass", getpass)
    assert read_value(Terminal("ignored")) == "typed-value"
    assert asked and "not shown" in asked[0]
    out, err = capsys.readouterr()
    assert "typed-value" not in out + err


def test_errors_never_carry_the_value(tmp_path):
    value = token()
    with pytest.raises(FingerprintError) as error:
        read_value(io.StringIO(value * 30_000))
    assert value not in str(error.value)


# --- The allowlist in the effective config -------------------------------------------------


def test_allowlisted_values_match_in_constant_time_for_permitted_classes(layers, monkeypatch):
    value, other = token(), token()
    layers.spec("user", {"fingerprints": [fingerprint(value, user_dir=layers.user_dir)]})
    config = layers.load()
    assert config.allowlist_size == 1 and not config.issues
    assert config.is_allowlisted(value, "secret")
    assert config.is_allowlisted(f" {value}\u200b", "pii")
    assert not config.is_allowlisted(other, "secret")
    for cls in ("invisible", "scan_error", "over_cap", "coverage_partial", "sensitive_path"):
        assert not config.is_allowlisted(value, cls)
    compared = []
    real = hmac.compare_digest

    def counting(a, b):
        compared.append((a, b))
        return real(a, b)

    monkeypatch.setattr(hmac, "compare_digest", counting)
    layers.spec(
        "user",
        {"fingerprints": [fingerprint(v, user_dir=layers.user_dir) for v in (value, other, "x")]},
    )
    config = layers.load()
    compared.clear()
    assert config.is_allowlisted(value, "secret")
    assert len(compared) == 3  # every entry, even after the match


def test_the_managed_config_chooses_which_classes_may_be_allowlisted(layers):
    value = token()
    layers.spec("user", {"fingerprints": [fingerprint(value, user_dir=layers.user_dir)]})
    layers.write("managed", "[managed]\nallowlist_classes = ['pii']\n")
    config = layers.load()
    assert not config.is_allowlisted(value, "secret")
    assert config.is_allowlisted(value, "pii")
    layers.write("managed", "[managed]\nallowlist_classes = []\n")
    assert not layers.load().is_allowlisted(value, "pii")


def test_a_managed_lock_ignores_user_and_project_fingerprints(layers):
    mine, theirs = token(), token()
    layers.spec("user", {"fingerprints": [fingerprint(mine, user_dir=layers.user_dir)]})
    layers.spec(
        "managed",
        {"fingerprints": [fingerprint(theirs, user_dir=layers.user_dir)], "lock": ["allowlist"]},
    )
    config = layers.load()
    assert config.is_allowlisted(theirs, "secret") and not config.is_allowlisted(mine, "secret")


def test_without_a_usable_salt_the_allowlist_is_off_and_says_why(layers):
    layers.spec("user", {"fingerprints": ["gt1:" + "a" * 64]})
    config = layers.load()
    assert config.allowlist_size == 0 and not config.failed_closed
    assert "no fingerprint salt" in config.issues[0]
    assert not list(layers.user_dir.glob("fingerprint-salt"))  # loading never makes one
    if os.name == "posix":
        fingerprint("x", user_dir=layers.user_dir)
        (layers.user_dir / "fingerprint-salt").chmod(0o640)
        config = layers.load()
        assert config.allowlist_size == 0 and "owner only" in config.issues[0]


def test_a_repository_cannot_ship_a_fingerprint_that_matches_here(layers, tmp_path):
    value = token()
    elsewhere = fingerprint(value, user_dir=tmp_path / "attacker")
    fingerprint("make a salt", user_dir=layers.user_dir)
    layers.spec("project", {"fingerprints": [elsewhere]})
    assert not layers.load().is_allowlisted(value, "secret")


# --- The salt is never written through a link (common rule, 2 Dec) ---------------------------


def listing(path):
    return sorted(
        (p.relative_to(path).as_posix(), p.read_bytes() if p.is_file() else b"")
        for p in path.rglob("*")
    )


@pytest.fixture(params=["descriptors", "names"])
def salt_branch(request, monkeypatch):
    """Both ways the salt directory is opened: through directory descriptors (macOS,
    Linux), and by checking each name before using it, as on Windows, which has none."""
    if request.param == "names":
        monkeypatch.setattr(fp.os, "supports_dir_fd", set())
    elif os.mkdir not in os.supports_dir_fd:
        pytest.skip("no directory descriptors on this platform")
    return request.param


@pytest.fixture
def victim(tmp_path):
    """A directory standing for one GuardTrellis must never write into: others can write it.
    (A user's own private directory is followed, as dotfile managers link ~/.config.)"""
    directory = tmp_path / "victim"
    directory.mkdir()
    directory.chmod(0o777)
    (directory / "keep.txt").write_text("keep")
    return directory


@pytest.mark.usefixtures("salt_branch")
def test_a_symlinked_salt_directory_is_refused(tmp_path, victim):
    before = listing(victim)
    linked = tmp_path / "cfg"
    linked.symlink_to(victim, target_is_directory=True)
    with pytest.raises(FingerprintError, match="link"):
        fingerprint(token(), user_dir=linked)
    assert listing(victim) == before


@pytest.mark.usefixtures("salt_branch")
def test_a_symlinked_parent_of_the_salt_directory_is_refused(tmp_path, victim):
    before = listing(victim)
    dotconfig = tmp_path / "home" / ".config"
    dotconfig.parent.mkdir()
    dotconfig.symlink_to(victim, target_is_directory=True)
    with pytest.raises(FingerprintError, match="link"):
        fingerprint(token(), user_dir=dotconfig / "guardtrellis")
    assert listing(victim) == before


def test_a_junction_is_a_link_where_names_are_checked(tmp_path, victim, monkeypatch):
    """Windows: os.path.islink does not report a directory junction, which any user can
    make; its reparse tag shows it stands for another name. On Windows a real junction is
    made; elsewhere a link plays one (os.path.islink on Windows does not go through
    os.lstat, so the stand-in works only off Windows)."""
    monkeypatch.setattr(fp.os, "supports_dir_fd", set())
    before = listing(victim)
    junction = tmp_path / "home" / ".config"
    junction.parent.mkdir()
    if sys.platform == "win32":
        import _winapi  # type: ignore[import-not-found,unused-ignore]

        _winapi.CreateJunction(str(victim), str(junction))  # type: ignore[attr-defined,unused-ignore]
        assert not os.path.islink(junction)
        with pytest.raises(FingerprintError, match="link"):
            fingerprint(token(), user_dir=junction / "guardtrellis")
        assert listing(victim) == before
        return
    junction.symlink_to(victim, target_is_directory=True)
    real_lstat = os.lstat

    class Junction:
        """What os.lstat says of a junction on Windows: a directory, with a reparse tag."""

        st_reparse_tag = 0xA0000003  # IO_REPARSE_TAG_MOUNT_POINT

        def __init__(self, info: os.stat_result):
            self.info = info

        def __getattr__(self, name: str) -> object:
            return getattr(self.info, name)

        @property
        def st_mode(self) -> int:
            return stat.S_IFDIR | 0o777

    def lstat(path, *args, **kwargs):
        info = real_lstat(path, *args, **kwargs)
        return Junction(info) if Path(path) == junction else info

    monkeypatch.setattr(fp.os, "lstat", lstat)
    assert not os.path.islink(junction)
    with pytest.raises(FingerprintError, match="link"):
        fingerprint(token(), user_dir=junction / "guardtrellis")
    assert listing(victim) == before


@pytest.mark.usefixtures("salt_branch")
@pytest.mark.parametrize("dangling", [False, True])
def test_a_planted_salt_link_is_never_written_through(tmp_path, dangling):
    user_dir = tmp_path / "u"
    user_dir.mkdir(mode=0o700)
    target = tmp_path / ("missing.txt" if dangling else "existing.txt")
    if not dangling:
        target.write_text("keep")
    (user_dir / "fingerprint-salt").symlink_to(target)
    with pytest.raises(FingerprintError):
        fingerprint(token(), user_dir=user_dir)
    assert target.exists() is not dangling
    if not dangling:
        assert target.read_text() == "keep"
    assert [p.name for p in user_dir.iterdir()] == ["fingerprint-salt"]


@pytest.mark.skipif(os.name != "posix", reason="POSIX ownership")
def test_a_salt_directory_another_user_owns_is_refused(tmp_path, monkeypatch):
    user_dir = tmp_path / "someone-elses"
    user_dir.mkdir(mode=0o755)
    # Run as another user rather than chown, which only root may (CI runs as a user).
    other = os.getuid() + 1
    monkeypatch.setattr(fp.os, "getuid", lambda: other)
    with pytest.raises(FingerprintError, match="belong to the current user"):
        fingerprint(token(), user_dir=user_dir)
    assert list(user_dir.iterdir()) == []


@pytest.mark.usefixtures("salt_branch")
def test_missing_salt_directories_are_created_owner_only(tmp_path):
    user_dir = tmp_path / "home" / ".config" / "guardtrellis"
    fingerprint(token(), user_dir=user_dir)
    assert sorted(p.name for p in user_dir.iterdir()) == ["fingerprint-salt"]
    if os.name == "posix":
        assert stat.S_IMODE(user_dir.stat().st_mode) == 0o700
        assert stat.S_IMODE(user_dir.parent.stat().st_mode) == 0o700


@pytest.mark.usefixtures("salt_branch")
def test_creating_the_salt_never_writes_through_a_planted_link(tmp_path):
    # Planted between our check and our write: the new salt is not written through it.
    user_dir = tmp_path / "u"
    user_dir.mkdir(mode=0o700)
    target = tmp_path / "victim-created.txt"
    (user_dir / "fingerprint-salt").symlink_to(target)
    fp._create_salt(user_dir)
    assert not target.exists()
    assert (user_dir / "fingerprint-salt").is_symlink()
    assert [p.name for p in user_dir.iterdir()] == ["fingerprint-salt"]


# --- Review 2: the salt race and symlinked config directories ----------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX modes")
@pytest.mark.parametrize("mode", [0o777, 0o770, 0o707])
def test_a_salt_directory_others_can_write_is_refused(tmp_path, mode):
    user_dir = tmp_path / "open"
    user_dir.mkdir()
    user_dir.chmod(mode)
    with pytest.raises(FingerprintError, match="other users can write"):
        fingerprint(token(), user_dir=user_dir)
    assert list(user_dir.iterdir()) == []


@pytest.mark.parametrize(
    "when",
    [
        pytest.param(
            "while open",
            marks=pytest.mark.skipif(
                sys.platform == "win32", reason="Windows cannot delete a file that is open"
            ),
        ),
        "once closed",
    ],
)
def test_a_temporary_salt_swapped_for_a_link_is_never_used(tmp_path, monkeypatch, when):
    # Between writing the new salt and linking it into place, someone swaps the temporary
    # file for a link to a file whose content they know.
    user_dir = tmp_path / "u"
    known = tmp_path / "known-salt"
    known.write_text("0" * 64 + "\n")
    known.chmod(0o600)
    real_fsync, real_link = os.fsync, fp._link
    swapped = []

    def swap():
        for entry in user_dir.iterdir():
            if entry.name.startswith(".fingerprint-salt.") and not swapped:
                entry.unlink()
                entry.symlink_to(known)
                swapped.append(entry)

    def swap_after_fsync(descriptor):
        real_fsync(descriptor)
        swap()

    def swap_before_link(*args):
        swap()
        real_link(*args)

    if when == "while open":
        monkeypatch.setattr(fp.os, "fsync", swap_after_fsync)
    else:
        monkeypatch.setattr(fp, "_link", swap_before_link)
    with pytest.raises(FingerprintError, match="could not be created safely"):
        fingerprint(token(), user_dir=user_dir)
    monkeypatch.undo()
    assert swapped
    assert known.stat().st_nlink == 1 and known.read_text() == "0" * 64 + "\n"
    assert not os.path.lexists(user_dir / "fingerprint-salt")


def test_link_rules_for_config_directories():
    from guardtrellis.config.fingerprints import _link_acceptable

    class Info:
        def __init__(self, uid, mode):
            self.st_uid, self.st_mode = uid, mode

    link, private = Info(1000, 0o120777), Info(1000, 0o040700)
    assert _link_acceptable(link, private, 1000)
    assert not _link_acceptable(Info(1001, 0o120777), private, 1000)  # someone else's link
    assert not _link_acceptable(link, Info(1001, 0o040700), 1000)  # into their directory
    assert not _link_acceptable(link, Info(1000, 0o040770), 1000)  # others can write it
    assert not _link_acceptable(link, Info(1000, 0o100600), 1000)  # not a directory
    # Root owns the system's files, so for root no link can show it is root's own.
    assert not _link_acceptable(Info(0, 0o120777), Info(0, 0o040700), 0)


def test_a_symlinked_config_directory_the_user_owns_is_followed(tmp_path, monkeypatch):
    # Dotfile managers link ~/.config into a repository of the user's own.
    dotfiles = tmp_path / "dotfiles" / "config"
    dotfiles.mkdir(parents=True)
    dotfiles.chmod(0o700)
    home = tmp_path / "home"
    home.mkdir()
    (home / ".config").symlink_to(dotfiles, target_is_directory=True)
    user_dir = home / ".config" / "guardtrellis"
    if not hasattr(os, "getuid"):
        # Windows has no directory descriptors to follow a link safely: never followed.
        with pytest.raises(FingerprintError, match="link"):
            fingerprint(token(), user_dir=user_dir)
        assert list(dotfiles.iterdir()) == []
        return
    if os.getuid() == 0:
        with pytest.raises(FingerprintError, match="link"):
            fingerprint(token(), user_dir=user_dir)
        assert list(dotfiles.iterdir()) == []
    monkeypatch.setattr(fp, "_link_acceptable", lambda link, target, uid: True)
    value = token()
    first = fingerprint(value, user_dir=user_dir)
    assert (dotfiles / "guardtrellis" / "fingerprint-salt").is_file()
    assert fingerprint(value, user_dir=user_dir) == first
