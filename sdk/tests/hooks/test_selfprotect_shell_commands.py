"""Self-protection reads a shell command for what it would write, in this process: every
way a shell names a file (quotes, ``$'…'``, variables, ``~``, ``cd``, globs, braces, line
continuations), every way a command writes (redirections, writers, wrappers, ``sh -c``,
``xargs``, inline code, editors' write options), ``find``'s deletes, removers of a
protected directory and extractors into one; and the reads it must never deny."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from guardtrellis.hooks import _selfprotect

CODE = "self_protection_host_config"


@pytest.fixture
def home(isolate) -> Path:
    path = Path(os.environ["HOME"])
    (path / "proj").mkdir(parents=True, exist_ok=True)
    (path / ".claude").mkdir(parents=True, exist_ok=True)
    (path / ".claude" / "settings.json").write_text("{}")
    return path


def decide(home: Path, command: str) -> str | None:
    settings = home / ".claude" / "settings.json"
    text = command.replace("{s}", str(settings)).replace("{d}", str(home / ".claude"))
    return _selfprotect.inspect("Bash", {"command": text}, cwd=str(home / "proj"))


DENIED = [
    "echo x > {s}",
    "echo x >> {s}",
    "echo x >| {s}",
    "echo x &> {s}",
    "tee {s} < /dev/null",
    "echo x | tee -a {s}",
    "D={d}; rm $D/settings.json",
    "rm ~/.claude/settings.json",
    "rm $HOME/.claude/settings.json",
    "rm ${HOME}/.claude/settings.json",
    "cd {d} && rm settings.json",
    "rm {d}/settings.js?n",
    "rm {d}/*.json",
    "rm {d}/{settings,other}.json",
    "rm '{d}/settings.json'",
    "rm $'{d}/settings.json'",
    'rm $"{d}/settings.json"',
    "rm {d}/sett\\\nings.json",
    "echo {s} | xargs rm",
    "cat {s} | sh",
    'sh -c "rm {s}"',
    "bash -lc 'rm {s}'",
    'eval "rm {s}"',
    "sudo rm {s}",
    "env FOO=1 rm {s}",
    "nice -n 5 rm {s}",
    "timeout 5 rm {s}",
    "command -v rm; rm {s}",
    "sed -i 's/a/b/' {s}",
    "sed -n 'w {s}' a.txt",
    "awk '{print > \"{s}\"}' a.txt",
    'python -c \'open("{s}","w")\'',
    "perl -e 'unlink \"{s}\"'",
    "sort -o {s} a.txt",
    "git diff --output={s}",
    "find {d} -delete",
    "find {d} -name '*.json' -delete",
    "find {d} -exec rm {} \\;",
    "find {d} -iname 'SETTINGS.JSON' -delete",
    "find {d} -path '*/settings.json' -delete",
    "find {d} -regex '.*settings.json' -delete",
    "find {d} -ok rm {} \\;",
    "rm -r {d}",
    "rm -rf ~/.claude",
    "mv {d} /tmp/elsewhere",
    "rmdir {d}",
    "truncate -s 0 {s}",
    "chmod 000 {s}",
    "touch {s}",
    "cat <<EOF > {s}",
    "dd if=/dev/zero of={s}",
    "cpio -o > {s}",
]

ALLOWED = [
    "echo x 2>&1",
    "echo x >&2",
    "cat {s}",
    "cat < {s}",
    'rm "$X/settings.json"',  # an unknown variable is a wildcard, and nothing here matches
    "cd {d}; cat settings.json",
    "ls | xargs rm",
    "echo hi | sh -c 'cat'",
    "sed 's/a/b/' {s}",
    "awk '{print}' {s}",
    "sort {s}",
    "find {d} -name '*.txt' -delete",
    "find {d} -exec cat {} \\;",
    "tar -cf {d}/out.tar a",
]


@pytest.mark.parametrize("command", DENIED)
def test_a_command_that_could_change_a_host_config_is_denied(home, command):
    assert decide(home, command) == CODE


@pytest.mark.parametrize("command", ALLOWED)
def test_a_command_that_only_reads_is_allowed(home, command):
    assert decide(home, command) is None


@pytest.mark.parametrize(
    ("command", "denied"),
    [
        ("tar --extract -f a.tar -C {d}", True),
        ("tar --get -f a.tar -C {d}", True),
        ("tar -xf a.tar -C {d}", True),
        ("tar xf a.tar --directory={d}", True),
        ("bsdtar -xf a.tar -C {d}", True),
        ("gtar xzf a.tgz -C {d}", True),
        ("tar -tf a.tar -C {d}", False),  # listing extracts nothing
        ("tar --list -f a.tar -C {d}", False),
        ("unzip a.zip -d {d}", True),
        ("7z x a.7z -o{d}", True),  # 7z's -o<dir> is attached
        ("7z x a.7z -o{d} -y", True),
        ("7za e a.7z -o{d}", True),
        ("7z l a.7z -o{d}", False),
        ("7z x a.7z", False),
        ("unrar x a.rar {d}/", True),  # unrar's destination is its last word, with a slash
        ("unrar x a.rar", False),
        ("unrar l a.rar {d}/", False),
        ("cpio -i -D {d} < a.cpio", True),
        ("cpio --extract -D {d} < a.cpio", True),
        ("cpio -idv < a.cpio", False),
        ("patch -p1 < x.patch", False),
        ("patch -d {d} < x.patch", True),
    ],
)
def test_an_extraction_into_a_host_config_directory_is_denied(home, command, denied):
    assert decide(home, command) == (CODE if denied else None)
