"""Sandboxes with a controlled PATH and fake tools, for the delivery tests (WS1.5)."""

from __future__ import annotations

import os
import shutil
from dataclasses import dataclass, field
from pathlib import Path

import pytest

# Tools install.sh may call. Missing optional ones (shasum on Linux, sha256sum on macOS) are
# simply not linked. sysctl is linked only for real-platform runs on macOS, so faked Darwin
# platforms never see the host's answer.
SYSTEM_TOOLS = [
    "awk", "cat", "chmod", "cp", "date", "dirname", "find", "grep", "gzip", "id", "ln", "ls",
    "mkdir", "mktemp", "mv", "openssl", "readlink", "rm", "rmdir", "sed", "sha256sum",
    "shasum", "tar", "tr",
]  # fmt: skip


SYSTEM_DIRS = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"]


def require_tools() -> bool:
    """In CI, a missing optional tool (shellcheck, pwsh, ruby) fails instead of skipping."""
    return os.environ.get("GT_REQUIRE_TOOLS") == "1"


def tool_or_skip(name: str, reason: str) -> str:
    path = shutil.which(name)
    if path is None:
        if require_tools():
            pytest.fail(f"GT_REQUIRE_TOOLS=1 but {name} is not installed ({reason})")
        pytest.skip(f"{name} is not installed: {reason}")
    return path


def write_executable(path: Path, text: str) -> Path:
    """Create a new executable file. Never replaces, follows or chmods anything else.

    O_CREAT|O_EXCL fails on any existing entry, a symlink included, so this can only ever
    write a file it has just created; the mode is set on that file's own descriptor.
    """
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o755)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
        if hasattr(os, "fchmod"):
            os.fchmod(handle.fileno(), 0o755)
        handle.write(text)
    return path


FAKE_LOGGER = """#!/bin/sh
# Fake {name}: records its arguments, one per line, then exits with $FAKE_{upper}_EXIT.
{{
  echo '--- {name}'
  for arg in "$@"; do printf '%s\\n' "$arg"; done
}} >>"$FAKE_LOG_DIR/{name}.log"
exit "${{FAKE_{upper}_EXIT:-0}}"
"""

FAKE_UNAME = """#!/bin/sh
case "$1" in
  -s) printf '%s\\n' "$FAKE_UNAME_S" ;;
  -m) printf '%s\\n' "$FAKE_UNAME_M" ;;
  *) printf '%s\\n' "$FAKE_UNAME_S" ;;
esac
"""

FAKE_LDD = """#!/bin/sh
printf '%s\\n' "${FAKE_LDD_OUTPUT:-ldd (GNU libc) 2.39}"
"""

FAKE_CURL = """#!/bin/sh
# Fake curl: serves files from $FAKE_CURL_ROOT by URL basename and logs every call.
out=''
url=''
{
  echo '--- curl'
  for arg in "$@"; do printf '%s\\n' "$arg"; done
} >>"$FAKE_LOG_DIR/curl.log"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --output) out=$2; shift 2 ;;
    --proto|--retry) shift 2 ;;
    -*) shift ;;
    *) url=$1; shift ;;
  esac
done
name=${url##*/}
[ -f "$FAKE_CURL_ROOT/$name" ] || exit 22
cp "$FAKE_CURL_ROOT/$name" "$out"
"""


@dataclass
class Sandbox:
    root: Path
    bin: Path
    home: Path
    tmp: Path
    logs: Path
    env: dict[str, str] = field(default_factory=dict)

    def link(self, name: str, required: bool = False) -> None:
        # System directories first: a developer's PATH may hold wrappers that expect the
        # real tool further down a PATH the sandbox does not have.
        found = shutil.which(name, path=os.pathsep.join(SYSTEM_DIRS)) or shutil.which(name)
        if found is None:
            if required:
                raise RuntimeError(f"{name} is needed by the delivery tests")
            return
        target = self.bin / name
        if os.path.lexists(target):
            raise RuntimeError(f"{name} is already in the sandbox; link or fake a tool once")
        target.symlink_to(found)

    def fake(self, name: str, text: str | None = None) -> Path:
        """A fake tool in the sandbox's own bin. Refuses a name that is already there, so
        a fake can never land on a link to a real tool."""
        if text is None:
            text = FAKE_LOGGER.format(name=name, upper=name.upper())
        target = self.bin / name
        if os.path.lexists(target):
            raise RuntimeError(f"{name} is already in the sandbox; link or fake a tool once")
        return write_executable(target, text)

    def fake_uname(self, system: str, machine: str) -> None:
        self.fake("uname", FAKE_UNAME)
        self.env["FAKE_UNAME_S"] = system
        self.env["FAKE_UNAME_M"] = machine

    def calls(self, name: str) -> list[list[str]]:
        log = self.logs / f"{name}.log"
        if not log.exists():
            return []
        calls: list[list[str]] = []
        for line in log.read_text(encoding="utf-8").splitlines():
            if line == f"--- {name}":
                calls.append([])
            else:
                calls[-1].append(line)
        return calls

    def environ(self, **extra: str) -> dict[str, str]:
        env = {
            "PATH": str(self.bin),
            "HOME": str(self.home),
            "TMPDIR": str(self.tmp),
            "LC_ALL": "C",
            "FAKE_LOG_DIR": str(self.logs),
        }
        env.update(self.env)
        env.update(extra)
        return env
