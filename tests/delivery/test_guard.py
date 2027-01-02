"""The session guard (_guard.py) catches writes outside the tests' temp dirs (WS1.5).

The proof runs an inner pytest session on a copy of the guard in this test's temp dir. The
inner session watches a fake system directory (GT_GUARD_EXTRA), also in the temp dir, and
plants the exact write that once overwrote /usr/sbin/sysctl: a fake tool written through a
symlink to a "system" tool. No real system path is ever written.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import _guard
import pytest
from _release import ON_WINDOWS

HERE = Path(__file__).resolve().parent

PLANT = """
from pathlib import Path


def test_plant(tmp_path):
    link = tmp_path / "sysctl"
    link.symlink_to({tool!r})
    if {write!r}:
        with open(link, "w") as handle:  # writes through the link, as the old helper did
            handle.write("#!/bin/sh\\necho 1\\n")
"""


def _inner_session(tmp_path: Path, write: bool) -> tuple[subprocess.CompletedProcess[str], Path]:
    system = tmp_path / "fake-system"
    (system / "sbin").mkdir(parents=True)
    tool = system / "sbin" / "sysctl"
    tool.write_text("#!/bin/sh\necho real\n")
    inner = tmp_path / "inner"
    inner.mkdir()
    shutil.copyfile(HERE / "_guard.py", inner / "_guard.py")
    (inner / "conftest.py").write_text(
        "from _guard import isolated_environment, system_guard  # noqa: F401\n"
    )
    (inner / "test_plant.py").write_text(PLANT.format(tool=str(tool), write=write))
    env = dict(os.environ, GT_GUARD_EXTRA=str(system))
    command = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", str(inner)]
    result = subprocess.run(
        command, cwd=inner, env=env, capture_output=True, text=True, timeout=300
    )
    return result, tool


@pytest.mark.skipif(ON_WINDOWS, reason="symlinks need extra rights on Windows")
def test_guard_fails_a_session_that_writes_through_a_link(tmp_path: Path) -> None:
    result, tool = _inner_session(tmp_path, write=True)
    assert result.returncode != 0, result.stdout
    assert "the delivery tests changed paths outside their temp dirs" in result.stdout
    assert f"{tool}: file -> file" in result.stdout
    assert tool.read_text() == "#!/bin/sh\necho 1\n"  # the planted write did happen


@pytest.mark.skipif(ON_WINDOWS, reason="symlinks need extra rights on Windows")
def test_guard_passes_a_session_that_only_reads(tmp_path: Path) -> None:
    result, tool = _inner_session(tmp_path, write=False)
    assert result.returncode == 0, result.stdout + result.stderr
    assert tool.read_text() == "#!/bin/sh\necho real\n"


def test_snapshot_sees_content_mode_link_and_new_entries(tmp_path: Path) -> None:
    file = tmp_path / "f"
    file.write_text("a")
    link = tmp_path / "l"
    if not ON_WINDOWS:
        link.symlink_to(file)
    watched = [tmp_path, file, link]
    before = _guard.snapshot(watched)
    assert _guard.changes(before, _guard.snapshot(watched)) == []
    file.write_text("b")
    assert _guard.changes(before, _guard.snapshot(watched)) == [f"{file}: file -> file"]
    file.write_text("a")
    os.utime(file, ns=(before[str(file)][4], before[str(file)][4]))  # type: ignore[arg-type]
    if not ON_WINDOWS:
        # With umask 077 the file already has mode 0600. Toggle one bit in the actual mode.
        mode = stat.S_IMODE(file.stat().st_mode)
        file.chmod(mode ^ stat.S_IWUSR)
        assert f"{file}: file -> file" in _guard.changes(before, _guard.snapshot(watched))
        file.chmod(mode)
        link.unlink()
        link.symlink_to(tmp_path)
        assert f"{link}: link -> link" in _guard.changes(before, _guard.snapshot(watched))
    (tmp_path / "new").write_text("x")
    assert f"{tmp_path}: dir -> dir" in _guard.changes(before, _guard.snapshot(watched))
