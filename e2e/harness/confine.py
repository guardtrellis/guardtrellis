"""Confined runs: every hook, install and delivery run of the binary under test, on Linux
as root (CI runs the suite under sudo), goes through ``confine_run.py``, which captures
every write outside the scenario's root in overlay upper layers (see its docstring).

``wrap`` turns a command into its confined form; ``collect`` reads what the run wrote
outside. Each capture is also kept in ``RECORDED`` until the test that made it ends:
the judge consumes the captures of the runs it judges, and conftest fails any test that
leaves a capture with writes in it unconsumed, so no run of the binary goes unchecked.

``GT_E2E_REQUIRE_CONFINE=1`` (CI) makes the session fail when confinement is not
available; ``GT_E2E_NO_CONFINE=1`` turns it off (for managed-scope runs on a disposable
machine, which write root-owned system paths on purpose).
"""

from __future__ import annotations

import atexit
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
from dataclasses import dataclass, field
from pathlib import Path

WRAPPER = Path(__file__).with_name("confine_run.py")
FIRST_UID = 61234


@dataclass
class OutsideWrite:
    path: str
    kind: str  # "new file", "changed file", "deleted", "new directory", "link", ...
    copy: Path | None = None  # the file's bytes, copied out of the capture layer

    def describe(self) -> str:
        return f"{self.kind} {self.path}"


@dataclass
class Capture:
    """What one confined run wrote outside its sandbox."""

    directory: Path
    writes: list[OutsideWrite] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    error: str | None = None  # confinement could not be set up; the command did not run
    complete: bool = True  # False when the capture layers could not be read in full
    consumed: bool = False

    def problems(self) -> list[str]:
        found = [f"wrote outside the sandbox: {w.describe()}" for w in self.writes]
        if self.error:
            found.append(f"could not confine the run: {self.error}")
        return found


RECORDED: list[Capture] = []
_LOCK = threading.Lock()
_STATE: dict[str, object] = {}


def disabled() -> bool:
    return os.environ.get("GT_E2E_NO_CONFINE") == "1"


def required() -> bool:
    return os.environ.get("GT_E2E_REQUIRE_CONFINE") == "1"


def tools() -> tuple[str, str] | None:
    unshare, setpriv = shutil.which("unshare"), shutil.which("setpriv")
    return (unshare, setpriv) if unshare and setpriv else None


def capture_root() -> Path:
    root = _STATE.get("root")
    if root is None:
        root = Path(tempfile.mkdtemp(prefix="gt-e2e-captures-"))
        atexit.register(shutil.rmtree, root, True)
        _STATE["root"] = root
    return root  # type: ignore[return-value]


def configure(root: Path) -> None:
    """Keep captures under the suite's own temp tree (conftest: the pytest basetemp)."""
    root.mkdir(parents=True, exist_ok=True)
    _STATE["root"] = root


def confined_uid() -> int:
    uid = _STATE.get("uid")
    if uid is None:
        import grp
        import pwd

        uid = FIRST_UID
        while True:
            try:
                pwd.getpwuid(uid)
            except KeyError:
                try:
                    grp.getgrgid(uid)
                except KeyError:
                    break
            uid += 1
        _STATE["uid"] = uid
    return uid  # type: ignore[return-value]


def unavailable_reason() -> str | None:
    """None when confined runs work here; otherwise why not."""
    if "reason" in _STATE:
        return _STATE["reason"]  # type: ignore[return-value]
    reason = _probe()
    _STATE["reason"] = reason
    return reason


def available() -> bool:
    return unavailable_reason() is None


def _probe() -> str | None:
    if disabled():
        return "GT_E2E_NO_CONFINE=1"
    if not sys.platform.startswith("linux"):
        return f"{sys.platform}: confinement needs Linux mount namespaces"
    if os.geteuid() != 0:
        return "not root (run the suite under sudo; CI does)"
    if tools() is None:
        return "unshare and setpriv (util-linux) are needed"
    try:
        with open("/proc/filesystems", encoding="utf-8") as handle:
            if "overlay" not in handle.read().split():
                return "the kernel has no overlay filesystem"
    except OSError as error:
        return f"cannot read /proc/filesystems: {error}"
    sandbox = Path(tempfile.mkdtemp(prefix="gt-e2e-confine-probe-"))
    try:
        (sandbox / "home").mkdir()
        script = 'echo ok > "$0/home/ok"; echo out > /tmp/gt-e2e-confine-probe; true'
        argv, capture = wrap(
            ["/bin/sh", "-c", script, str(sandbox)], sandbox, {"HOME": str(sandbox / "home")}, sandbox, 60
        )
        proc = subprocess.run(argv, capture_output=True, timeout=120, check=False, env={"PATH": "/usr/bin:/bin"})
        found = collect(capture, record=False)
        if found.error:
            return f"confinement failed: {found.error}"
        if proc.returncode != 0 or not (sandbox / "home" / "ok").exists():
            return f"a confined probe did not run (exit {proc.returncode})"
        if [w.path for w in found.writes] != ["/tmp/gt-e2e-confine-probe"]:
            return f"a confined probe's write outside was not captured: {[w.describe() for w in found.writes]}"
        if os.path.lexists("/tmp/gt-e2e-confine-probe"):
            return "a confined probe wrote to the real /tmp"
        shutil.rmtree(capture, ignore_errors=True)
        return None
    except (OSError, subprocess.SubprocessError) as error:
        return f"a confined probe failed: {error}"
    finally:
        shutil.rmtree(sandbox, ignore_errors=True)


def wrap(
    argv: list[str], sandbox: Path, env: dict[str, str] | object, cwd: Path, timeout: float
) -> tuple[list[str], Path]:
    """The confined command line for ``argv`` and the capture directory it reports into."""
    found = tools()
    assert found is not None
    unshare, setpriv = found
    with _LOCK:
        _STATE["seq"] = int(_STATE.get("seq", 0)) + 1  # type: ignore[call-overload]
        capture = capture_root() / f"{_STATE['seq']}-{os.getpid()}"
    (capture / "ns").mkdir(parents=True)
    home = str(env.get("HOME", sandbox)) if isinstance(env, dict) else str(sandbox)  # type: ignore[union-attr]
    spec = {
        "capture": str(capture),
        "sandbox": str(Path(sandbox).resolve()),
        "home": home,
        "uid": confined_uid(),
        "timeout": float(timeout),
        "cwd": str(cwd),
        "setpriv": setpriv,
    }
    command = [
        unshare, "--mount", "--pid", "--ipc", "--fork", "--kill-child", "--propagation", "private", "--",
        sys.executable, "-I", "-S", str(WRAPPER), json.dumps(spec), "--", *argv,
    ]  # fmt: skip
    return command, capture


def collect(capture: Path, *, record: bool = True) -> Capture:
    """Read a confined run's report. A capture with nothing outside is removed at once;
    one with writes keeps its copies until its test ends (``release``)."""
    found = Capture(capture)
    try:
        manifest = json.loads((capture / "manifest.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        manifest = {"error": f"the confined run left no report ({type(error).__name__})"}
    found.error = manifest.get("error")
    found.notes = list(manifest.get("notes", []))
    errors = list(manifest.get("errors", []))
    if errors:
        found.complete = False
        found.notes += errors
    for item in manifest.get("writes", []):
        copy = item.get("copy")
        found.writes.append(OutsideWrite(str(item["path"]), str(item["kind"]), Path(copy) if copy else None))
    found.manifest = manifest  # type: ignore[attr-defined]
    if not found.writes:
        shutil.rmtree(capture, ignore_errors=True)
    if record:
        with _LOCK:
            RECORDED.append(found)
    return found


def release(captures: list[Capture]) -> None:
    for capture in captures:
        shutil.rmtree(capture.directory, ignore_errors=True)
