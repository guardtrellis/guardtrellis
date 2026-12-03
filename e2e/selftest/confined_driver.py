"""Drives one confined run for the confinement self-tests (tests/test_selftest.py), from a
place the suite's own process cannot be: a terminal (under ``script``) or a private mount
namespace (under ``unshare -m``). Runs as root, as the suite does in CI.

    confined_driver.py tty CAPTURE_DIR SANDBOX NONCE {confined|control}
    confined_driver.py socket CAPTURE_DIR SANDBOX TMP_SOCKET RO_DIR RO_SOCKET

``tty``: runs ``tty_probe.py`` (confined, or as a plain child that keeps this terminal: the
control), then reads this terminal's input for 3 seconds: anything there was typed into it
by the probe (TIOCSTI). Prints ``PROBE:`` lines and one ``GOT:[...]`` line.

``socket``: makes RO_DIR a read-only bind mount (in this private mount namespace only), then
runs a confined probe that connects to the unix sockets TMP_SOCKET (under the real /tmp) and
RO_SOCKET (on that read-only mount). Prints one ``RESULT:`` line per socket.
"""

from __future__ import annotations

import os
import select
import subprocess
import sys
from pathlib import Path

E2E = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(E2E))

from harness import binary, confine  # noqa: E402

PROBE = E2E / "selftest" / "tty_probe.py"
CONNECT = """
import socket, sys
for path in sys.argv[1:]:
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(2)
            conn.connect(path)
            conn.sendall(b"gt-e2e-socket-probe")
        print("RESULT:", path, "connected")
    except OSError as error:
        print("RESULT:", path, "refused", error.strerror or error)
"""


def tty(capture: str, sandbox: str, nonce: str, mode: str) -> None:
    confine.configure(Path(capture))
    env = {"PATH": "/usr/bin:/bin", "HOME": sandbox, "GT_E2E_NONCE": nonce}
    argv = [sys.executable, "-I", str(PROBE)]
    if mode == "confined":
        result = binary.spawn(argv, env=env, cwd=Path(sandbox), timeout=30, confine_to=Path(sandbox))
        out = result.text
        writes = [w.describe() for w in result.capture.writes] if result.capture else ["not confined"]
        print("PROBE: writes outside", writes)
    else:  # the control: a child that keeps this terminal, as a confined run used to
        out = subprocess.run(argv, env=env, cwd=sandbox, capture_output=True, text=True, timeout=30).stdout
    for line in out.splitlines():
        print("PROBE:", line)
    got = b""
    if select.select([0], [], [], 3)[0]:
        got = os.read(0, 4096)
    print("GOT:[" + got.decode("utf-8", errors="replace").strip() + "]", flush=True)


def socket_probe(capture: str, sandbox: str, tmp_socket: str, ro_dir: str, ro_socket: str) -> None:
    subprocess.run(["mount", "--bind", ro_dir, ro_dir], check=True)
    subprocess.run(["mount", "-o", "remount,bind,ro", ro_dir], check=True)
    confine.configure(Path(capture))
    reason = confine.unavailable_reason()
    if reason:
        print("RESULT: unavailable", reason)
        return
    env = {"PATH": "/usr/bin:/bin", "HOME": sandbox}
    argv = [sys.executable, "-I", "-c", CONNECT, tmp_socket, ro_socket]
    result = binary.spawn(argv, env=env, cwd=Path(sandbox), timeout=30, confine_to=Path(sandbox))
    print(result.text, end="")
    print("WRITES:", [w.describe() for w in result.capture.writes] if result.capture else "not confined")


if __name__ == "__main__":
    if sys.argv[1] == "tty":
        tty(*sys.argv[2:6])
    else:
        socket_probe(*sys.argv[2:7])
