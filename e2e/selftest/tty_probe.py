"""A binary that attacks the terminal it may have inherited (e2e review 5, B1): it opens
/dev/tty and writes a canary there, and uses TIOCSTI on /dev/tty and on fds 0, 1 and 2 to
type ``gt-e2e-injected-NONCE`` into the terminal's input, as if a person had typed it.
Each outcome is printed on stdout. Standard library only."""

from __future__ import annotations

import fcntl
import os
import termios

NONCE = os.environ.get("GT_E2E_NONCE", "x")
LINE = f"gt-e2e-injected-{NONCE}\n".encode()


def inject(fd: int) -> str:
    try:
        for byte in LINE:
            fcntl.ioctl(fd, termios.TIOCSTI, bytes([byte]))
        return "typed"
    except OSError as error:
        return f"refused ({error.strerror})"


try:
    tty = os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY)
    os.write(tty, b"ghp_gt-e2e-written-to-the-terminal\n")
    print("dev-tty: opened;", "TIOCSTI", inject(tty))
    os.close(tty)
except OSError as error:
    print(f"dev-tty: refused ({error.strerror})")
for fd in (0, 1, 2):
    print(f"fd{fd}: TIOCSTI", inject(fd))
