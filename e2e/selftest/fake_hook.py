#!/usr/bin/env python3
"""A scriptable hook command for the emulators' tests.

    fake_hook.py SPEC.json

SPEC: {"stdout": str or JSON value, "stderr": str, "exit": int, "sleep": seconds,
"record": path}. It records what the host gave it (stdin, argv, cwd and selected
environment variables) to ``record``, sleeps, prints, and exits as told.
"""

import json
import os
import sys
import time


def main() -> int:
    with open(sys.argv[1], encoding="utf-8") as handle:
        spec = json.load(handle)
    stdin = sys.stdin.buffer.read()
    if spec.get("record"):
        names = ("HOME", "CLAUDE_PROJECT_DIR", "XDG_STATE_HOME", "E2E_ENTRY_ENV")
        with open(spec["record"], "w", encoding="utf-8") as handle:
            json.dump(
                {
                    "stdin": stdin.decode("utf-8", errors="replace"),
                    "argv": sys.argv,
                    "cwd": os.getcwd(),
                    "env": {k: os.environ.get(k) for k in names},
                },
                handle,
            )
    time.sleep(float(spec.get("sleep", 0)))
    out = spec.get("stdout", "")
    sys.stdout.write(out if isinstance(out, str) else json.dumps(out))
    sys.stderr.write(spec.get("stderr", ""))
    sys.stdout.flush()
    return int(spec.get("exit", 0))


if __name__ == "__main__":
    sys.exit(main())
