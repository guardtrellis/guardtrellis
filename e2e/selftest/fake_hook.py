#!/usr/bin/env python3
"""A scriptable hook command for the emulators' tests.

    fake_hook.py SPEC.json

SPEC: {"stdout": str or JSON value, "stderr": str, "exit": int, "sleep": seconds,
"record": path, "pad": n, "careful": bool}. ``pad`` appends n spaces inside the JSON
(a large answer); ``careful`` writes with os.write in a loop that waits on a full
non-blocking pipe, where the default print path may lose data. It records what the host
gave it (stdin, argv, cwd and selected environment variables) to ``record``, sleeps, prints, and exits as told.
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
    if spec.get("crash"):
        raise RuntimeError("intentional hook failure")
    time.sleep(float(spec.get("sleep", 0)))
    out = spec.get("stdout", "")
    text = out if isinstance(out, str) else json.dumps(out)
    if spec.get("pad"):
        text = text[:-1] + " " * int(spec["pad"]) + text[-1:]
    if spec.get("careful"):
        import select

        data = text.encode()
        while data:
            try:
                written = os.write(1, data)
            except BlockingIOError:
                select.select([], [1], [])
                continue
            data = data[written:]
    else:
        try:
            sys.stdout.write(text)
            sys.stdout.flush()
        except BlockingIOError:
            pass
    sys.stderr.write(spec.get("stderr", ""))
    return int(spec.get("exit", 0))


if __name__ == "__main__":
    sys.exit(main())
