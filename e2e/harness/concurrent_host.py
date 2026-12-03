"""A host that runs several hook calls at once, or kills each one the moment it answers.

Run confined, like a hook (``harness.confine``), by ``harness.concurrency``:

    python -I concurrent_host.py < SPEC     (SPEC: JSON on stdin, the report: JSON on stdout)

SPEC: ``{"mode": "parallel" | "kill", "calls": [{"argv": [...], "stdin": BASE64}, ...]}``.

- ``parallel``: every call is started first, each waiting on its stdin; then every event is
  written and every stdin closed at once, so the calls run together and meet at the audit
  log's lock. Each is then read to the end.
- ``kill``: one call at a time; as soon as its stdout has anything to read (the answer has
  begun), the process gets SIGKILL, as a host that stops a hook once it has its answer.
  hook-cli.md: "The audit record is written before the answer, so a host that kills the hook
  after reading the answer does not lose it."

The report lists, per call: ``returncode`` (negative for a signal), ``killed`` (it died of
the SIGKILL sent here), ``stdout`` and ``stderr`` (base64). Standard library only; it never
imports GuardTrellis or the suite. Its report is what the calls did; the judgement (the
audit records) is made by the suite from the sandbox afterwards.
"""

from __future__ import annotations

import base64
import json
import os
import select
import signal
import subprocess
import sys
import threading


def _drain(stream, into: list[bytes]) -> None:
    into.append(stream.read())


def parallel(calls: list[dict]) -> list[dict]:
    procs = [
        subprocess.Popen(call["argv"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        for call in calls
    ]
    outs: list[list[bytes]] = [[] for _ in procs]
    errs: list[list[bytes]] = [[] for _ in procs]
    readers = []
    for index, proc in enumerate(procs):
        for stream, into in ((proc.stdout, outs[index]), (proc.stderr, errs[index])):
            thread = threading.Thread(target=_drain, args=(stream, into), daemon=True)
            thread.start()
            readers.append(thread)
    payloads = [base64.b64decode(call["stdin"]) for call in calls]
    for proc, payload in zip(procs, payloads, strict=True):  # every event, then every close
        try:
            proc.stdin.write(payload)
            proc.stdin.flush()
        except OSError:
            pass
    for proc in procs:
        try:
            proc.stdin.close()
        except OSError:
            pass
    codes = [proc.wait() for proc in procs]
    for thread in readers:
        thread.join()
    return [
        {
            "returncode": code,
            "killed": False,
            "stdout": base64.b64encode(b"".join(out)).decode(),
            "stderr": base64.b64encode(b"".join(err)).decode(),
        }
        for code, out, err in zip(codes, outs, errs, strict=True)
    ]


def kill_on_answer(call: dict) -> dict:
    proc = subprocess.Popen(call["argv"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    err: list[bytes] = []
    reader = threading.Thread(target=_drain, args=(proc.stderr, err), daemon=True)
    reader.start()
    try:
        proc.stdin.write(base64.b64decode(call["stdin"]))
        proc.stdin.close()
    except OSError:
        pass
    poller = select.poll()
    poller.register(proc.stdout.fileno(), select.POLLIN | select.POLLHUP)
    killed = False
    if poller.poll(60_000):
        try:
            os.kill(proc.pid, signal.SIGKILL)  # this script's own child, the moment it answers
        except ProcessLookupError:
            pass
    code = proc.wait()
    killed = code == -signal.SIGKILL
    out = proc.stdout.read()
    reader.join()
    return {
        "returncode": code,
        "killed": killed,
        "stdout": base64.b64encode(out).decode(),
        "stderr": base64.b64encode(b"".join(err)).decode(),
    }


def main() -> int:
    spec = json.loads(sys.stdin.buffer.read())
    calls = spec["calls"]
    report = parallel(calls) if spec["mode"] == "parallel" else [kill_on_answer(call) for call in calls]
    sys.stdout.write(json.dumps({"calls": report}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
