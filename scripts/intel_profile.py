"""Temporary: where a frozen hook call spends its time. Never merged."""
import json, os, resource, statistics, subprocess, sys, time
sys.path.insert(0, os.path.dirname(__file__))
import measure_latency as ml
exe, py = map(os.path.abspath, sys.argv[1:3])
event = json.dumps({"session_id": "s", "transcript_path": "/tmp/t", "cwd": "/tmp", "hook_event_name": "PostToolUse",
    "tool_name": "Bash", "tool_input": {"command": "cat a.py"},
    "tool_response": {"stdout": (ml._LINE * 80)[:9500], "stderr": "", "interrupted": False, "isImage": False}}).encode()
hook = ["hook", "claude-code", "--protocol", "1"]
cases = {
    "spawn /usr/bin/true": (["/usr/bin/true"], b""),
    "python -I -S -c pass": ([py, "-I", "-S", "-c", "pass"], b""),
    "python -I -c pass": ([py, "-I", "-c", "pass"], b""),
    "python import hook": ([py, "-I", "-c", "import guardtrellis.cli.hook"], b""),
    "python hook 10KB": ([py, "-I", "-m", "guardtrellis", *hook], event),
    "frozen version": ([exe, "version"], b""),
    "frozen hook 10KB": ([exe, *hook], event),
    "frozen hook tiny": ([exe, *hook], event.replace(ml._LINE.encode(), b"")[:0] or json.dumps({**json.loads(event), "tool_response": {"stdout": "ok", "stderr": "", "interrupted": False, "isImage": False}}).encode()),
}
rows = {k: ([], []) for k in cases}
for turn in range(33):  # interleaved, so machine noise falls on every case alike
    for name, (cmd, data) in cases.items():
        before = resource.getrusage(resource.RUSAGE_CHILDREN); t = time.perf_counter()
        r = subprocess.run(cmd, input=data, capture_output=True)
        wall = time.perf_counter() - t; after = resource.getrusage(resource.RUSAGE_CHILDREN)
        if turn >= 3:
            rows[name][0].append(wall * 1e3)
            rows[name][1].append((after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime) * 1e3)
print("load", os.getloadavg())
for name, (wall, cpu) in rows.items():
    wall.sort()
    print(f"{name:24} wall min {wall[0]:7.1f} p50 {statistics.median(wall):7.1f} p95 {wall[28]:7.1f}   cpu p50 {statistics.median(cpu):7.1f}")
r = subprocess.run([py, "-I", "-X", "importtime", "-m", "guardtrellis", *hook], input=event, capture_output=True, text=False)
lines = [l for l in r.stderr.decode().splitlines() if l.startswith("import time:") and "|" in l and "self" not in l]
lines.sort(key=lambda l: -int(l.split(":")[1].split("|")[0]))
print("\n".join(lines[:25])); print("modules", len(lines))
