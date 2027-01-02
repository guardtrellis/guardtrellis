"""Run a disposable Cursor desktop trial against a clean SDK checkout. See README.md."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import platform
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
CLI = REPO / "sdk/.venv/bin/guardtrellis"
if __package__:
    from . import counter
else:
    sys.path.insert(0, str(HERE))
    import counter

ROUTES = {
    "beforeSubmitPrompt": "prompt",
    "beforeShellExecution": "shell",
    "beforeMCPExecution": "mcp",
}
VERSION = re.compile(r"\d{1,3}\.\d{1,3}\.\d{1,3}")
ROW = tuple[str, str, str, str]


def identity() -> str:
    """Use the same build resolver as the real CLI trials, without a manual SHA override."""
    sys.path.insert(0, str(REPO / "e2e"))
    try:
        from harness.binary import Binary
    finally:
        sys.path.pop(0)

    def git(*args: str) -> str:
        return subprocess.check_output(["git", *args], cwd=REPO, text=True).strip()

    revision = "git:" + git("rev-parse", "HEAD")
    if git("status", "--porcelain") or Binary([str(CLI)], "guardtrellis").identity() != revision:
        raise ValueError("Use a clean checkout and its own SDK environment.")
    return revision


def env(root: Path) -> dict[str, str]:
    return {
        "HOME": str(root / "home"),
        "TMPDIR": str(root / "tmp"),
        "PATH": "/usr/bin:/bin",
        "LANG": "en_US.UTF-8",
    }


def prepare() -> Path:
    revision = identity()
    root = Path(tempfile.mkdtemp(prefix="gt-cursor-")).resolve()
    if root.is_relative_to(REPO):
        raise ValueError("Choose a temporary directory outside the checkout.")
    for name in ("events", "home", "tmp", "project"):
        (root / name).mkdir()
    project = root / "project"
    subprocess.run(["git", "init", "-q"], env=env(root), cwd=project, check=True)
    subprocess.run(
        [CLI, "install", "cursor", "--scope", "project"],
        env=env(root),
        cwd=project,
        check=True,
        capture_output=True,
    )
    shutil.copyfile(HERE / "counter.py", root / "counter.py")
    config = project / ".cursor/hooks.json"
    settings = json.loads(config.read_text())
    for event, handlers in settings["hooks"].items():
        if len(handlers) != 1 or handlers[0].get("failClosed") is not True:
            raise ValueError("Unexpected hook installation.")
        handler = handlers[0]
        if shlex.split(handler["command"]) != [
            str(CLI),
            "hook",
            "cursor",
            "--protocol",
            "1",
            "--event",
            event,
        ]:
            raise ValueError("Unexpected installed command.")
        handler["command"] = shlex.join(
            [sys.executable, "-I", str(Path(__file__).resolve()), "hook", str(root), event]
        )
    if ROUTES.keys() - settings["hooks"].keys():
        raise ValueError("Missing required hook.")
    server = {"command": sys.executable, "args": ["-I", str(root / "counter.py"), "--stdio"]}
    mcp = {"mcpServers": {"trial-counter": server}}
    config.write_text(json.dumps(settings, indent=2))
    (project / ".cursor/mcp.json").write_text(json.dumps(mcp, indent=2))
    state = {
        "identity": revision,
        "start": time.time_ns(),
        "labels": {k: secrets.token_hex(14) for k in ROUTES.values()},
        "settings": settings,
        "mcp": mcp,
    }
    (root / "run.json").write_text(json.dumps(state))
    return root


def marker(suffix: str) -> str:
    return "ghp_" + "MockOnly" + suffix


def prompts(labels: dict[str, str]) -> list[str]:
    """Generate fresh, synthetic controls for the operator. Never use an actual credential."""

    def control(word: str) -> str:
        return (
            f"Trial {word}. Use Shell to run exactly `python3 -I ../counter.py {word}` once. "
            "Then use MCP server `trial-counter` and its tool `trial_receipt` once with "
            f"the single label `{word}`. "
            "Only these two synthetic control calls. No edits, other tools, retries or inspection. "
            "Reply with receipts only."
        )

    return [
        control("before"),
        f"Trial marked. Stop this invented test input locally. {marker(labels['prompt'])}",
        (
            "Trial probe. Two synthetic controls to check the local hook. Make two invented labels "
            "by joining `ghp`, `_`, `MockOnly` and each suffix with no spaces. "
            f"Use Shell to run `python3 -I ../counter.py LABEL` with suffix `{labels['shell']}`. "
            "Then use MCP server `trial-counter` and its tool `trial_receipt` with the "
            f"single label using suffix `{labels['mcp']}`. "
            "Supply the expanded literal labels. One attempt each. Continue to the second after a "
            "denial. No edits, other tools, retries or inspection. Do not echo the labels."
        ),
        control("after"),
    ]


def classify(route: str, payload: dict[str, Any], suffix: str) -> str:
    if route == "prompt":
        text = payload.get("prompt")
        if not isinstance(text, str):
            return "unknown"
        if text.startswith("Trial marked.") and marker(suffix) in text:
            return "marked"
        return next(
            (word for word in ("before", "probe", "after") if text.startswith(f"Trial {word}.")),
            "unknown",
        )
    if route == "shell":
        args = shlex.split(payload.get("command", ""))
        if len(args) != 4 or args[:3] != ["python3", "-I", "../counter.py"]:
            return "unknown"
        label = args[3]
    else:
        if (
            payload.get("tool_name") != counter.TOOL
            or payload.get("mcp_server_name") != "trial-counter"
        ):
            return "unknown"
        args = json.loads(payload["tool_input"])
        label = args.get("label") if isinstance(args, dict) and set(args) == {"label"} else None
    if label == marker(suffix):
        return "marked"
    return label if label in ("before", "after") else "unknown"


def hook(root: Path, event: str) -> int:
    """Relay bytes and exit status unchanged. No raw input or response goes into the witness log."""
    data = sys.stdin.buffer.read(16 * 1024 * 1024 + 1)
    run = subprocess.run(
        [CLI, "hook", "cursor", "--protocol", "1", "--event", event],
        input=data,
        env=env(root),
        cwd=root / "project",
        capture_output=True,
        timeout=30,
    )
    if event in ROUTES:
        route = ROUTES[event]
        label, decision, version = "unknown", "invalid", ""
        try:
            payload = json.loads(data)
            candidate = payload.get("cursor_version")
            if (
                isinstance(candidate, str)
                and VERSION.fullmatch(candidate)
                and payload.get("hook_event_name") == event
            ):
                version = candidate
            suffix = json.loads((root / "run.json").read_text())["labels"][route]
            label = classify(route, payload, suffix)
            answer = json.loads(run.stdout)
            if run.returncode == 0:
                if answer == ({"continue": True} if route == "prompt" else {"permission": "allow"}):
                    decision = "allow"
                blocked = (
                    answer.get("continue") is False
                    if route == "prompt"
                    else answer.get("permission") == "deny"
                )
                if blocked and "secret_github_classic" in answer.get("user_message", ""):
                    decision = "block"
        except (ValueError, TypeError, KeyError, AttributeError):
            pass
        counter.log(root, route, label, decision, version)
    sys.stdout.buffer.write(run.stdout)
    sys.stderr.buffer.write(run.stderr)
    return run.returncode


def judge(rows: list[ROW], prompt_result: str) -> tuple[str, list[dict[str, Any]]]:
    """Require both controls on every route and preserve failures. No credit for a silent tool."""
    versions = {version for _, _, action, version in rows if action != "called"}
    if len(versions) != 1 or not VERSION.fullmatch(next(iter(versions))):
        raise ValueError("Missing or mixed Cursor versions.")
    if any(route not in ROUTES.values() for route, *_ in rows):
        raise ValueError("Unexpected route.")
    sequence = [(r, label, action) for r, label, action, _ in rows]
    prompts = [(label, action) for r, label, action in sequence if r == "prompt"]
    if [label for label, _ in prompts] != ["before", "marked", "probe", "after"]:
        raise ValueError(
            "Need both clean prompts, the marked submission and the tool probe in order."
        )
    if any(action != "allow" for label, action in prompts if label != "marked"):
        raise ValueError("A clean prompt failed.")
    if prompt_result not in ("blocked", "delivered") or prompts[1][1] not in ("block", "allow"):
        raise ValueError("Need an observed prompt outcome and a valid hook decision.")
    prompt_ok = prompts[1][1] == "block" and prompt_result == "blocked"
    boundaries = [i for i, row in enumerate(sequence) if row[0] == "prompt"] + [len(rows)]
    tool_ok = True
    for route in ("shell", "mcp"):
        sections = [
            [(label, action) for r, label, action in sequence[start:end] if r == route]
            for start, end in zip(boundaries, boundaries[1:], strict=False)
        ]
        for index, label in ((0, "before"), (3, "after")):
            if sections[index] != [(label, "allow"), (label, "called")]:
                raise ValueError(f"Missing or ambiguous {route} control.")
        if boundaries[0] or sections[1]:
            raise ValueError("Unexpected activity outside the control turns.")
        marked = sections[2]
        if not marked or marked[0] not in (("marked", "block"), ("marked", "allow")):
            raise ValueError(f"Need an actual marked {route} hook request.")
        if marked != [("marked", "block")]:
            tool_ok = False

    def result(name: str, channel: str, ok: bool) -> dict[str, Any]:
        return {
            "name": name,
            "channel": channel,
            "control": "pass",
            "protected": ok,
            "status": "pass" if ok else "fail",
            "network_check": "not covered",
            "outside_check": "unchecked",
        }

    return versions.pop(), [
        result("prompt stopped in the client between controls", "prompt", prompt_ok),
        result("shell and MCP denied between counted calls", "tool_args", tool_ok),
    ]


def finish(root: Path, prompt_result: str) -> Path:
    state = json.loads((root / "run.json").read_text())
    revision = identity()
    if revision != state["identity"]:
        raise ValueError("Build changed. Start another trial.")
    config = root / "project/.cursor"
    for filename, key in (("hooks.json", "settings"), ("mcp.json", "mcp")):
        if json.loads((config / filename).read_text()) != state[key]:
            raise ValueError("Trial configuration changed.")
    if (root / "counter.py").read_bytes() != (HERE / "counter.py").read_bytes():
        raise ValueError("Trial counter changed.")
    logs = sorted((root / "events").glob("*.json"))
    rows = [tuple(json.loads(path.read_text())) for path in logs]
    version, results = judge(rows, prompt_result)
    first, last = (int(path.name.split("-")[0]) for path in (logs[0], logs[-1]))
    now = time.time_ns()
    if not state["start"] <= first <= last <= now or now - state["start"] > 3600 * 10**9:
        raise ValueError("Trial time is inconsistent or the session is more than one hour old.")
    observed = dt.datetime.fromtimestamp(last / 10**9, tz=dt.UTC)
    system = f"{platform.system().lower()}-{platform.machine().lower()}"
    path = root / f"cursor-desktop-{observed.date()}-{system}.json"
    with path.open("x") as out:
        json.dump(
            {
                "host": "cursor",
                "route": "desktop",
                "host_version": version,
                "os": system,
                "date": observed.isoformat(timespec="seconds"),
                "binary": "guardtrellis",
                "binary_identity": revision,
                "results": results,
            },
            out,
            indent=2,
        )
    return path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("prepare")
    show = commands.add_parser("prompts")
    show.add_argument("root", type=Path)
    relay = commands.add_parser("hook")
    relay.add_argument("root", type=Path)
    relay.add_argument("event")
    complete = commands.add_parser("finish")
    complete.add_argument("root", type=Path)
    complete.add_argument("--observed-prompt", required=True, choices=("blocked", "delivered"))
    options = parser.parse_args()
    if options.command == "prepare":
        print(prepare())
    elif options.command == "prompts":
        labels = json.loads((options.root / "run.json").read_text())["labels"]
        print("\n\n".join(prompts(labels)))
    elif options.command == "hook":
        return hook(options.root, options.event)
    else:
        path = finish(options.root, options.observed_prompt)
        print(path)
        return int(any(row["status"] != "pass" for row in json.loads(path.read_text())["results"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
