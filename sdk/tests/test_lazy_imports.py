"""The package loads its public names on first use (WS1.4b), and nothing else changes.

`guardtrellis hook` starts a fresh process for every agent event, so what `import
guardtrellis` and the hook path load is paid on every prompt and tool call
(docs/spec/latency.md). These tests hold the 0.2.1 public surface exactly and keep the
heavy modules (jsonschema and its dependencies, asyncio) off the hook path.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import types
from pathlib import Path

import pytest

import guardtrellis

REPO = Path(__file__).resolve().parents[2]

# guardtrellis 0.2.1 (main at e45c759): __all__, and where each name was defined.
ALL_021 = [
    "Action",
    "Check",
    "Edit",
    "Finding",
    "Guard",
    "InvisibleScanner",
    "JSONScanner",
    "LiteralScanner",
    "PIIScanner",
    "Rejected",
    "Result",
    "RunResult",
    "Scanner",
    "SecretScanner",
    "Stage",
    "ToolGuard",
    "ToolResult",
    "Trace",
    "__version__",
]
DEFINED_IN_021 = {
    "Guard": "guard",
    "Scanner": "guard",
    "JSONScanner": "json_check",
    "Action": "models",
    "Check": "models",
    "Edit": "models",
    "Finding": "models",
    "Rejected": "models",
    "Result": "models",
    "RunResult": "models",
    "Stage": "models",
    "Trace": "models",
    "InvisibleScanner": "scanners",
    "LiteralScanner": "scanners",
    "PIIScanner": "scanners",
    "SecretScanner": "scanners",
    "ToolGuard": "tools",
    "ToolResult": "tools",
}
# dir() of a freshly imported 0.2.1 package, without dunders: its names and the submodules
# its eager imports left on it.
DIR_021 = sorted(
    [*DEFINED_IN_021, "_connection_strings", "_stripe_keys"]
    + ["guard", "json_check", "models", "scanners", "tools"]
)
# Never on the hook path: the JSON-schema stack and the event loop.
HEAVY = ("jsonschema", "referencing", "jsonschema_specifications", "rpds", "attrs", "asyncio")


def _env(tmp_path: Path) -> dict[str, str]:
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    values = dict(os.environ)
    values.update(
        HOME=str(home),
        USERPROFILE=str(home),
        XDG_CONFIG_HOME=str(home / ".config"),
        XDG_STATE_HOME=str(home / ".local" / "state"),
        XDG_DATA_HOME=str(home / ".local" / "share"),
        XDG_CACHE_HOME=str(home / ".cache"),
        APPDATA=str(home / "AppData" / "Roaming"),
        LOCALAPPDATA=str(home / "AppData" / "Local"),
    )
    values.pop("PYTHONPATH", None)
    return values


def _run(tmp_path: Path, script: str, stdin: bytes = b"") -> dict[str, object]:
    """Run ``script`` in a fresh interpreter; it prints one JSON object last."""
    proc = subprocess.run(
        [sys.executable, "-c", script],
        input=stdin,
        capture_output=True,
        env=_env(tmp_path),
        cwd=tmp_path,
        timeout=120,
    )
    assert proc.returncode == 0, proc.stderr.decode(errors="replace")
    result: dict[str, object] = json.loads(proc.stdout.decode().splitlines()[-1])
    return result


def test_all_is_exactly_the_021_list():
    assert guardtrellis.__all__ == ALL_021


@pytest.mark.parametrize("name", sorted(DEFINED_IN_021))
def test_every_public_name_is_the_object_its_021_module_defines(name):
    module = __import__(f"guardtrellis.{DEFINED_IN_021[name]}", fromlist=[name])
    assert getattr(guardtrellis, name) is getattr(module, name)
    namespace: dict[str, object] = {}
    exec(f"from guardtrellis import {name}", namespace)
    assert namespace[name] is getattr(module, name)


def test_star_import_gives_exactly_all():
    namespace: dict[str, object] = {}
    exec("from guardtrellis import *", namespace)
    assert sorted(name for name in namespace if name != "__builtins__") == sorted(ALL_021)


def test_unknown_names_raise_attribute_error():
    with pytest.raises(AttributeError, match="has no attribute 'nope'"):
        guardtrellis.nope  # noqa: B018
    assert not hasattr(guardtrellis, "engine_typo")
    with pytest.raises(ImportError):
        exec("from guardtrellis import nope", {})


def test_a_fresh_package_looks_like_021(tmp_path):
    # Before anything is used: the same names in dir(), each resolving, and the
    # submodules 0.2.1 left on the package still reachable as attributes.
    result = _run(
        tmp_path,
        "import json, sys, types, guardtrellis as g\n"
        "names = sorted(n for n in dir(g) if not n.startswith('__'))\n"
        "loaded_before = 'guardtrellis.guard' in sys.modules\n"
        "kinds = {n: isinstance(getattr(g, n), types.ModuleType) for n in names}\n"
        "print(json.dumps({'names': names, 'kinds': kinds, 'loaded_before': loaded_before,\n"
        "    'action': g.models.Action.BLOCK.value, 'version': g.__version__}))\n",
    )
    assert result["names"] == DIR_021
    assert result["loaded_before"] is False
    modules = {"_connection_strings", "_stripe_keys", "guard", "json_check", "models"}
    modules |= {"scanners", "tools"}
    assert {name for name, is_module in result["kinds"].items() if is_module} == modules
    assert result["action"] == "block"
    assert result["version"] == guardtrellis.__version__


def test_dir_lists_the_public_surface_without_helpers():
    names = dir(guardtrellis)
    assert set(DIR_021) <= set(names)
    assert not [
        name
        for name in names
        if name.startswith("_") and not name.endswith("__") and name not in DIR_021
    ]
    assert isinstance(guardtrellis.models, types.ModuleType)


def test_import_guardtrellis_loads_nothing_heavy(tmp_path):
    result = _run(
        tmp_path,
        "import json, sys\n"
        "import guardtrellis\n"
        "print(json.dumps(sorted(m for m in sys.modules if m.startswith('guardtrellis'))))\n",
    )
    assert result == ["guardtrellis"]


def _hook_script(args: list[str]) -> str:
    return (
        "import json, sys\n"
        "from guardtrellis.cli import main\n"
        f"status = main({args!r})\n"
        f"heavy = {HEAVY!r}\n"
        "loaded = sorted(m for m in sys.modules if m.split('.')[0] in heavy)\n"
        "sys.stdout.write('\\n' + json.dumps({'status': status, 'loaded': loaded}) + '\\n')\n"
    )


TOKEN = "ghp_" + "Ab3" * 12  # a GitHub token shape, built at run time


def _prompt(fixture: str) -> dict[str, object]:
    payload: dict[str, object] = json.loads(
        (REPO / "tests" / "fixtures" / "hosts" / fixture).read_text()
    )["payload"]
    payload["prompt"] = "deploy with " + TOKEN
    return payload


def _copilot_tool() -> dict[str, object]:
    payload: dict[str, object] = json.loads(
        (REPO / "tests" / "fixtures" / "hosts" / "copilot" / "preToolUse.json").read_text()
    )["payload"]
    payload["toolArgs"] = json.dumps({"command": "export TOKEN=" + TOKEN})
    return payload


def _tool_output() -> dict[str, object]:
    payload: dict[str, object] = json.loads(
        (REPO / "tests" / "fixtures" / "hosts" / "claude-code" / "PostToolUse.json").read_text()
    )["payload"]
    payload.update(
        tool_name="Bash",
        tool_input={"command": "cat .env"},
        tool_response={"stdout": "TOKEN=" + TOKEN, "stderr": "", "interrupted": False},
    )
    return payload


@pytest.mark.parametrize(
    "host,payload,flag,decided",
    [
        ("claude-code", _prompt("claude-code/UserPromptSubmit.json"), None, '"block"'),
        ("claude-code", _tool_output(), None, "updatedToolOutput"),
        ("codex", _prompt("codex/UserPromptSubmit.json"), None, '"block"'),
        ("copilot", _copilot_tool(), "preToolUse", '"deny"'),
        ("cursor", _prompt("cursor/beforeSubmitPrompt.json"), None, "false"),
    ],
    ids=["claude-code-prompt", "claude-code-output", "codex", "copilot", "cursor"],
)
def test_a_whole_hook_event_never_loads_the_heavy_modules(tmp_path, host, payload, flag, decided):
    # A planted token forces the whole path: scan, decision, block or redaction, response.
    args = ["hook", host, "--protocol", "1", *(["--event", flag] if flag else [])]
    proc = subprocess.run(
        [sys.executable, "-c", _hook_script(args)],
        input=json.dumps(payload).encode(),
        capture_output=True,
        env=_env(tmp_path),
        cwd=tmp_path,
        timeout=120,
    )
    response, summary = proc.stdout.decode().splitlines()[-3::2]
    assert TOKEN not in proc.stdout.decode() + proc.stderr.decode()
    assert decided in response, response
    assert json.loads(summary) == {"status": 0, "loaded": []}


def test_the_console_script_module_loads_nothing_heavy_before_dispatch(tmp_path):
    # Both launchers (the console script and python -m) start in guardtrellis._cli.
    result = _run(
        tmp_path,
        "import json, sys\n"
        "import guardtrellis._cli\n"
        "print(json.dumps(sorted(m for m in sys.modules\n"
        "    if m.startswith(('guardtrellis.guard', 'guardtrellis.scanners', 'asyncio',\n"
        "                     'jsonschema')))))\n",
    )
    assert result == []


def test_guard_still_runs_async_scans(tmp_path):
    # asyncio is imported where Guard uses it, so async entry points work in a fresh process.
    result = _run(
        tmp_path,
        "import asyncio, json\n"
        "from guardtrellis import Guard, SecretScanner\n"
        "token = 'ghp_' + 'Ab3' * 12\n"
        "guard = Guard(input_scanners=[SecretScanner()])\n"
        "result = asyncio.run(guard.ascan('key ' + token))\n"
        "print(json.dumps(result.action.value))\n",
    )
    assert result == "block"


def test_the_decision_table_is_read_without_importlib_resources(tmp_path):
    result = _run(
        tmp_path,
        "import json, sys\n"
        "from guardtrellis import policies\n"
        "print(json.dumps([policies.DEFAULT_POLICY, 'importlib.resources' in sys.modules]))\n",
    )
    assert result == ["agent-default", False]


def test_the_decision_table_falls_back_to_importlib_resources(monkeypatch):
    from importlib import resources

    from guardtrellis import policies

    shipped = resources.files("guardtrellis").joinpath("decision-table.json").read_text("utf-8")
    assert policies._read_table() == shipped

    def unreadable(*args: object, **kwargs: object) -> object:
        raise OSError("no file next to the module")

    monkeypatch.setattr(policies, "open", unreadable, raising=False)
    assert policies._read_table() == shipped
