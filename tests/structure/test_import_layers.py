"""The SDK's import-linter contracts (sdk/.importlinter) hold, and fire on planted imports.

Each case copies the package to a temporary tree, plants one import (or module), and runs
lint-imports there with the copy first on the path, so the real package is never touched.
"""

from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from gt_structure_helpers import ROOT, SDK_SRC, skip_or_fail

CONFIG = ROOT / "sdk" / ".importlinter"
LAYERS = "SDK layers import only downward"
DETECTORS_LEAF = "Detectors import nothing else from guardtrellis"
SCANNERS = "Scanners do not import the engine, the CLI or the hooks"
CORE = "The engine, policies and protocol do not import the CLI or the hooks"
ALL = (LAYERS, DETECTORS_LEAF, SCANNERS, CORE)

RUN_LINT_IMPORTS = (
    "import sys; from importlinter.cli import lint_imports_command; "
    "sys.exit(lint_imports_command())"
)


@pytest.fixture(scope="module", autouse=True)
def _import_linter() -> None:
    if importlib.util.find_spec("importlinter") is None:
        skip_or_fail("import-linter is not installed; run from the SDK's environment (uv run)")


def lint(tmp_path: Path, plant: dict[str, str]) -> subprocess.CompletedProcess[str]:
    src = tmp_path / "src"
    shutil.copytree(SDK_SRC, src / "guardtrellis", ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copy(CONFIG, tmp_path / ".importlinter")
    for relative, code in plant.items():
        path = src / "guardtrellis" / relative
        existing = path.read_text() if path.exists() else ""
        path.write_text(existing + "\n" + code + "\n")
    env = {**os.environ, "PYTHONPATH": str(src)}
    return subprocess.run(
        [sys.executable, "-c", RUN_LINT_IMPORTS, "--no-cache"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
    )


def outcome(result: subprocess.CompletedProcess[str]) -> dict[str, str]:
    lines = result.stdout.splitlines()
    return {
        name: (
            "BROKEN" if f"{name} BROKEN" in lines else "KEPT" if f"{name} KEPT" in lines else "?"
        )
        for name in ALL
    }


def test_the_package_keeps_every_contract(tmp_path):
    result = lint(tmp_path, {})
    assert result.returncode == 0, result.stdout + result.stderr
    assert outcome(result) == dict.fromkeys(ALL, "KEPT")


def test_the_contracts_read_the_copy_not_the_installed_package(tmp_path):
    result = lint(tmp_path, {"engine.py": "from . import cli"})
    assert outcome(result)[CORE] == "BROKEN", "the planted copy must be what is analysed"


@pytest.mark.parametrize(
    ("plant", "broken"),
    [
        ({"detectors/__init__.py": "from .. import engine"}, {LAYERS, DETECTORS_LEAF}),
        ({"detectors/__init__.py": "from .. import models"}, {DETECTORS_LEAF}),
        ({"models.py": "from . import scanners"}, {LAYERS}),
        # Indirect chains count: scanners -> models -> policies -> hooks.
        ({"policies.py": "from . import hooks"}, {LAYERS, SCANNERS, CORE}),
        ({"_stripe_keys.py": "from . import guard"}, {LAYERS}),
        # protocol -> engine (the protocol decides with the engine) makes the three plants
        # into protocol reach the scanners contract too.
        ({"_connection_strings.py": "from .protocol import Request"}, {LAYERS, SCANNERS}),
        ({"scanners.py": "from . import engine"}, {LAYERS, SCANNERS}),
        # ... and engine -> scanners -> hooks.
        ({"scanners.py": "from .hooks import anything"}, {LAYERS, SCANNERS, CORE}),
        ({"engine.py": "from . import cli"}, {LAYERS, CORE}),
        ({"protocol.py": "from . import _cli"}, {LAYERS, CORE}),
        ({"engine.py": "from .hooks import claude_code"}, {LAYERS, CORE}),
        # scanners -> _secret_formats (WS1.1) makes this reach the scanners contract too.
        ({"_secret_formats.py": "from . import engine"}, {LAYERS, SCANNERS}),
        ({"unclassified.py": "X = 1"}, {LAYERS}),
        # Upward imports between the upper layers (review 1, S3).
        ({"guard.py": "from . import protocol"}, {LAYERS, SCANNERS}),
        ({"scanners.py": "from . import protocol"}, {LAYERS, SCANNERS}),
        ({"json_check.py": "from . import engine"}, {LAYERS}),
        # engine -> config (WS1.6) makes this reach the engine's contract too.
        ({"config/__init__.py": "from .. import cli"}, {LAYERS, CORE}),
        ({"audit/__init__.py": "from .. import _cli"}, {LAYERS}),
        ({"hooks/__init__.py": "from .. import cli"}, {LAYERS}),
        ({"tools.py": "from . import engine"}, {LAYERS}),
        ({"engine.py": "from . import protocol"}, {LAYERS}),
        ({"protocol.py": "from . import hooks"}, {LAYERS, CORE}),
    ],
    ids=[
        "detectors-import-engine",
        "detectors-import-models",
        "models-import-scanners",
        "policies-import-hooks",
        "stripe-import-guard",
        "connection-strings-import-protocol",
        "scanners-import-engine",
        "scanners-import-hooks",
        "engine-import-cli",
        "protocol-import-legacy-cli",
        "engine-import-hooks-submodule",
        "secret-formats-import-engine",
        "new-module-not-classified",
        "guard-import-protocol",
        "scanners-import-protocol",
        "json-check-import-engine",
        "config-import-cli",
        "audit-import-legacy-cli",
        "hooks-import-cli",
        "tools-import-engine",
        "engine-import-protocol",
        "protocol-import-hooks",
    ],
)
def test_a_planted_import_breaks_its_contract(tmp_path, plant, broken):
    result = lint(tmp_path, plant)
    assert result.returncode != 0, result.stdout
    expected = {name: ("BROKEN" if name in broken else "KEPT") for name in ALL}
    assert outcome(result) == expected, result.stdout


def test_ws1_5_delivery_is_already_classified(tmp_path):
    # WS1.5 adds guardtrellis.delivery (binary delivery, used by the CLI's install).
    result = lint(tmp_path, {"delivery.py": "from . import __version__"})
    assert result.returncode == 0, result.stdout + result.stderr
    result = lint(tmp_path / "upward", {"delivery.py": "from . import cli"})
    assert outcome(result)[LAYERS] == "BROKEN", result.stdout


def test_ws1_1_detection_modules_are_already_classified(tmp_path):
    # WS1.1 adds _secret_formats and _pii_checksums; they are data modules.
    result = lint(
        tmp_path,
        {
            "_secret_formats.py": "from .detectors import catalogue\nfrom .models import Finding",
            "_pii_checksums.py": "from .detectors import pii",
        },
    )
    assert result.returncode == 0, result.stdout + result.stderr
