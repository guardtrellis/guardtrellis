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
from conftest import ROOT, SDK_SRC, skip_or_fail

CONFIG = ROOT / "sdk" / ".importlinter"
DATA_LAYER = "Detectors and data modules import nothing above them"
DETECTORS_LEAF = "Detectors import nothing else from guardtrellis"
SCANNERS = "Scanners do not import the engine, the CLI or the hooks"
CORE = "The engine, policies and protocol do not import the CLI or the hooks"
ALL = (DATA_LAYER, DETECTORS_LEAF, SCANNERS, CORE)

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
        ({"detectors/__init__.py": "from .. import engine"}, {DATA_LAYER, DETECTORS_LEAF}),
        ({"detectors/__init__.py": "from .. import models"}, {DETECTORS_LEAF}),
        ({"models.py": "from . import scanners"}, {DATA_LAYER}),
        # Indirect chains count: scanners -> models -> policies -> hooks.
        ({"policies.py": "from . import hooks"}, {DATA_LAYER, SCANNERS, CORE}),
        ({"_stripe_keys.py": "from . import guard"}, {DATA_LAYER}),
        ({"_connection_strings.py": "from .protocol import Request"}, {DATA_LAYER}),
        ({"scanners.py": "from . import engine"}, {SCANNERS}),
        # ... and engine -> scanners -> hooks.
        ({"scanners.py": "from .hooks import anything"}, {SCANNERS, CORE}),
        ({"engine.py": "from . import cli"}, {CORE}),
        ({"protocol.py": "from . import _cli"}, {CORE}),
        ({"engine.py": "from .hooks import claude_code"}, {CORE}),
        ({"_secret_formats.py": "from . import engine"}, {DATA_LAYER}),
        ({"unclassified.py": "X = 1"}, {DATA_LAYER}),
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
    ],
)
def test_a_planted_import_breaks_its_contract(tmp_path, plant, broken):
    result = lint(tmp_path, plant)
    assert result.returncode != 0, result.stdout
    expected = {name: ("BROKEN" if name in broken else "KEPT") for name in ALL}
    assert outcome(result) == expected, result.stdout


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
