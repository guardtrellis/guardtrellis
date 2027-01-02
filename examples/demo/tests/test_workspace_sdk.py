"""The demo runs, and shows, the SDK in this checkout, at the repo's VERSION, offline."""

from __future__ import annotations

import re
import socket
import tomllib
from importlib.metadata import version
from pathlib import Path

import guardtrellis
import pytest
from conftest import NetworkBlocked
from fastapi.testclient import TestClient

from client_demo.app import app

DEMO = Path(__file__).resolve().parents[1]
ROOT = DEMO.parents[1]
VERSION = (ROOT / "VERSION").read_text(encoding="utf-8").strip()


def test_the_sdk_is_the_workspace_one_not_a_published_wheel():
    assert Path(guardtrellis.__file__).resolve().parent == ROOT / "sdk" / "src" / "guardtrellis"


def test_the_sdk_and_the_demo_carry_the_repo_version():
    # The SDK alone may be a release candidate of VERSION (scripts/check_version.py).
    sdk = guardtrellis.__version__
    assert re.sub(r"rc\d+$", "", sdk) == VERSION
    # Installed metadata: stale after a version bump until `uv sync` runs again.
    assert version("guardtrellis") == sdk
    project = tomllib.loads((DEMO / "pyproject.toml").read_text(encoding="utf-8"))
    assert project["project"]["version"] == VERSION
    lock = tomllib.loads((DEMO / "uv.lock").read_text(encoding="utf-8"))
    locked = {package["name"]: package for package in lock["package"]}
    assert locked["guardtrellis"]["version"] == sdk
    assert locked["guardtrellis"]["source"] == {"editable": "../../sdk"}
    assert locked["guardtrellis-demo"]["version"] == VERSION


def test_the_app_shows_the_sdk_version():
    config = TestClient(app).get("/api/config").json()
    assert config["sdk_version"] == guardtrellis.__version__


def test_the_tests_cannot_reach_the_network():
    with pytest.raises(NetworkBlocked):
        socket.getaddrinfo("generativelanguage.googleapis.com", 443)
    with pytest.raises(NetworkBlocked):
        socket.create_connection(("127.0.0.1", 9), timeout=1)
    with socket.socket() as sock, pytest.raises(NetworkBlocked):
        sock.connect(("127.0.0.1", 9))
