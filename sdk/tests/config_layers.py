"""Helpers for the config tests (WS1.6): config files in a temporary tree, loaded through the
explicit test parameters of ``load_effective`` (never through the environment)."""

from __future__ import annotations

import textwrap
from pathlib import Path
from typing import Any

import pytest

from guardtrellis import policies
from guardtrellis.config import EffectiveConfig, load_effective

HOME_VARIABLES = (
    "HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "XDG_CACHE_HOME",
    "APPDATA",
    "LOCALAPPDATA",
    "USERPROFILE",
)


@pytest.fixture(autouse=True)
def home_in_tmp(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> Path:
    """HOME and the XDG and Windows profile variables point into a temporary directory, so
    nothing a test runs can write into the real home. (GuardTrellis itself ignores them.)"""
    home = tmp_path_factory.mktemp("home")
    for name in HOME_VARIABLES:
        monkeypatch.setenv(name, str(home))
    return home


class Layers:
    def __init__(self, root: Path):
        self.root = root
        self.managed = root / "managed" / "config.toml"
        self.user_dir = root / "home" / ".config" / "guardtrellis"
        self.project = root / "repo"
        self.project.mkdir(parents=True)
        (self.project / ".git").mkdir()

    def path(self, layer: str) -> Path:
        return {
            "managed": self.managed,
            "user": self.user_dir / "config.toml",
            "project": self.project / ".guardtrellis.toml",
        }[layer]

    def write(self, layer: str, body: str = "", *, version: bool = True) -> Path:
        path = self.path(layer)
        path.parent.mkdir(parents=True, exist_ok=True)
        head = "schema_version = 1\n" if version else ""
        path.write_text(head + textwrap.dedent(body), encoding="utf-8")
        return path

    def spec(self, layer: str, spec: dict[str, Any]) -> Path:
        return self.write(layer, toml(spec))

    def load(self, **options: Any) -> EffectiveConfig:
        """The effective config. The managed file sits in a temporary directory no root
        deployment would use, so it is trusted only through the explicit test parameter."""
        options.setdefault("managed_file", self.managed)
        options.setdefault("user_dir", self.user_dir)
        options.setdefault("managed_check", trusted)
        return load_effective(self.project, **options)


def trusted(path: Path) -> str | None:
    return None


def toml(spec: dict[str, Any]) -> str:
    """A config body from a small dict: name, classes, events, audit, inline, excludes,
    fingerprints, and the managed lock, never_exclude, unprotect and switches."""
    lines: list[str] = []
    if any(key in spec for key in ("name", "classes", "events")):
        lines.append("[policy]")
        if "name" in spec:
            lines.append(f'name = "{spec["name"]}"')
        if spec.get("classes"):
            lines.append("[policy.classes]")
            lines += [f'{cls} = "{action}"' for cls, action in spec["classes"].items()]
        for kind, row in spec.get("events", {}).items():
            lines.append(f"[policy.events.{kind}]")
            lines += [f'{cls} = "{action}"' for cls, action in row.items()]
    if "audit" in spec:
        lines += ["[audit]", f"enabled = {str(spec['audit']).lower()}"]
    if "inline" in spec:
        lines += ["[suppressions]", f"inline = {str(spec['inline']).lower()}"]
    if "excludes" in spec:
        lines += ["[excludes]", "paths = [" + ", ".join(f'"{p}"' for p in spec["excludes"]) + "]"]
    if "fingerprints" in spec:
        entries = ", ".join(f'"{p}"' for p in spec["fingerprints"])
        lines += ["[allowlist]", f"fingerprints = [{entries}]"]
    managed = {key: spec[key] for key in ("lock", "never_exclude", "unprotect") if key in spec}
    switches = {
        key: spec[key]
        for key in (
            "excludes_cover_secrets",
            "suppressions_on_hooks",
            "secret_suppressions_on_hooks",
        )
        if key in spec
    }
    if managed or switches:
        lines.append("[managed]")
        for key, values in managed.items():
            lines.append(f"{key} = [" + ", ".join(f'"{v}"' for v in values) + "]")
        for key, value in switches.items():
            lines.append(f"{key} = {str(value).lower()}")
    return "\n".join(lines) + "\n"


def cells(config: EffectiveConfig) -> dict[tuple[str, str], str]:
    return {
        (kind, cls): action
        for kind, row in config.policy.rows.items()
        for cls, action in row.items()
    }


def named(name: str) -> dict[tuple[str, str], str]:
    return {
        (kind, cls): action
        for kind, row in policies.policy(name).rows.items()
        for cls, action in row.items()
    }


def rank(action: str) -> int:
    return policies.SEVERITY[action]
