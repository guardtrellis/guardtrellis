"""Every artifact embeds VERSION, arms' manifests included (scripts/check_version.py)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from gt_structure_helpers import ROOT

VERSION = "0.3.0"


def make_tree(tmp_path: Path, files: dict[str, object]) -> Path:
    root = tmp_path / "repo"
    (root / "sdk").mkdir(parents=True)
    (root / "VERSION").write_text(f"{VERSION}\n")
    (root / "sdk" / "pyproject.toml").write_text(f'[project]\nname = "x"\nversion = "{VERSION}"\n')
    for relative, content in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content if isinstance(content, str) else json.dumps(content))
    return root


def test_the_repository_passes(version, capsys):
    assert version.main(ROOT) == 0, capsys.readouterr().out


def test_arms_manifests_that_carry_version_pass(version, tmp_path, capsys):
    root = make_tree(
        tmp_path,
        {
            "arms/vscode/package.json": {"name": "guardtrellis", "version": VERSION},
            "arms/claude-code/.claude-plugin/plugin.json": {"name": "gt", "version": VERSION},
            "arms/cursor/plugins/gt/.cursor-plugin/plugin.json": {"name": "gt", "version": VERSION},
            ".claude-plugin/marketplace.json": {
                "metadata": {"version": VERSION},
                "plugins": [
                    {"name": "gt", "source": "./arms/claude-code"},
                    {"name": "gt2", "source": {"source": "github", "ref": f"v{VERSION}"}},
                    {"name": "gt3", "source": {"source": "github", "ref": "main"}},
                ],
            },
            "arms/vscode/package-lock.json": {
                "version": VERSION,
                "packages": {"": {"version": VERSION}, "node_modules/x": {"version": "1.0.0"}},
            },
        },
    )
    assert version.main(root) == 0
    out = capsys.readouterr().out
    assert "All 8 artifact(s)" in out
    assert "arms/cursor/plugins/gt/.cursor-plugin/plugin.json" in out


@pytest.mark.parametrize(
    ("relative", "content", "message"),
    [
        ("arms/vscode/package.json", {"version": "0.2.1"}, "arms/vscode/package.json says 0.2.1"),
        ("arms/codex/.codex-plugin/plugin.json", {"version": "0.1.0"}, "says 0.1.0"),
        ("arms/cursor/plugins/gt/.cursor-plugin/plugin.json", {"version": "1.0.0"}, "says 1.0.0"),
        (".cursor-plugin/marketplace.json", {"metadata": {"version": "0.1.0"}}, "says 0.1.0"),
        (
            "arms/claude-code/.claude-plugin/marketplace.json",
            {"metadata": {"version": VERSION}, "plugins": [{"name": "gt", "version": "0.2.0"}]},
            "plugins[0] says 0.2.0",
        ),
        (
            "arms/vscode/package-lock.json",
            {"version": "0.2.0", "packages": {"": {"version": VERSION}}},
            "package-lock.json says 0.2.0",
        ),
        (
            "arms/vscode/package-lock.json",
            {"version": VERSION, "packages": {"": {"version": "0.2.0"}}},
            'package-lock.json packages[""] says 0.2.0',
        ),
        (
            ".claude-plugin/marketplace.json",
            {
                "metadata": {"version": VERSION},
                "plugins": [{"name": "gt", "source": {"source": "github", "ref": "v0.2.0"}}],
            },
            "plugins[0].source.ref says 0.2.0",
        ),
        ("arms/vscode/package.json", {"name": "no-version"}, "has no version"),
        (".claude-plugin/marketplace.json", {"plugins": []}, "has no metadata.version"),
        ("arms/vscode/package.json", {"version": 3}, "must be a version string"),
        ("arms/vscode/package.json", "{not json", "cannot be read"),
    ],
    ids=[
        "package-json",
        "plugin-json",
        "nested-plugin-json",
        "marketplace-metadata",
        "marketplace-plugin",
        "package-lock",
        "package-lock-root-package",
        "marketplace-ref",
        "no-version",
        "no-marketplace-version",
        "not-a-string",
        "malformed",
    ],
)
def test_a_planted_mismatch_fails(version, tmp_path, capsys, relative, content, message):
    assert version.main(make_tree(tmp_path, {relative: content})) == 1
    assert message in capsys.readouterr().out


def test_dependencies_and_test_fixtures_are_not_artifacts(version, tmp_path, capsys):
    root = make_tree(
        tmp_path,
        {
            "arms/vscode/package.json": {"version": VERSION},
            "arms/vscode/node_modules/left-pad/package.json": {"version": "1.3.0"},
            "arms/vscode/test/fixtures/workspace/package.json": {"version": "9.9.9"},
            "arms/vscode/src/plugin.json": {"version": "9.9.9"},  # not in a .<host>-plugin dir
        },
    )
    assert version.main(root) == 0, capsys.readouterr().out


@pytest.mark.parametrize(
    ("sdk", "expected", "code"),
    [
        ("0.3.0rc1", "0.3.0", 0),
        ("0.3.0rc12", "0.3.0", 0),
        ("0.3.0rc0", "0.3.0", 1),
        ("0.3.0b1", "0.3.0", 1),
        ("0.3.1rc1", "0.3.0", 1),
        ("0.3.0", "0.3.0rc1", 1),
        ("0.3.0rc1rc1", "0.3.0rc1", 1),
    ],
)
def test_only_a_release_candidate_of_version_is_accepted_for_the_sdk(
    version, tmp_path, sdk, expected, code
):
    root = make_tree(tmp_path, {})
    (root / "VERSION").write_text(f"{expected}\n")
    (root / "sdk" / "pyproject.toml").write_text(f'[project]\nname = "x"\nversion = "{sdk}"\n')
    assert version.main(root) == code


def test_an_arm_cannot_carry_the_sdks_release_candidate(version, tmp_path, capsys):
    root = make_tree(tmp_path, {"arms/vscode/package.json": {"version": f"{VERSION}rc1"}})
    assert version.main(root) == 1
    assert "arms/vscode/package.json says 0.3.0rc1" in capsys.readouterr().out


def test_an_app_reports_the_candidate_in_semver(version, tmp_path):
    (tmp_path / "sdk").mkdir()
    (tmp_path / "VERSION").write_text("0.3.0\n")
    project = tmp_path / "sdk" / "pyproject.toml"
    for sdk, app in (("0.3.0", "0.3.0"), ("0.3.0rc2", "0.3.0-rc.2")):
        project.write_text(f'[project]\nname = "guardtrellis"\nversion = "{sdk}"\n')
        assert version.app_version(tmp_path) == app
