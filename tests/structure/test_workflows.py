"""Every workflow passes the pinned actionlint, which fires on planted mistakes
(scripts/check_workflows.py)."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest
from gt_structure_helpers import ROOT, skip_or_fail

GOOD = """\
name: good
on: [pull_request]
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo "fine"
"""

# The two environments PyPI's trusted publisher names, in both forms GitHub accepts.
RELEASE = """\
name: release
on: [workflow_dispatch]
permissions:
  contents: read
jobs:
  testpypi:
    runs-on: ubuntu-latest
    environment:
      name: testpypi
    steps:
      - run: echo "publish"
  pypi:
    runs-on: ubuntu-latest
    environment: pypi
    steps:
      - run: echo "publish"
"""


@pytest.fixture(scope="module")
def tools(workflows) -> Path:
    directory = workflows.tools_dir()
    try:
        workflows.fetch(workflows._pinned(workflows.ACTIONLINT, "actionlint"), directory)
        workflows.fetch(workflows._pinned(workflows.SHELLCHECK, "shellcheck"), directory)
    except workflows.ToolError as error:
        skip_or_fail(f"cannot get the pinned tools: {error}")
    return directory


def make_root(tmp_path: Path, files: dict[str, str]) -> Path:
    """A repository with these workflows (a name with a / is a path from the root) and,
    unless given, a good release.yml."""
    root = tmp_path / "repo"
    for name, content in {"release.yml": RELEASE, **files}.items():
        path = root / name if "/" in name else root / ".github" / "workflows" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    return root


def run(workflows, root: Path, tools: Path, capsys) -> tuple[int, str]:
    code = workflows.main(["--root", str(root), "--tools-dir", str(tools)])
    captured = capsys.readouterr()
    return code, captured.out + captured.err


def test_the_repository_workflows_pass(workflows, tools, capsys):
    code, out = run(workflows, ROOT, tools, capsys)
    assert code == 0, out
    assert "workflow(s) clean" in out


def test_a_good_workflow_passes(workflows, tmp_path, tools, capsys):
    code, out = run(workflows, make_root(tmp_path, {"good.yml": GOOD}), tools, capsys)
    assert code == 0, out


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (
            GOOD.replace("runs-on: ubuntu-latest", "runs-on: ubuntu-latest\n    timeout: 5"),
            "unexpected key",
        ),
        (
            GOOD.replace('echo "fine"', "echo ${{ github.event.pull_request.title }}"),
            "potentially untrusted",
        ),
        (GOOD.replace('echo "fine"', "echo ${{ matrix.nope }}"), 'property "nope" is not defined'),
        (GOOD.replace('echo "fine"', "cd $HOME/x && rm -rf $DIR"), "shellcheck"),
        (GOOD.replace("on: [pull_request]", "on: [pull_requests]"), "unknown Webhook event"),
    ],
    ids=["unknown-key", "script-injection", "undefined-matrix", "shellcheck", "unknown-event"],
)
def test_a_planted_mistake_fails(workflows, tmp_path, tools, capsys, content, message):
    root = make_root(tmp_path, {"good.yml": GOOD, "bad.yaml": content})
    code, out = run(workflows, root, tools, capsys)
    assert code == 1, out
    assert "bad.yaml" in out and message in out, out


@pytest.mark.parametrize(
    ("uses", "ok"),
    [
        ("actions/checkout@v7", False),
        ("actions/checkout@main", False),
        ("actions/checkout@3d3c42e", False),
        ("actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1", True),
        ("github/codeql-action/init@3d3c42e5aac5ba805825da76410c181273ba90b1", True),
        ("./.github/actions/local", True),
    ],
)
def test_actions_must_be_pinned_to_a_commit(workflows, tmp_path, tools, capsys, uses, ok):
    # Review 1, N11: a tag or branch can be moved under the workflow.
    content = GOOD.replace('- run: echo "fine"', f"- uses: {uses}")
    code, out = run(workflows, make_root(tmp_path, {"pin.yml": content}), tools, capsys)
    if ok:
        assert "not pinned" not in out, out
    else:
        assert code == 1 and "pin.yml:9: uses: not pinned to a 40-hex commit SHA" in out, out


@pytest.mark.parametrize(
    "where", ["sdk/.github/workflows/ci.yml", "arms/vscode/.github/workflows/checks.yaml"]
)
def test_a_workflow_below_the_top_level_fails(workflows, tmp_path, tools, capsys, where):
    # GitHub runs only the top level's: the SDK import left release.yml inert in sdk/.github.
    code, out = run(workflows, make_root(tmp_path, {"good.yml": GOOD, where: GOOD}), tools, capsys)
    assert code == 1 and f"{where}: below the top level" in out, out


def test_the_copilot_template_and_ignored_trees_may_hold_workflows(
    workflows, tmp_path, tools, capsys
):
    nested = {
        "arms/copilot/templates/.github/workflows/copilot-setup-steps.yml": GOOD,
        "arms/vscode/node_modules/pkg/.github/workflows/ci.yml": GOOD,
        "sdk/.venv/lib/pkg/.github/workflows/ci.yml": GOOD,
    }
    code, out = run(workflows, make_root(tmp_path, {"good.yml": GOOD, **nested}), tools, capsys)
    assert code == 0, out


@pytest.mark.parametrize(
    ("release", "message"),
    [
        (None, "missing"),
        (
            RELEASE.replace("name: testpypi", "name: test-pypi"),
            "no job uses the environment testpypi",
        ),
        (RELEASE.replace("    environment: pypi\n", ""), "no job uses the environment pypi "),
    ],
    ids=["missing", "renamed-environment", "no-environment"],
)
def test_the_pypi_release_workflow_must_keep_its_name_and_environments(
    workflows, tmp_path, tools, capsys, release, message
):
    root = make_root(tmp_path, {"good.yml": GOOD, "release.yml": release or GOOD})
    if release is None:
        (root / ".github" / "workflows" / "release.yml").unlink()
    code, out = run(workflows, root, tools, capsys)
    assert code == 1 and f".github/workflows/release.yml: {message}" in out, out


def test_linting_named_files_skips_the_layout(workflows, tmp_path, tools, capsys):
    root = make_root(tmp_path, {"good.yml": GOOD, "sdk/.github/workflows/ci.yml": GOOD})
    (root / ".github" / "workflows" / "release.yml").unlink()
    good = root / ".github" / "workflows" / "good.yml"
    code = workflows.main(["--root", str(root), "--tools-dir", str(tools), str(good)])
    assert code == 0, capsys.readouterr().out


def test_the_binary_is_replaced_not_rewritten_in_place(workflows, tools):
    # Review 1, N10: a run executing the cached binary must not see it truncated.
    asset = workflows._pinned(workflows.ACTIONLINT, "actionlint")
    first = workflows.fetch(asset, tools)
    inode = first.stat().st_ino
    second = workflows.fetch(asset, tools)
    assert second == first and second.stat().st_ino != inode


def test_no_workflows_fails_closed(workflows, tmp_path, tools, capsys):
    (tmp_path / "repo").mkdir()
    code, out = run(workflows, tmp_path / "repo", tools, capsys)
    assert code == 2 and "no workflow files" in out


def test_a_tampered_archive_is_refused(workflows, tmp_path):
    asset = workflows.Asset("https://example.invalid/tool.tar.gz", "0" * 64, "tool")
    archive = tmp_path / "tool.tar.gz"
    archive.write_bytes(b"not the pinned archive")
    with pytest.raises(workflows.ToolError, match="pinned"):
        workflows.fetch(asset, tmp_path)
    assert not archive.exists(), "a bad download must not stay in the cache"


def test_every_pin_is_a_sha256(workflows):
    for table in (workflows.ACTIONLINT, workflows.SHELLCHECK):
        for asset in table.values():
            assert len(asset.sha256) == 64 and int(asset.sha256, 16) >= 0
            assert asset.url.startswith("https://github.com/")
    assert len({a.sha256 for a in workflows.ACTIONLINT.values()}) == len(workflows.ACTIONLINT)


def test_the_cached_archives_match_their_pins(workflows, tools):
    for table in (workflows.ACTIONLINT, workflows.SHELLCHECK):
        asset = workflows._pinned(table, "tool")
        archive = tools / asset.url.rsplit("/", 1)[1]
        assert hashlib.sha256(archive.read_bytes()).hexdigest() == asset.sha256
