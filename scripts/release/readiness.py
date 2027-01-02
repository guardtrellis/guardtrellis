"""Measure the two release dimensions for an unpublished PR test commit.

Use trusted copies of release-dry-run/release-manifest.json and evidence-robustness/
robustness.json from the same PR revision. The maintainer runs this locally. It reads
GitHub metadata via gh and public PyPI metadata. It never invokes a release workflow.

This is explicitly a pre-publication measurement. It cannot certify a release. Stop
using it once either the version or the tag exists. See docs/readiness-preview.md.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "evidence"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packaging"))
import check_version as versions  # noqa: E402
import gt_evidence as ev  # noqa: E402
import gt_targets  # noqa: E402
import robustness  # noqa: E402

REPO = "guardtrellis/guardtrellis"
# Every destination, including the managed settings and templates. A stand-in or
# missing build must not make the denominator smaller.
CHANNELS = frozenset(
    {
        "pypi",
        "github-release",
        "homebrew-tap",
        "winget-pkgs",
        "scoop-bucket",
        "vscode-marketplace",
        "open-vsx",
        "claude-code-marketplace",
        "cursor-marketplace",
        "codex-managed-config",
        "copilot-repository-template",
        "claude-code-managed-settings",
    }
)
LANGUAGES = {"python", "javascript-typescript", "actions"}


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ev.ProtocolViolation(message)


def read_json(path: Path) -> tuple[dict[str, Any], str]:
    require(not path.is_symlink() and path.is_file(), "expected a regular input file")
    with path.open("rb") as source:
        raw = source.read(2_000_001)
    require(len(raw) <= 2_000_000, "oversized input")
    return json.loads(raw), hashlib.sha256(raw).hexdigest()


def code_scanning_analyses(pr: int, github: Callable[..., Any]) -> list[dict[str, Any]]:
    """Read complete pages without counting an analysis twice."""
    page_size = 100
    path = f"code-scanning/analyses?ref=refs/pull/{pr}/merge&per_page={page_size}"
    # Follow GitHub's pagination in one bounded subprocess. A full last page
    # needs a separate empty-page check in case the next link went missing.
    pages = github(path, "--paginate", "--slurp")
    require(isinstance(pages, list) and bool(pages), "missing code-scanning results")
    scans: list[dict[str, Any]] = []
    seen: set[int] = set()
    for number, page in enumerate(pages, 1):
        require(
            isinstance(page, list)
            and len(page) <= page_size
            and (number == len(pages) or len(page) == page_size),
            "incomplete code-scanning results",
        )
        for scan in page:
            key = scan["id"]
            require(
                type(key) is int and key > 0 and key not in seen,
                "invalid or repeated code-scanning result",
            )
            seen.add(key)
            scans.append(scan)
    if len(pages[-1]) == page_size:
        require(
            github(f"{path}&page={len(pages) + 1}") == [], "missing code-scanning page"
        )
    # New analyses can shift the offset of every later page during a read.
    if len(pages[0]) == page_size:
        require(
            github(path) == pages[0], "code-scanning results moved during pagination"
        )
    return scans


def read_publication_state(pr: int, version: str) -> dict[str, Any]:
    """GET only. No tokens, alerts, response bodies or tool stderr in the output."""
    require(
        pr > 0 and bool(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version)),
        "invalid PR or version",
    )

    def get(*command: str) -> Any:
        result = subprocess.run(
            command, check=False, stdin=subprocess.DEVNULL, capture_output=True, timeout=60
        )
        require(result.returncode == 0, "cannot read registry or repository metadata")
        return json.loads(result.stdout)

    def github(path: str, *options: str) -> Any:
        return get(
            "gh",
            "api",
            "--hostname",
            "github.com",
            "--method",
            "GET",
            *options,
            f"repos/{REPO}/{path}",
        )

    pull = github(f"pulls/{pr}")
    require(
        pull["head"]["repo"]["full_name"] == REPO and pull["state"] == "open",
        "expected an open internal PR",
    )
    require(pull["number"] == pr and pull["base"]["repo"]["full_name"] == REPO, "wrong PR")
    tags = github(f"git/matching-refs/tags/v{version}")
    require(tags == [], "release tag or related ref exists, verify the actual deliveries")
    project = get(
        "curl",
        "-qfsS",
        "--proto",
        "=https",
        "--max-time",
        "45",
        "https://pypi.org/pypi/guardtrellis/json",
    )
    require(project["info"]["name"] == "guardtrellis", "wrong PyPI project")
    releases = project["releases"]
    require(
        isinstance(releases, dict) and bool(releases.get(project["info"]["version"])),
        "incomplete PyPI history",
    )
    require(version not in releases, "version found on PyPI, verify the actual deliveries")
    scans = code_scanning_analyses(pr, github)
    languages = set()
    for scan in scans:
        if scan["commit_sha"] == pull["merge_commit_sha"] and scan["tool"]["name"] == "CodeQL":
            require(not scan["error"], "code scanning reported an error")
            languages.update(
                s.removeprefix("language:")
                for s in scan["category"].split("/")
                if s.startswith("language:")
            )
    require(
        github(f"pulls/{pr}")["merge_commit_sha"] == pull["merge_commit_sha"],
        "the PR moved during the checks",
    )
    return {
        "commit": pull["merge_commit_sha"],
        "pr": pr,
        "pypi_version_absent": version,
        "tag_absent": f"v{version}",
        "codeql_languages": sorted(languages & LANGUAGES),
    }


def fuzz_count(report: dict[str, Any], thresholds: dict[str, Any]) -> int:
    """Recheck coverage against the same required targets as robustness.py."""
    require(report["metrics"]["fuzz_ok"] is True, "no successful fuzz evidence")
    fuzz = report["details"]["fuzz"]
    for group in ("fuzz_targets", "hostile_content"):
        counts = fuzz[group]["counts"]
        require(
            fuzz[group]["ok"] is True
            and type(counts["total"]) is int
            and type(counts["passed"]) is int
            and counts["total"] == counts["passed"] > 0
            and all(counts[k] == 0 for k in ("error", "failed", "skipped", "xfailed", "xpassed")),
            "incomplete fuzz cases",
        )
    expected = robustness.hypothesis_rows(robustness.FUZZ_FILE, robustness.FUZZ_TARGETS)
    policy = thresholds["property_tests"]
    rows = fuzz["hypothesis"]["tests"]
    require(len(rows) == len(expected), "missing or duplicate fuzz targets")
    for row in rows:
        key = (*row["test"].split("::"), row["host"])
        require(key in expected, "unexpected fuzz target")
        expected.remove(key)
        require(
            row["outcome"] == "passed"
            and row["example_database"] is False
            and row["seed"] == policy["seed"]
            and type(row["max_examples"]) is int
            and row["max_examples"] >= policy["min_examples"]
            and type(row["valid_examples"]) is int
            and row["valid_examples"] >= policy["min_examples"],
            "incomplete fuzz run",
        )
    return len(rows)


def inspect_manifest(manifest: dict[str, Any], version: str, root: Path) -> dict[str, int]:
    require(
        manifest["schema"] == 1
        and manifest["mode"] == "dry-run"
        and manifest["version"] == version
        and manifest["published"] is False
        and manifest["version_agreement"]["result"] == "passed"
        and manifest["result"] == "incomplete"
        and manifest["counts"]["failed"] == 0,
        "expected the unpublished, incomplete PR dry run for VERSION",
    )
    rows = manifest["artifacts"]
    states = ("passed", "failed", "not run", "not built", "stand-in")
    counts = {k: sum(row["result"] == k for row in rows) for k in states}
    require(
        counts == manifest["counts"] and sum(counts.values()) == len(rows),
        "inconsistent dry-run counts",
    )
    require(len(rows) == len({r["artifact"] for r in rows}), "duplicate artifacts")
    require(
        {s for r in rows for s in r["stores"]} == CHANNELS,
        "release destinations changed",
    )
    config = gt_targets.load(root / "packaging/targets.toml")
    extension = json.loads((root / "arms/vscode/package.json").read_text(encoding="utf-8"))["name"]
    items = {r["artifact"]: r for r in rows}
    sdk = versions.sdk_version(root, version)
    packages = {f"guardtrellis-{sdk}-py3-none-any.whl", f"guardtrellis-{sdk}.tar.gz"}
    for target in config.targets.values():
        archive = config.archive_name(version, target.name)
        packages.add(archive)
        packages.add(
            config.section("vsix")["name"].format(
                extension=extension, vscode_target=target.vscode_target, version=version
            )
        )
        if target.os == "darwin":
            pkg = config.section("macos_pkg")["name"].format(version=version, target=target.name)
            require(items[pkg]["result"] == "not built", "inspect the macOS package separately")
        if target.is_windows:
            require(
                items[archive]["result"] == "not built", "inspect the Windows binary separately"
            )
    require(
        items["trusted_root.jsonl"]["stand_in"] is True, "verify actual attestations separately"
    )
    inventories = {r["artifact"]: r for r in rows if r["kind"] == "sbom"}
    expected = {config.sbom_name(name) for name in packages}
    require(
        packages <= items.keys() and inventories.keys() == expected, "incomplete inventory plan"
    )
    passed = [r for r in inventories.values() if r["result"] == "passed" and r["stand_in"] is False]
    local = sum("local build" in r["origin"] for r in passed)
    require(
        len(passed) - local < len(expected),
        "complete inventory needs release verification",
    )
    return {"planned": len(expected), "passed": len(passed), "from_local_build": local}


def measure(
    pr: int, manifest_path: Path, robustness_path: Path, root: Path
) -> dict[str, dict[str, Any]]:
    sha = ev.checkout(root)
    version = (root / "VERSION").read_text(encoding="utf-8").strip()
    manifest, manifest_hash = read_json(manifest_path)
    report, robustness_hash = read_json(robustness_path)
    require(manifest["commit"] == report["commit"] == sha, "inputs must name this checkout")
    limits = ev.load_thresholds(root / "gates/thresholds.toml")
    day = dt.date.fromisoformat(report["measured_on"])
    require(
        0 <= (ev.today() - day).days <= limits["evidence"]["max_age_days"],
        "invalid evidence age",
    )
    inventory = inspect_manifest(manifest, version, root)
    targets = fuzz_count(report, limits)
    state = read_publication_state(pr, version)
    require(state["commit"] == sha == ev.checkout(root), "the PR or checkout moved")
    # This preview has no publisher provenance, signed candidate, or
    # complete inventory. Account access and older releases cannot fill the gaps.
    checks = {
        "trusted_publishing": False,
        "attestations": False,
        "macos_signed": False,
        "windows_signed": False,
        "sbom": False,
        "code_scanning": set(state["codeql_languages"]) == LANGUAGES,
        "fuzzing": True,
    }
    common = {
        "scope": "unpublished PR preview only",
        "version": version,
        "release_manifest_sha256": manifest_hash,
        "registry_check_on": ev.today().isoformat(),
        "publication_state": state,
    }
    security = {
        **common,
        "robustness_sha256": robustness_hash,
        "fuzz_targets": targets,
        "sboms": inventory,
        "unverified": {
            "trusted_publishing": "No PyPI files with provenance for this version",
            "attestations": "The trust root is a stand-in",
            "macos_signed": "macOS packages are absent",
            "windows_signed": "Windows archive is absent",
            "sbom": "The inventory set includes missing or local builds",
        },
    }
    if not checks["code_scanning"]:
        security["unverified"]["code_scanning"] = "No complete CodeQL run for this test commit"
    distribution = {
        **common,
        "planned": sorted(CHANNELS),
        "published": [],
        "basis": (
            "No PyPI version or official version tag. No verified deliveries. "
            "Unofficial listings are outside this count."
        ),
    }
    return {
        "release_security": ev.envelope(checks, security, measured_on=day, sha=sha),
        "distribution": ev.envelope(
            {"channels_planned": len(CHANNELS), "channels_published": 0},
            distribution,
            measured_on=ev.today(),
            sha=sha,
        ),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=ev.ROOT)
    parser.add_argument("--pr", required=True, type=int)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--robustness", required=True, type=Path)
    parser.add_argument("--out-dir", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        require(
            not args.out_dir.exists() and not args.out_dir.is_symlink(),
            "use a new output directory",
        )
        reports = measure(args.pr, args.manifest, args.robustness, args.root.resolve())
        args.out_dir.mkdir()
        for name, report in reports.items():
            ev.write_json(args.out_dir / f"{name}.json", report)
            print(f"preview {name}: {report['metrics']}")
    except ev.ProtocolViolation as error:
        print(f"preview: {error}", file=sys.stderr)
        return 2
    except (
        OSError,
        ValueError,
        TypeError,
        AttributeError,
        KeyError,
        subprocess.SubprocessError,
    ):
        print("preview: invalid input or metadata request failed", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
