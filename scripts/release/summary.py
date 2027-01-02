#!/usr/bin/env python3
"""A Markdown summary of a release dry run's release-manifest.json (for the job summary).

python scripts/release/summary.py DIR/release-manifest.json >> "$GITHUB_STEP_SUMMARY"
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def markdown(manifest: dict[str, Any]) -> str:
    lines = [
        f"### Release dry run{' (--release)' if manifest['mode'] == 'release' else ''} "
        f"{manifest['version']}: {manifest['result']}",
        "",
        "Nothing was published. " + ", ".join(f"{n} {k}" for k, n in manifest["counts"].items()),
        "",
        "| Artifact | Result | Origin | Validators | Note |",
        "| --- | --- | --- | --- | --- |",
    ]
    for item in manifest["artifacts"]:
        validators = ", ".join(f"{v['validator']}: {v['result']}" for v in item["validators"])
        result = item["result"]
        if result == "stand-in":
            result = "**stand-in** (not publishable)"
        lines.append(
            f"| `{_cell(item['artifact'])}` | {result} | {_cell(item.get('origin') or '')} "
            f"| {_cell(validators)} | {_cell(item['note'])} |"
        )
    if manifest["reasons"]:
        lines += ["", "**Why it is not passed**", ""]
        lines += [f"- {_cell(reason)}" for reason in manifest["reasons"]]
    if manifest["blockers"]:
        lines += ["", "**Owner items before a real release**", ""]
        lines += [f"- {_cell(blocker)}" for blocker in manifest["blockers"]]
    return "\n".join(lines) + "\n"


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: summary.py release-manifest.json", file=sys.stderr)
        return 2
    manifest = json.loads(Path(argv[0]).read_text(encoding="utf-8"))
    sys.stdout.write(markdown(manifest))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
