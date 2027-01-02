#!/usr/bin/env python3
"""Write the SBOM of each unsigned archive for release-rehearsal.yml.

    python scripts/release/rehearsal_sboms.py DIR    # DIR holds binaries.yml's artifacts

A release writes them in scripts/platform_release.py, after signing. Each archive is checked
against its build manifest and unpacked first, as there.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import platform_release as release  # noqa: E402


def main(directory: Path) -> None:
    for name in release.CONFIG.targets:
        archive = directory / release.CONFIG.archive_name(release.VERSION, name)
        with tempfile.TemporaryDirectory() as scratch:
            document = release.gt_sbom.python_sbom(
                release.ROOT / "sdk/uv.lock",
                archive,
                release.VERSION,
                target=name,
                python=release.BUILD_PYTHON,
                pyinstaller=True,
                build=release.unpack(directory, name, Path(scratch) / "archive"),
            )
        out = directory / release.CONFIG.sbom_name(archive.name)
        out.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
        print(out.name)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
