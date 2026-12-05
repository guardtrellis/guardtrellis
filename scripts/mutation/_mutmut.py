"""What scripts/mutation/run.py asks of mutmut itself. Runs in the mutation environment
(mutmut importable), from the workspace's sdk/ directory, whose setup.cfg run.py wrote;
prints one JSON object on stdout.

    _mutmut.py list               {"version": ..., "python": ..., "files": {path: [mutant, ...]}}
    _mutmut.py generate           {"generated": true}
    _mutmut.py results            {"files": {path: {mutant: verdict}}}
    _mutmut.py diff NAME [NAME...] {"diffs": {mutant: diff}}

`list` generates the mutants exactly as `mutmut run` does (same config, no coverage
filter) without running anything, so run.py can choose a sample first. `generate` writes
the mutated copy as `mutmut run` does first (which then finds it current), so `diff` can
check the equivalent mutants before any test runs. `results` reads the
verdicts mutmut stored, with mutmut's own names for its exit codes. Paths are relative to
sdk/.
"""

from __future__ import annotations

import contextlib
import json
import os
import platform
import sys
from pathlib import Path


def main(argv: list[str]) -> int:
    import mutmut
    from mutmut.utils.file_utils import walk_mutatable_files

    command, names = argv[0], argv[1:]
    if command == "list":
        from mutmut.mutation.file_mutation import mutate_file_contents
        from mutmut.utils.format_utils import get_mutant_name

        files = {}
        for path in sorted(walk_mutatable_files()):
            mutated = mutate_file_contents(str(path), Path(path).read_text(encoding="utf-8"), None, None)
            files[Path(path).as_posix()] = sorted(
                get_mutant_name(path, name) for name in mutated.mutant_names
            )
        out = {"version": mutmut.__version__, "python": platform.python_version(), "files": files}
    elif command == "generate":
        from mutmut.__main__ import create_mutants, store_lines_covered_by_tests
        from mutmut.configuration import config, get_mutants_dir
        from mutmut.mutation.trampoline import set_mutant_under_test
        from mutmut.utils.file_utils import copy_also_copy_files, copy_src_dir, setup_source_paths

        set_mutant_under_test("mutant_generation")
        with contextlib.redirect_stdout(sys.stderr):  # mutmut reports progress on stdout
            config()
            os.makedirs(get_mutants_dir(), exist_ok=True)
            copy_src_dir()
            copy_also_copy_files()
            setup_source_paths()
            store_lines_covered_by_tests()
            create_mutants(int(names[0]) if names else 1)
        out = {"generated": True}
    elif command == "results":
        from mutmut.mutation.data import SourceFileMutationData
        from mutmut.stats import status_by_exit_code

        results = {}
        for path in sorted(walk_mutatable_files()):
            data = SourceFileMutationData(path=path)
            data.load()
            results[Path(path).as_posix()] = {
                name: status_by_exit_code[code] for name, code in sorted(data.exit_code_by_key.items())
            }
        out = {"files": results}
    elif command == "diff":
        from mutmut.mutation.diff_apply import get_diff_for_mutant

        out = {"diffs": {name: get_diff_for_mutant(name) for name in names}}
    else:
        print(f"unknown command {command!r}", file=sys.stderr)
        return 2
    json.dump(out, sys.stdout, ensure_ascii=False)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
