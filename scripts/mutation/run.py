#!/usr/bin/env python3
"""Mutation testing of the gate's `[mutation]` targets with mutmut; writes a mutation report.

The targets come from gates/thresholds.toml (`[mutation] targets`) and nothing else is
mutated. The run never touches the checkout: its tracked files are copied into a new work
directory, mutmut is configured there for exactly the targets (setup.cfg, written here),
and its mutants live beside the copy's sdk/ (`sdk-mutants/`) so every path the tests take
from their own location still reaches the repo's docs/, tests/ and gates/.

mutmut gives each mutant only the tests that reach the mutated function: it runs the SDK
suite once with every target function instrumented, records which tests call which
function, and then runs each mutant against those tests alone (`-x`, in a forked worker).
Before the mutants it runs those tests unmutated (they must pass) and once with every
mutant forced to fail (they must fail).

    # Locally: the documented sample (scripts/evidence/gt_mutation.py), on a clean commit
    uv run --frozen --project sdk --group mutation python scripts/mutation/run.py --method sample --out /tmp/mutation.json
    # CI: every mutant, in shards, then one report
    python scripts/mutation/run.py --method full --shard 0/4 --out shard-0.json
    python scripts/mutation/run.py merge --out mutation.json shard-*.json

`--python` is the interpreter of an environment with the SDK's dev dependencies and
mutmut (default: this one); its `mutmut` command must sit beside it. The report holds the
commit, whether the tree was clean, the targets, every mutant's name by file, the verdicts
of the mutants this run measured, the equivalent mutants (scripts/mutation/equivalents.toml)
and the tests deselected for the run (DESELECTED below). The surviving mutants' diffs go to
--survivors (default: survivors.txt in the work directory), never into the report.

`scripts/evidence/code_quality.py --mutation REPORT` takes mutation_score from a report
only if it is complete, measured the checked-out commit on a clean tree, and is a full run
or exactly the documented sample. Exit status: 0 the report was written, 2 the run broke
its protocol (no report). Linux and macOS only (mutmut forks its workers).
"""

from __future__ import annotations

import argparse
import functools
import json
import os
import shutil
import subprocess
import sys
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "evidence"))
import gt_evidence as ev  # noqa: E402
import gt_mutation as gm  # noqa: E402

HELPER = Path(__file__).resolve().with_name("_mutmut.py")
EQUIVALENTS = Path(__file__).resolve().with_name("equivalents.toml")
# mutmut's copy of sdk/, beside it: tests that find the repo root as parents[n] of their
# own file still find it.
MUTANTS_DIR = "../sdk-mutants"
# Tests left out of every mutation run (stats, clean, forced-fail and mutant runs), with
# why: only tests that cannot pass against mutmut's instrumented copy of the SDK. Each still
# runs in the normal suite. None of them can kill a mutant anyway: mutmut credits a test
# only with the calls it makes in its own process, never a child's.
_READS_SOURCE = (
    "reads the SDK's source with ast, and in a mutation run that source is mutmut's "
    "instrumented copy (trampolines), not the SDK's code"
)
_CHILD_DIGEST = (
    "its child process imports the installed SDK, not mutmut's copy that the test process "
    "imports, so the SDK source digests they exchange never match"
)
_ORDER_DEPENDENT = (
    "draws its value from the module's seeded RNG at run time, so the value depends on which "
    "tests ran before it; in mutmut's subsets some draws are values the scanner allows, which "
    "fails the unmutated code"
)
DESELECTED: dict[str, str] = {
    "tests/test_documented_examples.py::"
    "test_a_real_password_with_a_placeholder_word_attached_is_still_found": _ORDER_DEPENDENT,
    "tests/test_documented_examples.py::"
    "test_a_real_value_inside_placeholder_words_is_still_found": _ORDER_DEPENDENT,
    "tests/test_documented_examples.py::"
    "test_an_aws_secret_with_the_example_word_but_not_the_published_value_is_found": _ORDER_DEPENDENT,
    "tests/test_detector_catalogue.py::"
    "test_every_code_the_sdk_can_emit_is_catalogued_and_nothing_else_is": _READS_SOURCE,
    "tests/test_privacy.py::test_the_sdk_has_no_network_or_process_code_outside_the_allowlist": _READS_SOURCE,
    "tests/test_detector_delivery_evaluation.py::"
    "test_native_cell_completes_reaps_and_keeps_all_64_observations": _CHILD_DIGEST,
    "tests/test_retrieval_tool_policy_evaluation.py::"
    "test_cleanup_failure_retains_the_confirmed_reap_state_and_validated_row": _CHILD_DIGEST,
    "tests/test_stripe_comparison.py::"
    "test_native_comparison_child_has_exact_policy_attribution": _CHILD_DIGEST,
    "tests/test_stripe_key_evaluation.py::test_native_child_keeps_all_observations_and_reaps": _CHILD_DIGEST,
    "tests/test_stripe_key_evaluation.py::"
    "test_native_cleanup_control_requires_observed_timeout_and_reaping": _CHILD_DIGEST,
}


class Workspace:
    """A copy of the checkout's tracked files, configured for mutmut."""

    def __init__(self, work: Path) -> None:
        self.repo = work / "repo"
        self.sdk = self.repo / "sdk"

    def copy(self, root: Path) -> None:
        listed = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z"], capture_output=True, check=False, timeout=120
        )
        if listed.returncode != 0:
            raise ev.ProtocolViolation("git ls-files failed: cannot copy the checkout")
        for raw in listed.stdout.split(b"\0"):
            if not raw:
                continue
            relative = os.fsdecode(raw)
            source, target = root / relative, self.repo / relative
            if not source.is_symlink() and not source.is_file():
                continue  # deleted in the working tree; the report says the tree was not clean
            target.parent.mkdir(parents=True, exist_ok=True)
            if source.is_symlink():
                os.symlink(os.readlink(source), target)
            else:
                shutil.copy2(source, target)

    def configure(self, targets: Sequence[str]) -> None:
        """setup.cfg's [mutmut] section, the only mutmut configuration the run reads."""
        pyproject = (self.sdk / "pyproject.toml").read_text(encoding="utf-8")
        if "[tool.mutmut]" in pyproject or (self.sdk / "setup.cfg").exists():
            raise ev.ProtocolViolation(
                "sdk/pyproject.toml or sdk/setup.cfg configures mutmut; run.py is its only configuration"
            )
        only = []
        for target in targets:
            if not target.startswith("sdk/src/"):
                raise ev.ProtocolViolation(f"mutation target {target} is not in the SDK's source")
            path = self.repo / target
            relative = target.removeprefix("sdk/")
            if path.is_dir():
                only.append(f"{relative}/*")
            elif path.is_file() and relative.endswith(".py"):
                only.append(relative)
            else:
                raise ev.ProtocolViolation(f"mutation target {target} does not exist")
        also_copy = sorted(p.name for p in self.sdk.iterdir() if p.name not in ("src", "setup.cfg"))
        pytest_args = ["-p", "no:cacheprovider"]
        for node in DESELECTED:
            pytest_args += ["--deselect", node]

        def lines(values: Sequence[str]) -> str:
            return "".join(f"\n    {value}" for value in values)

        (self.sdk / "setup.cfg").write_text(
            "[mutmut]\n"
            "source_paths = src\n"
            f"only_mutate ={lines(only)}\n"
            f"mutants_dir = {MUTANTS_DIR}\n"
            f"also_copy ={lines(also_copy)}\n"
            "pytest_add_cli_args_test_selection =\n    tests\n"
            f"pytest_add_cli_args ={lines(pytest_args)}\n"
            "use_git_change_detection = false\n",
            encoding="utf-8",
        )


def _environment(work: Path) -> dict[str, str]:
    env = dict(os.environ)
    for key in ev.UNSET_FOR_PYTEST:
        env.pop(key, None)
    # Nothing under the work directory is a git repository, and git must not find one above.
    ceiling = os.pathsep.join(filter(None, [str(work.parent), env.get("GIT_CEILING_DIRECTORIES", "")]))
    env.update({"GT_REQUIRE_SPEC": "1", "PYTHONDONTWRITEBYTECODE": "1", "GIT_CEILING_DIRECTORIES": ceiling})
    return env


def worker_memory(total: int, workers: int) -> int:
    """The bytes one mutant may use: an equal share of most of the machine's memory. A mutant
    can loop for ever and keep storing what it reads. mutmut ends it by CPU time, and two of
    them had filled a 16 GB runner before that, which ended the whole run."""
    return max(3 << 30, total * 4 // 5 // max(1, workers))


def _limit_memory(size: int) -> None:
    """Runs in the mutmut process before it starts; its workers inherit the limit. Past it a
    mutant gets a MemoryError, fails its test and is killed."""
    import resource

    hard = resource.getrlimit(resource.RLIMIT_AS)[1]
    size = size if hard == resource.RLIM_INFINITY else min(size, hard)
    resource.setrlimit(resource.RLIMIT_AS, (size, size))


def _memory_limit(workers: int) -> Callable[[], None] | None:
    if sys.platform != "linux":  # macOS refuses an address-space limit (EINVAL)
        return None
    total = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
    return functools.partial(_limit_memory, worker_memory(total, workers))


def helper(python: str, workspace: Workspace, env: dict[str, str], *args: str) -> dict[str, Any]:
    done = subprocess.run(
        [python, "-I", "-B", str(HELPER), *args],
        cwd=workspace.sdk,
        env=env,
        capture_output=True,
        check=False,
    )
    if done.returncode != 0:
        sys.stderr.write(done.stderr.decode(errors="replace")[-4000:])
        raise ev.IncompleteResult(f"mutmut helper {args[0]} exited {done.returncode}")
    try:
        data = json.loads(done.stdout)
    except ValueError:
        raise ev.IncompleteResult(f"mutmut helper {args[0]} wrote no JSON") from None
    if not isinstance(data, dict):
        raise ev.IncompleteResult(f"mutmut helper {args[0]} wrote no JSON object")
    return data


def _head(root: Path) -> tuple[str, bool]:
    head = (ev._git(root, "rev-parse", "--verify", "HEAD") or "").strip()
    if not ev.SHA.fullmatch(head):
        raise ev.ProtocolViolation("not a git checkout: the commit measured cannot be named")
    status = ev._git(root, "status", "--porcelain=v1", "--untracked-files=all")
    if status is None:
        raise ev.ProtocolViolation("git status failed")
    return head, not status.strip()


def _parse_shard(text: str) -> tuple[int, int]:
    index, _, count = text.partition("/")
    try:
        i, n = int(index), int(count)
    except ValueError:
        raise argparse.ArgumentTypeError(f"--shard takes INDEX/COUNT, got {text!r}") from None
    if not 0 <= i < n:
        raise argparse.ArgumentTypeError(f"shard {i} of {n} does not exist")
    return i, n


def _claim(path: Path) -> None:
    if path.is_symlink() or path.exists():
        raise ev.ProtocolViolation(f"{path} exists; name a new path")


def measure(args: argparse.Namespace) -> int:
    root = args.root.resolve()
    targets = list(ev.load_thresholds(root / "gates" / "thresholds.toml")["mutation"]["targets"])
    _claim(args.out)
    head, clean = _head(root)
    if not clean:
        print("mutation: the tree has uncommitted changes; the report cannot be evidence", file=sys.stderr)
    python = args.python
    mutmut = Path(python).parent / "mutmut"
    if not mutmut.is_file():
        raise ev.ProtocolViolation(f"no mutmut beside {python}")
    work = ev.work_dir(args.work, "gt-mutation-")
    workspace = Workspace(work)
    workspace.copy(root)
    workspace.configure(targets)
    env = _environment(work)
    equivalents = gm.load_equivalents(EQUIVALENTS)

    listing = helper(python, workspace, env, "list")
    population = {f"sdk/{path}": names for path, names in sorted(listing["files"].items()) if names}
    for path in population:
        if gm.target_of(path, targets) is None:
            raise ev.ProtocolViolation(f"mutmut mutated {path}, outside the targets")
    if args.method == "full":
        chosen = sorted(name for names in population.values() for name in names)
    else:
        sample = gm.stratified_sample(population)
        chosen = sorted(name for names in sample.values() for name in names)
    index, count = args.shard
    names = gm.shard(chosen, index, count) if count > 1 else chosen
    stale = sorted(n for n in equivalents if not any(n in names_ for names_ in population.values()))
    if stale:
        raise ev.ProtocolViolation(
            f"equivalents.toml lists {len(stale)} mutants mutmut no longer makes "
            f"(e.g. {stale[0]}): review them"
        )
    print(
        f"mutation: {sum(len(v) for v in population.values())} mutants in {len(population)} files; "
        f"measuring {len(names)} ({args.method}, shard {index}/{count}) at {head[:12]}",
        flush=True,
    )

    # The equivalent mutants are checked before any test runs: a stale entry stops the run
    # here, not after hours of mutants.
    in_run = sorted(n for n in equivalents if n in set(names))
    if in_run:
        helper(python, workspace, env, "generate", str(args.max_children))
        diffs = helper(python, workspace, env, "diff", *in_run)["diffs"]
        for name in in_run:
            if tuple(gm.diff_lines(diffs[name])) != equivalents[name].change:
                raise ev.ProtocolViolation(
                    f"equivalents.toml: {name} now makes a different change; review it"
                )

    log = work / "mutmut.log"
    argv = [str(mutmut), "run", "--max-children", str(args.max_children)]
    if args.method == "sample" or count > 1:
        argv += names
    started = time.monotonic()
    with log.open("wb") as handle:
        status = subprocess.run(
            argv,
            cwd=workspace.sdk,
            env=env,
            stdout=handle,
            stderr=subprocess.STDOUT,
            preexec_fn=_memory_limit(args.max_children),
        ).returncode
    seconds = round(time.monotonic() - started, 1)
    if status != 0:
        tail = log.read_text(encoding="utf-8", errors="replace")[-6000:]
        sys.stderr.write(tail)
        raise ev.IncompleteResult(f"mutmut run exited {status} after {seconds} s (log: {log})")

    results = helper(python, workspace, env, "results")["files"]
    for path, names_ in population.items():
        stored = results.get(path.removeprefix("sdk/"), {})
        if sorted(stored) != names_:
            raise ev.IncompleteResult(f"mutmut's mutants of {path} differ from the listing")
    verdict_of = {name: v for stored in results.values() for name, v in stored.items()}
    verdicts = {name: verdict_of[name] for name in names}
    unfinished = sum(1 for v in verdicts.values() if v in gm.INCOMPLETE)
    if unfinished:
        # mutmut exits 0 when it is interrupted: the verdicts say whether it finished.
        raise ev.IncompleteResult(f"{unfinished} mutants have no verdict: mutmut stopped early")

    for name in in_run:
        if verdicts[name] != "survived":
            raise ev.ProtocolViolation(
                f"equivalents.toml: {name} is {verdicts[name]}, so it is not equivalent"
            )
        verdicts[name] = gm.EQUIVALENT

    report: dict[str, Any] = {
        "version": gm.REPORT_VERSION,
        "tool": {"name": gm.TOOL, "version": listing["version"]},
        "commit": head,
        "clean": clean,
        "targets": targets,
        "method": args.method,
        "sample": (
            {"seed": gm.SAMPLE_SEED, "size": gm.SAMPLE_SIZE, "min_per_file": gm.MIN_PER_FILE}
            if args.method == "sample"
            else None
        ),
        "population": population,
        "verdicts": dict(sorted(verdicts.items())),
        "equivalents": {name: equivalents[name].reason for name in in_run},
        "deselected_tests": dict(DESELECTED),
        "run": {
            "seconds": seconds,
            "max_children": args.max_children,
            "python": listing["python"],
            "platform": sys.platform,
            "shard": {"index": index, "count": count},
            "shards": 1,
        },
    }
    ev.write_json(args.out, report)

    survivors = sorted(n for n, v in verdicts.items() if v in gm.UNDETECTED)
    survivors_path = args.survivors or work / "survivors.txt"
    if survivors:
        texts = helper(python, workspace, env, "diff", *survivors)["diffs"]
        with survivors_path.open("w", encoding="utf-8") as handle:
            for name in survivors:
                handle.write(f"# {name}: {verdicts[name]}\n{texts[name]}\n\n")
    summarize(report)
    print(f"mutation: report {args.out}; {len(survivors)} not detected ({survivors_path}); {seconds} s")
    return 0


def summarize(report: dict[str, Any]) -> None:
    try:
        result = gm.score(report)
    except ev.ProtocolViolation as error:
        print(f"mutation: no score ({error})")
        return
    for target in report["targets"]:
        t = result.target_tallies[target]
        print(
            f"  {target}: {result.targets[target]:.3f} "
            f"({t.detected} detected, {t.undetected} not, {t.equivalent} equivalent, "
            f"of {t.measured} measured)"
        )
    error = f" ± {1.96 * result.standard_error:.3f}" if result.standard_error else ""
    print(f"  overall: {result.overall:.3f}{error}  {result.by_verdict}")


SHARED = (
    "version",
    "tool",
    "commit",
    "clean",
    "targets",
    "method",
    "sample",
    "population",
    "deselected_tests",
)


def merge(args: argparse.Namespace) -> int:
    _claim(args.out)
    reports = [gm.load_report(path) for path in args.reports]
    first = reports[0]
    for other in reports[1:]:
        for key in SHARED:
            if other.get(key) != first.get(key):
                raise ev.ProtocolViolation(f"the shards differ in {key}")
    count = first["run"]["shard"]["count"]
    indices = sorted(r["run"]["shard"]["index"] for r in reports)
    if indices != list(range(count)) or any(r["run"]["shard"]["count"] != count for r in reports):
        raise ev.ProtocolViolation(f"need each of the {count} shards exactly once, got {indices}")
    verdicts: dict[str, str] = {}
    equivalents: dict[str, str] = {}
    for r in reports:
        if set(verdicts) & set(r["verdicts"]):
            raise ev.ProtocolViolation("two shards measured the same mutant")
        verdicts.update(r["verdicts"])
        equivalents.update(r["equivalents"])
    merged = {key: first[key] for key in SHARED}
    merged.update(
        verdicts=dict(sorted(verdicts.items())),
        equivalents=dict(sorted(equivalents.items())),
        run={
            "seconds": max(r["run"]["seconds"] for r in reports),
            "max_children": first["run"]["max_children"],
            "python": first["run"]["python"],
            "platform": first["run"]["platform"],
            "shard": {"index": 0, "count": 1},
            "shards": count,
        },
    )
    if set(verdicts) != gm.selection(merged):
        raise ev.ProtocolViolation("the shards do not cover the run's mutants exactly")
    ev.write_json(args.out, merged)
    summarize(merged)
    print(f"mutation: merged {count} shards into {args.out}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command")
    merging = sub.add_parser("merge", help="merge the shards of one run into one report")
    merging.add_argument("--out", type=Path, required=True)
    merging.add_argument("reports", type=Path, nargs="+")
    parser.add_argument("--method", choices=gm.METHODS)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--shard", type=_parse_shard, default=(0, 1), help="INDEX/COUNT (default 0/1)")
    parser.add_argument(
        "--python", default=sys.executable, help="interpreter with the SDK's dev deps and mutmut"
    )
    parser.add_argument(
        "--max-children", type=int, default=os.cpu_count() or 2, help="parallel mutant workers"
    )
    parser.add_argument("--work", type=Path, help="where to make the run's work directory (default: temp)")
    parser.add_argument(
        "--survivors", type=Path, help="the undetected mutants' diffs (default: in the work dir)"
    )
    parser.add_argument("--root", type=Path, default=ROOT, help="the checkout (default: this one)")
    args = parser.parse_args(argv)
    ev.reset_interrupt()
    try:
        if args.command == "merge":
            return merge(args)
        if args.method is None or args.out is None:
            parser.error("--method and --out are required")
        return measure(args)
    except ev.ProtocolViolation as error:
        print(f"mutation: {error}; no report written", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
