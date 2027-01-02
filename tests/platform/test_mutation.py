"""Mutation testing's protocol (scripts/evidence/gt_mutation.py), its runner's merge and
configuration (scripts/mutation/run.py), and mutation_score in the code_quality evidence:
a score is taken only from a complete run or exactly the documented sample, of the
checked-out commit, and each guard fails on a planted violation."""

from __future__ import annotations

import copy
import functools
import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = ROOT / "scripts" / "evidence"
sys.path.insert(0, str(EVIDENCE))
import gt_evidence as ev  # noqa: E402
import gt_mutation as gm  # noqa: E402


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


cq = _load("gt_evidence_code_quality_m", EVIDENCE / "code_quality.py")
run = _load("gt_mutation_run", ROOT / "scripts" / "mutation" / "run.py")
rs = _load("readiness_score_m", ROOT / "scripts" / "readiness_score.py")

THRESHOLDS = ev.load_thresholds()
TARGETS = list(THRESHOLDS["mutation"]["targets"])
SHA = "cd" * 20
DETECTORS = "sdk/src/guardtrellis/detectors/allowlist.py"
ENGINE = "sdk/src/guardtrellis/engine.py"
HOOKS = "sdk/src/guardtrellis/hooks/_base.py"
MODULES = {
    DETECTORS: "guardtrellis.detectors.allowlist",
    ENGINE: "guardtrellis.engine",
    HOOKS: "guardtrellis.hooks._base",
}
REASON = "the slice end equals the length here, so both forms read the same characters"


def names(path: str, count: int, function: str = "x_check") -> list[str]:
    return sorted(f"{MODULES[path]}.{function}__mutmut_{i}" for i in range(1, count + 1))


def population(sizes: dict[str, int]) -> dict[str, list[str]]:
    return {path: names(path, n) for path, n in sizes.items()}


def report(
    method: str = "sample",
    sizes: dict[str, int] | None = None,
    verdict: Any = "killed",
    **change: Any,
) -> dict[str, Any]:
    """A report of ``method`` over ``sizes`` mutants per file; ``verdict`` is one verdict
    for all, or a function of the mutant's name."""
    pop = population(sizes or {DETECTORS: 40, ENGINE: 900, HOOKS: 600})
    data: dict[str, Any] = {
        "version": 1,
        "tool": {"name": "mutmut", "version": "3.10.0"},
        "commit": SHA,
        "clean": True,
        "targets": TARGETS,
        "method": method,
        "sample": {"seed": gm.SAMPLE_SEED, "size": gm.SAMPLE_SIZE, "min_per_file": gm.MIN_PER_FILE}
        if method == "sample"
        else None,
        "population": pop,
        "verdicts": {},
        "equivalents": {},
        "deselected_tests": {"tests/test_x.py::test_budget": "judges time, not behaviour"},
        "run": {"seconds": 12.5, "max_children": 1, "python": "3.12.13", "platform": "linux"},
    }
    chosen = gm.selection(data)
    data["verdicts"] = {n: (verdict(n) if callable(verdict) else verdict) for n in sorted(chosen)}
    data.update(change)
    return data


# --- the sample ---------------------------------------------------------------------------


def test_the_sample_is_proportional_with_a_floor_per_file_and_never_below_its_size():
    counts = {"a": 6, "b": 15, "c": 2000, "d": 979}
    quota = gm.allocation(counts, size=1000, min_per_file=10)
    assert quota == {"a": 6, "b": 10, "c": 667, "d": 326}  # a has only 6; b is raised to 10
    assert sum(quota.values()) >= 1000
    # Proportional shares sum exactly to the size before the floors (largest remainder).
    assert sum(gm.allocation({"x": 1, "y": 1, "z": 1, "w": 3000}, size=1000, min_per_file=0).values()) == 1000


def test_with_no_more_mutants_than_the_size_every_mutant_is_taken():
    pop = population({DETECTORS: 10, ENGINE: 500, HOOKS: 490})
    assert gm.stratified_sample(pop) == pop


def test_the_sample_is_deterministic_and_depends_only_on_the_seed_and_the_names():
    pop = population({DETECTORS: 40, ENGINE: 900, HOOKS: 600})
    shuffled = {path: list(reversed(n)) for path, n in reversed(list(pop.items()))}
    first = gm.stratified_sample(pop)
    assert gm.stratified_sample(shuffled) == first
    assert all(set(first[path]) <= set(pop[path]) for path in pop)
    assert sum(map(len, first.values())) >= gm.SAMPLE_SIZE
    assert gm.stratified_sample(pop, seed=gm.SAMPLE_SEED + 1) != first


def test_shards_split_a_selection_exactly():
    chosen = sorted(gm.selection(report()))
    parts = [gm.shard(chosen, i, 3) for i in range(3)]
    assert sorted(n for part in parts for n in part) == chosen
    assert all(abs(len(part) - len(chosen) / 3) <= 1 for part in parts)
    with pytest.raises(ValueError):
        gm.shard(chosen, 3, 3)


# --- the score -----------------------------------------------------------------------------


def test_a_full_run_scores_detected_over_mutants_less_equivalent_ones():
    sizes = {DETECTORS: 10, ENGINE: 10, HOOKS: 10}
    verdicts = ["killed"] * 6 + ["timeout", "segfault", "survived", "no tests"]
    data = report("full", sizes, verdict=lambda n: verdicts[int(n.rsplit("_", 1)[1]) - 1])
    eq = names(ENGINE, 10)[0]  # sorted names: __mutmut_1, __mutmut_10, ...
    data["verdicts"][eq] = "equivalent"
    data["equivalents"] = {eq: REASON}
    result = gm.check_report(data, targets=TARGETS, head=SHA)
    # Detected: killed, timeout and segfault (8 of 10 per file); 'no tests' is not detected.
    assert result.targets[TARGETS[0]] == pytest.approx(0.8)
    assert result.overall == pytest.approx((8 + 8 + 8 - 1) / (30 - 1))
    assert result.standard_error == 0.0
    assert result.by_verdict["no tests"] == 3


def test_a_sample_weighs_each_file_by_its_share_of_the_mutants():
    # Detectors: 26 of 40 measured, all killed; engine: 584 of 900, about every other one
    # survives; hooks: 390 of 600, all killed.
    data = report(
        verdict=lambda n: "survived" if ".engine." in n and int(n.rsplit("_", 1)[1]) % 2 else "killed"
    )
    result = gm.check_report(data, targets=TARGETS, head=SHA)
    t = result.tallies
    weighted = sum((t[p].population / t[p].measured) * t[p].detected for p in t) / sum(
        t[p].population for p in t
    )
    assert result.overall == pytest.approx(weighted)
    assert result.targets[TARGETS[0]] == 1.0 and result.targets[TARGETS[2]] == 1.0
    assert 0.0 < result.standard_error < 0.05


# --- reports that are not evidence -------------------------------------------------------------


def _drop_one_survivor(data: dict[str, Any]) -> None:
    """Cherry-pick: swap a measured mutant for one outside the sample."""
    chosen = data["verdicts"]
    outside = next(n for n in data["population"][ENGINE] if n not in chosen)
    chosen.pop(next(iter(chosen)))
    chosen[outside] = "killed"


PLANTED = {
    "another-commit": lambda d: d.update(commit="ef" * 20),
    "dirty-tree": lambda d: d.update(clean=False),
    "other-targets": lambda d: d.update(targets=TARGETS[:2]),
    "other-seed": lambda d: d["sample"].update(seed=1),
    "smaller-sample": lambda d: d["sample"].update(size=100),
    "cherry-picked": _drop_one_survivor,
    "missing-verdict": lambda d: d["verdicts"].pop(next(iter(d["verdicts"]))),
    "not-checked": lambda d: d["verdicts"].update({next(iter(d["verdicts"])): "not checked"}),
    "interrupted": lambda d: d["verdicts"].update(
        {next(iter(d["verdicts"])): "check was interrupted by user"}
    ),
    "unknown-verdict": lambda d: d["verdicts"].update({next(iter(d["verdicts"])): "fine"}),
    "unlisted-equivalent": lambda d: d["verdicts"].update({next(iter(d["verdicts"])): "equivalent"}),
    "equivalent-without-verdict": lambda d: d["equivalents"].update({next(iter(d["verdicts"])): REASON}),
    "bulk-reason": lambda d: (
        d["verdicts"].update({next(iter(d["verdicts"])): "equivalent"}),
        d["equivalents"].update({next(iter(d["verdicts"])): "same"}),
    ),
    "outside-targets": lambda d: d["population"].update(
        {"sdk/src/guardtrellis/scanners.py": ["guardtrellis.scanners.x_scan__mutmut_1"]}
    ),
    "target-missing": lambda d: d["population"].pop(DETECTORS),
    "unsafe-name": lambda d: d["population"][ENGINE].append("ghp_" + "a" * 36),
    "listed-twice": lambda d: d["population"][HOOKS].append(d["population"][ENGINE][0]),
    "full-with-sample": lambda d: d.update(method="full"),
    "no-deselected-list": lambda d: d.pop("deselected_tests"),
    "other-tool": lambda d: d.update(tool={"name": "cosmic-ray", "version": "8.9.0"}),
    "old-version": lambda d: d.update(version=0),
}


@pytest.mark.parametrize("plant", list(PLANTED.values()), ids=list(PLANTED))
def test_a_report_off_the_protocol_gives_no_score(plant):
    data = report()
    gm.check_report(data, targets=TARGETS, head=SHA)  # the unplanted report is fine
    plant(data)
    with pytest.raises(ev.ProtocolViolation):
        gm.check_report(data, targets=TARGETS, head=SHA)


def test_one_shard_alone_is_not_a_complete_run():
    data = report("full")
    data["verdicts"] = {n: v for n, v in data["verdicts"].items() if n in gm.shard(data["verdicts"], 0, 2)}
    with pytest.raises(ev.ProtocolViolation, match="missing"):
        gm.check_report(data, targets=TARGETS, head=SHA)


# --- equivalent mutants ---------------------------------------------------------------------


GOOD_ENTRY = f"""
[[equivalent]]
mutant = "guardtrellis.engine.x_check__mutmut_3"
change = '''
-    return text[:len(text)]
+    return text[:len(text) + 1]
'''
reason = "{REASON}"
"""


def write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "equivalents.toml"
    path.write_text(text, encoding="utf-8")
    return path


def test_an_equivalent_is_one_mutant_with_its_change_and_reason(tmp_path):
    entries = gm.load_equivalents(write(tmp_path, GOOD_ENTRY))
    entry = entries["guardtrellis.engine.x_check__mutmut_3"]
    assert entry.change == ("-return text[:len(text)]", "+return text[:len(text) + 1]")
    # A diff as mutmut prints it, headers and indentation included, has the same change.
    shown = (
        "--- a.py\n+++ b.py\n@@ -1 +1 @@\n-        return text[:len(text)]\n+  return text[:len(text) + 1]\n"
    )
    assert tuple(gm.diff_lines(shown)) == entry.change


@pytest.mark.parametrize(
    "text",
    [
        GOOD_ENTRY.replace("x_check__mutmut_3", "x_check__mutmut_*"),
        GOOD_ENTRY + GOOD_ENTRY,
        GOOD_ENTRY.replace(REASON, "equivalent"),
        GOOD_ENTRY.replace("-    return text[:len(text)]\n", ""),
        GOOD_ENTRY + 'scope = "all"\n',
        GOOD_ENTRY.replace("[[equivalent]]", "[[equivalent]]\nfiles = 'engine.py'"),
        "[defaults]\nreason = 'x'\n",
    ],
    ids=["pattern", "twice", "no-reason", "no-removed-line", "extra-key", "extra-field", "bulk-table"],
)
def test_equivalents_are_never_marked_in_bulk(tmp_path, text):
    with pytest.raises(ev.ProtocolViolation):
        gm.load_equivalents(write(tmp_path, text))


def test_the_committed_equivalents_file_follows_the_rules():
    gm.load_equivalents(ROOT / "scripts" / "mutation" / "equivalents.toml")


# --- the runner: configuration and merging -------------------------------------------------------


def fake_checkout(tmp_path: Path, pyproject: str = "[project]\nname = 'x'\n") -> Any:
    repo = tmp_path / "work" / "repo"
    for target in TARGETS:
        path = repo / target
        if path.suffix == ".py":
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("x = 1\n")
        else:
            path.mkdir(parents=True, exist_ok=True)
    (repo / "sdk" / "tests").mkdir()
    (repo / "sdk" / "evaluation").mkdir()
    (repo / "sdk" / "pyproject.toml").write_text(pyproject)
    return run.Workspace(tmp_path / "work")


def test_mutmut_is_configured_for_exactly_the_gates_targets(tmp_path):
    workspace = fake_checkout(tmp_path)
    workspace.configure(TARGETS)
    import configparser

    parser = configparser.ConfigParser()
    parser.read(workspace.sdk / "setup.cfg")
    section = parser["mutmut"]
    only = [line for line in section["only_mutate"].splitlines() if line]
    assert only == [
        "src/guardtrellis/detectors/*",
        "src/guardtrellis/engine.py",
        "src/guardtrellis/hooks/*",
    ]
    assert len(only) == len(TARGETS)
    assert section["source_paths"] == "src"
    assert section["mutants_dir"] == "../sdk-mutants"  # beside sdk/: parents[n] reach the repo
    assert [line for line in section["also_copy"].splitlines() if line] == [
        "evaluation",
        "pyproject.toml",
        "tests",
    ]
    args = [line for line in section["pytest_add_cli_args"].splitlines() if line]
    assert args.count("--deselect") == len(run.DESELECTED)


@pytest.mark.parametrize(
    ("targets", "pyproject"),
    [
        (TARGETS, "[project]\nname = 'x'\n[tool.mutmut]\nsource_paths = ['src']\n"),
        ([*TARGETS, "sdk/src/guardtrellis/missing.py"], None),
        ([*TARGETS, "scripts/evidence"], None),
    ],
    ids=["tool-config-elsewhere", "missing-target", "outside-the-sdk"],
)
def test_a_configuration_that_could_mutate_something_else_is_refused(tmp_path, targets, pyproject):
    workspace = fake_checkout(tmp_path, *([pyproject] if pyproject else []))
    with pytest.raises(ev.ProtocolViolation):
        workspace.configure(targets)
    assert not (workspace.sdk / "setup.cfg").exists()


def test_a_mutants_share_of_the_memory():
    gib = 1 << 30
    assert run.worker_memory(16 * gib, 2) == 16 * gib * 4 // 5 // 2
    assert 4 * run.worker_memory(16 * gib, 4) < 16 * gib
    assert run.worker_memory(4 * gib, 8) == 3 * gib  # the unmutated suite needs about 2


def test_a_mutant_that_keeps_allocating_fails_instead_of_filling_the_machine():
    if sys.platform != "linux":  # no other system limits a process's address space
        assert run._memory_limit(2) is None
        return
    script = "kept = []\nwhile True: kept.append(bytearray(64 << 20))"
    limit = functools.partial(run._limit_memory, 1 << 30)
    done = subprocess.run(
        [sys.executable, "-c", script], preexec_fn=limit, capture_output=True, text=True, timeout=60
    )
    assert done.returncode == 1 and "MemoryError" in done.stderr
    assert run._memory_limit(2) is not None


def test_every_deselected_test_has_a_reason():
    for node, reason in run.DESELECTED.items():
        assert gm.SAFE_TEST.fullmatch(node) and len(reason.split()) >= 5, node


def shards(tmp_path: Path, count: int = 3) -> list[Path]:
    whole = report("full", {DETECTORS: 20, ENGINE: 30, HOOKS: 25})
    paths = []
    for i in range(count):
        part = copy.deepcopy(whole)
        mine = gm.shard(whole["verdicts"], i, count)
        part["verdicts"] = {n: whole["verdicts"][n] for n in mine}
        part["run"] = {
            **whole["run"],
            "shard": {"index": i, "count": count},
            "shards": 1,
            "seconds": 10.0 + i,
        }
        path = tmp_path / f"shard-{i}.json"
        path.write_text(json.dumps(part))
        paths.append(path)
    return paths


def test_merged_shards_are_one_complete_report(tmp_path):
    out = tmp_path / "merged.json"
    assert run.main(["merge", "--out", str(out), *map(str, shards(tmp_path))]) == 0
    merged = json.loads(out.read_text())
    assert merged["run"]["shards"] == 3 and merged["run"]["seconds"] == 12.0
    assert gm.check_report(merged, targets=TARGETS, head=SHA).overall == 1.0


@pytest.mark.parametrize("plant", ["missing-shard", "same-shard-twice", "other-commit"])
def test_shards_that_are_not_one_run_are_not_merged(tmp_path, plant):
    paths = shards(tmp_path)
    if plant == "missing-shard":
        paths = paths[:2]
    elif plant == "same-shard-twice":
        paths = [paths[0], paths[0], paths[2]]
    else:
        data = json.loads(paths[1].read_text())
        data["commit"] = "ef" * 20
        paths[1].write_text(json.dumps(data))
    out = tmp_path / "merged.json"
    assert run.main(["merge", "--out", str(out), *map(str, paths)]) == 2
    assert not out.exists()


def test_the_runner_never_overwrites_a_path(tmp_path):
    out = tmp_path / "merged.json"
    out.write_text("{}")
    assert run.main(["merge", "--out", str(out), *map(str, shards(tmp_path))]) == 2
    assert out.read_text() == "{}"


# --- mutation_score in the code_quality evidence --------------------------------------------------


@pytest.fixture
def evidence_dir(monkeypatch, tmp_path) -> Path:
    for name in ("HOME", "XDG_STATE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME"):
        monkeypatch.setenv(name, str(tmp_path / "home" / name.lower()))
    directory = tmp_path / "gates" / "evidence"
    directory.mkdir(parents=True)
    monkeypatch.setattr(ev, "EVIDENCE_DIR", directory)
    monkeypatch.setattr(ev, "checkout", lambda root=ev.ROOT: SHA)
    return directory


def passing_runner():
    """Each pytest step leaves one passing test's record and JUnit XML; the rest exit 0."""
    ran: list[str] = []

    def runner(step: ev.Step) -> int:
        ran.append(step.name)
        record = step.env.get(ev.RECORD_ENV)
        if record:
            Path(record).write_text(
                json.dumps(
                    {
                        "version": 2,
                        "python": "3.12.13",
                        "exitstatus": 0,
                        "collected": 1,
                        "deselected": 0,
                        "collect_skipped": 0,
                        "tests": [
                            {
                                "file": "tests/test_a.py",
                                "function": "test_a",
                                "outcome": "passed",
                                "host": None,
                            }
                        ],
                    }
                )
            )
            junit = next(a for a in step.argv if a.startswith("--junitxml=")).split("=", 1)[1]
            Path(junit).write_text(
                '<testsuites><testsuite name="pytest" tests="1" failures="0" errors="0" skipped="0">'
                '<testcase classname="tests.test_a" name="test_a"/></testsuite></testsuites>'
            )
        return 0

    runner.ran = ran  # type: ignore[attr-defined]
    return runner


def run_cq(tmp_path: Path, data: dict[str, Any] | None, runner) -> tuple[int, Path]:
    counts = tmp_path / "test_counts.json"
    counts.write_text(
        json.dumps(
            {
                "suites": {
                    "sdk": {"count": 1, "skipped": 0},
                    "platform": {"count": 1, "skipped": 0},
                    "structure": {"count": 0, "skipped": 0},
                }
            }
        )
    )
    argv = ["--work", str(tmp_path / "work"), "--uv", "uv", "--counts", str(counts)]
    if data is not None:
        path = tmp_path / "mutation.json"
        path.write_text(json.dumps(data))
        argv += ["--mutation", str(path)]
    return cq.main(argv, runner=runner), ev.EVIDENCE_DIR / "code_quality.json"


def test_a_documented_sample_gives_mutation_score_and_its_method(tmp_path, evidence_dir):
    data = report(verdict=lambda n: "survived" if n.endswith("_7") else "killed")
    code, out = run_cq(tmp_path, data, passing_runner())
    assert code == 0
    evidence = json.loads(out.read_text())
    expected = gm.check_report(data, targets=TARGETS, head=SHA).overall
    assert evidence["metrics"]["mutation_score"] == round(expected, 4)
    mutation = evidence["details"]["mutation"]
    assert mutation["method"] == "sample" and mutation["tool"] == "mutmut 3.10.0"
    assert mutation["sample"]["size"] == gm.SAMPLE_SIZE and mutation["sample"]["seed"] == gm.SAMPLE_SEED
    assert mutation["sample"]["measured"] == len(data["verdicts"]) >= gm.SAMPLE_SIZE
    assert set(mutation["targets"]) == set(TARGETS)
    assert mutation["min_score"] == THRESHOLDS["mutation"]["min_score"]
    assert mutation["deselected_tests"] == data["deselected_tests"]
    # The gate reads it: 8 for tests, types and lint, plus 2 x the mutation score.
    report_ = rs.compute(THRESHOLDS, rs.load_toml(ROOT / "gates" / "baseline.toml"), out.parent, ev.today())
    score = next(d for d in report_.dimensions if d.name == "code_quality").score
    assert score == pytest.approx(round(8 + 2 * evidence["metrics"]["mutation_score"], 2))


def test_a_full_run_gives_mutation_score_without_a_sample(tmp_path, evidence_dir):
    code, out = run_cq(tmp_path, report("full"), passing_runner())
    assert code == 0
    evidence = json.loads(out.read_text())
    assert evidence["metrics"]["mutation_score"] == 1.0
    assert "sample" not in evidence["details"]["mutation"]


@pytest.mark.parametrize("plant", ["another-commit", "cherry-picked", "not-checked", "dirty-tree"])
def test_a_report_off_the_protocol_writes_no_evidence_and_runs_nothing(tmp_path, evidence_dir, plant):
    data = report()
    PLANTED[plant](data)
    runner = passing_runner()
    code, out = run_cq(tmp_path, data, runner)
    assert code == 2
    assert not out.exists()
    assert runner.ran == []  # checked before the suites run


def test_without_a_report_mutation_score_is_left_out(tmp_path, evidence_dir):
    code, out = run_cq(tmp_path, None, passing_runner())
    assert code == 0
    evidence = json.loads(out.read_text())
    assert "mutation_score" not in evidence["metrics"] and "mutation" not in evidence["details"]


def test_the_evidence_holds_no_diff_or_source_text(tmp_path, evidence_dir):
    data = report(verdict=lambda n: "survived" if n.endswith("_3") else "killed")
    data["verdicts"][sorted(data["verdicts"])[0]] = "equivalent"
    data["equivalents"] = {sorted(data["verdicts"])[0]: REASON + " return text[:n]"}
    code, out = run_cq(tmp_path, data, passing_runner())
    assert code == 0
    text = out.read_text()
    assert "return text" not in text and "__mutmut_3" not in text  # survivors are not named
    assert json.loads(text)["details"]["mutation"]["equivalent_mutants"] == [sorted(data["verdicts"])[0]]
