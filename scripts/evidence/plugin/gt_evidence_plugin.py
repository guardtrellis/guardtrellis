"""pytest plugin: a per-test record for the readiness evidence (scripts/evidence/).

Loaded with ``-p gt_evidence_plugin`` (this directory on PYTHONPATH) and
GT_EVIDENCE_RECORD naming the output file. At the end of the session it writes:

    {"version": 2, "python": <version>, "exitstatus": <pytest's>, "collected": <n>,
     "deselected": <n>, "collect_skipped": <n>,
     "tests": [{"file", "function", "outcome", "host", "hypothesis"}, ...]}

- deselected: tests pytest deselected (-k, -m, --deselect, a plugin); collect_skipped:
  modules or classes skipped whole at collection (their tests never appear as items);
- file: the test's path relative to the rootdir; function: its function name (with its
  class, if any), without parameters;
- outcome: passed, failed, error (setup or teardown), skipped, xfailed or xpassed;
- host: the test's ``host`` parameter when it is a short lowercase name, else null;
- hypothesis: for a Hypothesis test, its seed (from @seed), settings (max_examples,
  derandomize, whether an example database was used) and how many valid examples the
  generate phase ran, from Hypothesis's own run statistics.

Never a parameter's value beyond the host's name, a test's output or a failure message.
The file is written once, at session finish, to a temporary file renamed into place: a
run that never finishes leaves no record, and the evidence scripts write nothing then.
"""

from __future__ import annotations

import contextlib
import json
import os
import platform
import re
import sys
import tempfile
from pathlib import Path
from typing import Any

import pytest

ENV = "GT_EVIDENCE_RECORD"
_HOST = re.compile(r"[a-z][a-z0-9-]{0,31}")
_RANK = {"error": 5, "failed": 4, "xpassed": 3, "passed": 2, "xfailed": 1, "skipped": 0}


class Recorder:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.items: dict[str, dict[str, Any]] = {}
        self.order: list[str] = []
        self.outcomes: dict[str, str] = {}
        self.stats: dict[str, dict[str, Any]] = {}
        self.deselected = 0
        self.collect_skipped = 0

    # --- collection ---------------------------------------------------------------------

    def pytest_deselected(self, items: list[pytest.Item]) -> None:
        self.deselected += len(items)

    def pytest_collectreport(self, report: pytest.CollectReport) -> None:
        if report.skipped:
            self.collect_skipped += 1

    @pytest.hookimpl(trylast=True)
    def pytest_collection_modifyitems(self, items: list[pytest.Item]) -> None:
        for item in items:
            self.order.append(item.nodeid)
            self.items[item.nodeid] = _describe(item)

    # --- statistics: inside Hypothesis's own wrapper, so its collector is set ------------

    @pytest.hookimpl(hookwrapper=True, trylast=True)
    def pytest_runtest_call(self, item: pytest.Item):  # type: ignore[no-untyped-def]
        if "hypothesis" not in sys.modules:
            yield
            return
        from hypothesis.statistics import collector

        outer = collector.value

        def note(stats: dict[str, Any]) -> None:
            self.stats[item.nodeid] = _summarise(stats)
            if outer is not None:
                outer(stats)

        with collector.with_value(note):  # type: ignore[arg-type]  # typed for its default, None
            yield

    # --- outcomes -----------------------------------------------------------------------

    def pytest_runtest_logreport(self, report: pytest.TestReport) -> None:
        outcome = _outcome(report)
        if outcome is None:
            return
        before = self.outcomes.get(report.nodeid)
        if before is None or _RANK[outcome] > _RANK[before]:
            self.outcomes[report.nodeid] = outcome

    @pytest.hookimpl(trylast=True)
    def pytest_sessionfinish(self, session: pytest.Session, exitstatus: int) -> None:
        tests = []
        for nodeid in self.order:
            outcome = self.outcomes.get(nodeid)
            if outcome is None:
                continue  # never ran (a stop on first failure, an interrupt): incomplete
            row = dict(self.items[nodeid], outcome=outcome)
            if "hypothesis" in row or nodeid in self.stats:
                row["hypothesis"] = {**row.get("hypothesis", {}), **self.stats.get(nodeid, {})}
            tests.append(row)
        data = {
            "version": 2,
            "python": platform.python_version(),
            "exitstatus": int(exitstatus),
            "collected": len(self.order),
            "deselected": self.deselected,
            "collect_skipped": self.collect_skipped,
            "tests": tests,
        }
        _write(self.path, data)


def _describe(item: pytest.Item) -> dict[str, Any]:
    file = item.nodeid.split("::", 1)[0]
    function = getattr(item, "originalname", None) or item.name.split("[", 1)[0]
    cls = getattr(item, "cls", None)
    if cls is not None:
        function = f"{cls.__name__}.{function}"
    row: dict[str, Any] = {"file": file, "function": function, "host": None}
    callspec = getattr(item, "callspec", None)
    host = callspec.params.get("host") if callspec is not None else None
    if isinstance(host, str) and _HOST.fullmatch(host):
        row["host"] = host
    obj = getattr(item, "obj", None)
    settings = getattr(obj, "_hypothesis_internal_use_settings", None)
    if getattr(obj, "is_hypothesis_test", False) or settings is not None:
        seed = getattr(obj, "_hypothesis_internal_use_seed", None)
        row["hypothesis"] = {
            "seed": seed if isinstance(seed, int) else None,
            "max_examples": getattr(settings, "max_examples", None),
            "derandomize": getattr(settings, "derandomize", None),
            "database": None if settings is None else settings.database is not None,
        }
    return row


def _summarise(stats: dict[str, Any]) -> dict[str, Any]:
    generate = stats.get("generate-phase") or {}
    cases = generate.get("test-cases") or []
    statuses: dict[str, int] = {}
    for case in cases:
        status = case.get("status") if isinstance(case, dict) else None
        key = status if isinstance(status, str) and status.isalpha() else "other"
        statuses[key] = statuses.get(key, 0) + 1
    stopped = stats.get("stopped-because")
    return {
        "valid_examples": statuses.get("valid", 0),
        "generated": len(cases),
        "statuses": statuses,
        "stopped_because": stopped if isinstance(stopped, str) and len(stopped) < 120 else None,
    }


def _outcome(report: pytest.TestReport) -> str | None:
    xfail = hasattr(report, "wasxfail")
    if report.when == "call":
        if xfail:
            return "xfailed" if report.skipped else ("xpassed" if report.passed else "failed")
        return "passed" if report.passed else ("failed" if report.failed else "skipped")
    if report.failed:
        return "error"
    if report.when == "setup" and report.skipped:
        return "xfailed" if xfail else "skipped"
    return None


def _write(path: Path, data: dict[str, Any]) -> None:
    if path.is_symlink() or path.parent.is_symlink():
        raise OSError(f"{path} or its directory is a symbolic link; refusing to write")
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=1, sort_keys=True)
        os.replace(temporary, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temporary)
        raise


def pytest_configure(config: pytest.Config) -> None:
    target = os.environ.get(ENV)
    if not target:
        raise pytest.UsageError(f"gt_evidence_plugin needs {ENV} to name the record file")
    config.pluginmanager.register(Recorder(Path(target)), "gt-evidence-recorder")
