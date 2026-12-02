"""pytest wiring for the end-to-end suite: options, the binary under test, sandboxes, the
isolation guard, canaries, result recording and reports. Entry point: ``e2e/run.py``.

The suite is black-box: importing the SDK (``guardtrellis``) from here fails, by an import
hook installed below, and the session checks at the end that it was never imported.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import importlib.abc
import secrets
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

E2E = Path(__file__).resolve().parent
if str(E2E) not in sys.path:
    sys.path.insert(0, str(E2E))


class _NoSDK(importlib.abc.MetaPathFinder):
    """Refuse ``import guardtrellis``: the suite must only use public surfaces."""

    def find_spec(self, fullname: str, path: Any = None, target: Any = None) -> None:
        if fullname == "guardtrellis" or fullname.startswith("guardtrellis."):
            raise ImportError("the e2e suite is black-box: it must not import the SDK")
        return None


if not any(isinstance(f, _NoSDK) for f in sys.meta_path):
    sys.meta_path.insert(0, _NoSDK())

from harness import REPO_ROOT, reports  # noqa: E402
from harness.binary import Binary  # noqa: E402
from harness.canaries import CanaryFactory  # noqa: E402
from harness.sandbox import IsolationGuard, Sandbox, make_sandbox, real_homes, remove_sandbox  # noqa: E402

TIERS = ("fast", "full", "real-hosts")
RESULTS = pytest.StashKey[list[dict[str, Any]]]()
BINARY = pytest.StashKey[Binary]()
GUARD = pytest.StashKey[IsolationGuard]()
REPO_BEFORE = pytest.StashKey[str]()


def pytest_addoption(parser: pytest.Parser) -> None:
    group = parser.getgroup("guardtrellis e2e")
    group.addoption(
        "--e2e-binary",
        default=None,
        help="binary path or command line (default: uv run --frozen --project sdk guardtrellis)",
    )
    group.addoption("--e2e-tier", default="fast", choices=TIERS)
    group.addoption("--e2e-report", default=None, help="write the markdown matrix here (and .json beside it)")
    group.addoption("--e2e-readiness", default=None, help="write the enforcement evidence JSON here")
    group.addoption("--e2e-seed", default=None, type=int, help="canary seed (default: random per run)")
    group.addoption("--e2e-with-real-hosts", action="store_true", help="also run real-host drivers")
    group.addoption(
        "--e2e-allow-missing",
        action="store_true",
        help="skip, instead of failing, the tests of a command the binary does not have (never in CI)",
    )
    group.addoption(
        "--e2e-allow-real-config",
        action="store_true",
        help="run although a real GuardTrellis config exists in this account (results may depend on it)",
    )


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line("markers", "full: runs in the full tier only")
    config.addinivalue_line("markers", "real_hosts: runs in the real-hosts tier only")
    config.addinivalue_line("markers", "repo_guard: also check the repository checkout around this test")
    config.stash[RESULTS] = []
    if config.getoption("--e2e-seed") is None:
        config.option.e2e_seed = int.from_bytes(secrets.token_bytes(4), "big")


def pytest_report_header(config: pytest.Config) -> list[str]:
    return [
        f"e2e tier: {config.getoption('--e2e-tier')}, canary seed: {config.getoption('--e2e-seed')}",
        f"e2e binary: {config.getoption('--e2e-binary') or 'uv run --frozen --project sdk guardtrellis'}",
    ]


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    tier = config.getoption("--e2e-tier")
    with_real = bool(config.getoption("--e2e-with-real-hosts"))
    for item in items:
        real = item.get_closest_marker("real_hosts") is not None
        full = item.get_closest_marker("full") is not None
        if tier == "real-hosts" and not real:
            item.add_marker(pytest.mark.skip(reason="the real-hosts tier runs real-host drivers only"))
        elif tier != "real-hosts" and real and not with_real:
            item.add_marker(
                pytest.mark.skip(reason="real-host drivers run in --tier real-hosts or with --with-real-hosts")
            )
        elif tier == "fast" and full:
            item.add_marker(pytest.mark.skip(reason="full tier only"))


def _real_config_paths() -> list[Path]:
    paths = [home / ".config" / "guardtrellis" / "config.toml" for home in real_homes()]
    paths.append(Path("/etc/guardtrellis/config.toml"))
    if sys.platform == "darwin":
        paths.append(Path("/Library/Application Support/GuardTrellis/config.toml"))
    return [p for p in paths if p.exists()]


@pytest.fixture(scope="session")
def binary(request: pytest.FixtureRequest, tmp_path_factory: pytest.TempPathFactory) -> Binary:
    config = request.config
    if BINARY not in config.stash:
        found = _real_config_paths()
        if found and not config.getoption("--e2e-allow-real-config"):
            pytest.exit(
                "a real GuardTrellis config exists in this account "
                f"({', '.join(map(str, found))}); the binary reads it from the account's home, which "
                "no sandbox can redirect, so results would depend on it. Move it aside or pass "
                "--e2e-allow-real-config.",
                returncode=4,
            )
        resolved = Binary.resolve(config.getoption("--e2e-binary"))
        resolved.probe(tmp_path_factory.mktemp("probe"))
        config.stash[BINARY] = resolved
    return config.stash[BINARY]


@pytest.fixture(scope="session")
def tier(request: pytest.FixtureRequest) -> str:
    return str(request.config.getoption("--e2e-tier"))


_ALLOW_MISSING = pytest.StashKey[bool]()


def requires(binary: Binary, *features: str, allow_missing: bool = False) -> None:
    """Every Wave 1 command must be there: a missing or broken one fails the calling test.
    Only ``--e2e-allow-missing`` (never passed in CI) turns that into a skip."""
    missing = [f for f in features if not binary.has(f)]
    if not missing:
        return
    message = f"the binary under test is missing or cannot run: {', '.join(missing)}"
    if allow_missing:
        pytest.skip(message + " (--e2e-allow-missing)")
    pytest.fail(message, pytrace=False)


@pytest.fixture
def host_cli(request: pytest.FixtureRequest):  # type: ignore[no-untyped-def]
    """``host_cli(executable, name)``: the host's version, or the test fails. The real-host
    tests run only when asked for (``--tier real-hosts``, ``--with-real-hosts``), so a
    host that was asked for and is not installed is a failure; ``--e2e-allow-missing``
    makes it a skip."""
    from harness.realhosts import version_of

    allow = bool(request.config.getoption("--e2e-allow-missing"))

    def check(executable: str, name: str) -> str:
        version = version_of(executable)
        if version is None:
            message = f"real hosts were requested and {name} ({executable}) is not installed"
            if allow:
                pytest.skip(message + " (--e2e-allow-missing)")
            pytest.fail(message, pytrace=False)
        return version

    return check


@pytest.fixture
def need(binary: Binary, request: pytest.FixtureRequest):  # type: ignore[no-untyped-def]
    allow = bool(request.config.getoption("--e2e-allow-missing"))

    def check(*features: str) -> None:
        requires(binary, *features, allow_missing=allow)

    return check


@pytest.fixture(scope="session")
def guard() -> IsolationGuard:
    return IsolationGuard(ignore_repo_paths=("e2e/reports/", "e2e/evidence/"))


@pytest.fixture(autouse=True)
def _isolation(request: pytest.FixtureRequest, guard: IsolationGuard, tmp_path: Path) -> Iterator[None]:
    with_repo = request.node.get_closest_marker("repo_guard") is not None
    before = guard.snapshot(with_repo=with_repo)
    yield
    after = guard.snapshot(with_repo=with_repo)
    problems = guard.changes(before, after)
    if problems:
        saved = guard.save_originals(before, after, tmp_path / "isolation-originals")
        pytest.fail("isolation guard: written outside the sandbox: " + "; ".join(problems + saved), pytrace=False)


@pytest.fixture
def sandbox(tmp_path: Path) -> Iterator[Sandbox]:
    box = make_sandbox(tmp_path)
    yield box
    remove_sandbox(box)


@pytest.fixture
def canaries(request: pytest.FixtureRequest) -> CanaryFactory:
    seed = request.config.getoption("--e2e-seed")
    digest = hashlib.sha256(f"{seed}:{request.node.nodeid}".encode()).digest()
    return CanaryFactory(int.from_bytes(digest[:8], "big"))


@pytest.fixture
def record(request: pytest.FixtureRequest):  # type: ignore[no-untyped-def]
    """Record one scenario's result for the reports."""
    results = request.config.stash[RESULTS]

    def add(**fields: Any) -> None:
        fields.setdefault("test", request.node.nodeid)
        results.append(fields)

    return add


def pytest_sessionstart(session: pytest.Session) -> None:
    from harness import outside
    from harness.sandbox import _git_status

    session.config.stash[REPO_BEFORE] = _git_status(REPO_ROOT)
    # Scenario roots live under pytest's base temp dir and are searched whole; the temp
    # watch covers the rest of the system temp dirs.
    outside.configure(exclude=[session.config._tmp_path_factory.getbasetemp()])


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    config = session.config
    if any(name == "guardtrellis" or name.startswith("guardtrellis.") for name in sys.modules):
        print("\ne2e: the SDK was imported during the run; the suite must stay black-box", file=sys.stderr)
        session.exitstatus = 1
    from harness.sandbox import _git_status

    ignore = ("e2e/reports/", "e2e/evidence/")
    before = [s for s in config.stash.get(REPO_BEFORE, "").splitlines() if not any(i in s for i in ignore)]
    after = [s for s in _git_status(REPO_ROOT).splitlines() if not any(i in s for i in ignore)]
    if before != after:
        print("\ne2e: the repository checkout changed during the run", file=sys.stderr)
        session.exitstatus = 1
    results = config.stash.get(RESULTS, [])
    binary = config.stash.get(BINARY, None)
    meta = {
        "date": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
        "tier": config.getoption("--e2e-tier"),
        "seed": config.getoption("--e2e-seed"),
        "binary": binary.label if binary else None,
        "features": binary.features if binary else {},
        "version": (binary.version_info or {}).get("version") if binary else None,
        "identity": binary.identity() if binary else None,
        "platform": sys.platform,
    }
    report = config.getoption("--e2e-report")
    if report:
        reports.write_markdown(Path(report), results, meta)
        reports.write_results_json(Path(report).with_suffix(".json"), results, meta)
    readiness = config.getoption("--e2e-readiness")
    if readiness:
        reports.write_readiness(Path(readiness), results, meta)
