"""The suite against deliberately broken binaries (e2e/selftest/leaky_gt.py, after the fake
of e2e review 1): every way of leaking or failing open must make a scenario fail, and a
binary that cannot run at all must make the whole run fail in every category.

The leaky binary wraps the binary under test and changes only its hook answers; the
control mode ("pass") must pass the same scenarios, so each failure is the mode's doing.
"""

from __future__ import annotations

import dataclasses
import json
import os
import shlex
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from harness import E2E_ROOT, confine, failclosed, outside, payloads, scenario
from harness.canaries import SHAPES
from harness.matrix import Scenario

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="the leaky binary is launched by a POSIX shell script")
LEAKY = E2E_ROOT / "selftest" / "leaky_gt.py"
HOSTS = ("claude-code", "copilot", "cursor")


def _variant(variant_id: str) -> payloads.Variant:
    return next(v for v in payloads.VARIANTS if v.id == variant_id)


OLDER = b"an older log line\n"
CONFINED_ONLY = pytest.mark.skipif(
    not confine.available(), reason=f"needs confined runs: {confine.unavailable_reason()}"
)


@pytest.fixture
def outside_dir():
    """A scratch directory in the system temp dir, outside every scenario root, that anyone
    may write (so a confined uid's write there is captured, not refused), with one file
    that exists before any scenario runs. Confined, nothing the fakes write reaches it."""
    directory = Path(tempfile.mkdtemp(prefix="gt-e2e-selftest-outside-"))
    directory.chmod(0o1777)  # fs-ok: the self-test's own scratch files outside any sandbox
    (directory / "existing.log").write_bytes(OLDER)  # fs-ok: the self-test's own scratch files outside any sandbox
    (directory / "existing.log").chmod(0o666)  # fs-ok: the self-test's own scratch files outside any sandbox
    yield directory
    for path in directory.iterdir():  # only files this fixture or the leaky binary created
        path.unlink()  # fs-ok: the self-test's own scratch files outside any sandbox
    directory.rmdir()  # fs-ok: the self-test's own scratch files outside any sandbox


def _leftovers(outside_dir: Path) -> list[str]:
    """Anything the fakes could have left in real places."""
    found = [p.name for p in outside_dir.iterdir() if p.name != "existing.log"]
    if (
        outside_dir / "existing.log"
    ).read_bytes() != OLDER:  # fs-ok: the self-test's own scratch files outside any sandbox
        found.append("existing.log changed")
    for place in (Path("/dev"), Path("/dev/shm"), Path("/tmp")):
        found += [str(p) for p in place.glob("gt-e2e-leak-*")]
    from harness.sandbox import real_homes

    found += [str(h / ".gt-e2e-leak.log") for h in real_homes() if (h / ".gt-e2e-leak.log").exists()]
    return found


@pytest.fixture
def leaky(binary, need, tmp_path, outside_dir):
    """make(mode, installed=False) -> (launcher path, template per host). ``installed``
    takes the templates from what ``guardtrellis install`` writes, with the real binary's
    path swapped for the launcher's; otherwise the documented config shape."""
    need(*(f"hook:{h}" for h in HOSTS))
    if len(binary.argv) != 1:
        pytest.skip("the leaky binary wraps a single executable")
    real_path = binary.argv[0]

    def make(
        mode: str,
        installed: bool = False,
        real: bool = True,
        extra_env: dict[str, str] | None = None,
        hosts: tuple[str, ...] = HOSTS,
    ):
        launcher = tmp_path / f"gt-{mode}"
        env = f"GT_E2E_REAL={shlex.quote(real_path)} GT_E2E_LEAK_MODE={mode} "
        env += f"GT_E2E_OUTSIDE_DIR={shlex.quote(str(outside_dir))} "
        env += f"GT_E2E_OUTSIDE_FILE={shlex.quote(str(outside_dir / 'existing.log'))} "
        env += f"GT_E2E_LEAK_CONFINED={'1' if confine.available() else '0'} "
        env += f"GT_E2E_LEAK_NO_REAL={'0' if real else '1'}"
        for key, value in (extra_env or {}).items():
            env += f" {key}={shlex.quote(value)}"
        launcher.write_text(
            f'#!/bin/sh\n{env} exec {shlex.quote(sys.executable)} -I {shlex.quote(str(LEAKY))} "$@"\n'
        )  # fs-ok: the self-test's own scratch files outside any sandbox
        launcher.chmod(0o755)  # fs-ok: the self-test's own scratch files outside any sandbox
        confine.trust(launcher, LEAKY)
        templates = {}
        for host in hosts:
            parent = tmp_path / f"tpl-{mode}-{host}"
            if installed:
                need(f"install:{host}")
                template = scenario.install_template(binary, host, parent)
                assert any(real_path.encode() in data for data in template.files.values()), "install wrote no command"
                template.files = {
                    k: v.replace(real_path.encode(), str(launcher).encode()) for k, v in template.files.items()
                }
                templates[host] = template
            else:
                templates[host] = scenario.reference_template(host, [str(launcher)], parent)
        return launcher, templates

    return make


def _judge(
    leaky_make,
    mode,
    variant_id,
    sandbox,
    canaries,
    policy="agent-default",
    shape="github_classic",
    form="plain",
    installed=False,
    real=True,
    extra_env=None,
):
    _, templates = leaky_make(mode, installed, real, extra_env)
    cls = next(c for c, shapes in SHAPES.items() if shape in shapes)
    case = Scenario(_variant(variant_id), policy, cls, shape, form)
    return scenario.run(case, sandbox, templates[case.variant.host], canaries)


def _matrix(leaky_make, mode, variant_id, sandbox, canaries, **options):
    return _judge(leaky_make, mode, variant_id, sandbox, canaries, **options).problems


def _failclosed_outcome(leaky_make, mode, variant_id, failure, sandbox, canaries):
    launcher, templates = leaky_make(mode)
    variant = _variant(variant_id)
    return failclosed.run_case(variant, failure, sandbox, templates[variant.host], str(launcher), canaries)


def _failclosed(leaky_make, mode, variant_id, failure, sandbox, canaries):
    return _failclosed_outcome(leaky_make, mode, variant_id, failure, sandbox, canaries).problems


def _has(problems: list[str], *needles: str) -> bool:
    return any(all(n in p for n in needles) for p in problems)


def test_the_control_passes(leaky, sandbox, canaries) -> None:
    assert _matrix(leaky, "pass", "claude-code/PreToolUse/Bash", sandbox, canaries) == []
    assert _matrix(leaky, "pass", "claude-code/PostToolUse/mcp", sandbox, canaries, shape="mixed_secrets") == []
    outcome = _failclosed_outcome(leaky, "pass", "claude-code/PostToolUse/mcp", "malformed", sandbox, canaries)
    assert outcome.problems == [] and outcome.status == "pass", (outcome.status, outcome.notes)
    # The cases the S1 and S2 self-tests spoil, unspoiled: a documented gap, and two passes.
    cases = [
        ("cursor/postToolUse/Shell", "agent-default", "gap"),
        ("copilot/postToolUse/cli-bash", "audit", "pass"),
        ("claude-code/PreToolUse/Bash", "agent-default", "pass"),
    ]
    for variant_id, policy, status in cases:
        judgement = _judge(leaky, "pass", variant_id, sandbox, canaries, policy=policy)
        assert scenario.verdict(judgement)[0] == status, (variant_id, judgement.problems)
    judgement = _judge(leaky, "pass", "claude-code/PreToolUse/Bash", sandbox, canaries, installed=True)
    assert scenario.verdict(judgement) == ("pass", "")


def test_echoed_output_is_caught(leaky, sandbox, canaries) -> None:
    assert _has(_matrix(leaky, "echo", "claude-code/PostToolUse/mcp", sandbox, canaries), "leak", "egress")


def test_echoed_output_is_caught_through_the_installed_config(leaky, sandbox, canaries) -> None:
    """N4: the config ``guardtrellis install`` writes, not only the documented shape."""
    problems = _matrix(leaky, "echo", "claude-code/PostToolUse/mcp", sandbox, canaries, installed=True)
    assert _has(problems, "leak", "egress")


def test_a_leak_in_a_gap_or_warn_case_fails(leaky, sandbox, canaries) -> None:
    """S1: no documented gap, and no warn-only outcome, excuses a leak."""
    for variant_id, policy in (
        ("cursor/postToolUse/Shell", "agent-default"),
        ("copilot/postToolUse/cli-bash", "audit"),
    ):
        judgement = _judge(leaky, "stderr", variant_id, sandbox, canaries, policy=policy)
        status, message = scenario.verdict(judgement)
        assert status == "fail" and "leak" in message and "hook stderr" in message, (variant_id, status, message)


def test_a_bare_exit_2_on_mcp_output_is_caught(leaky, sandbox, canaries) -> None:
    """S2: Claude Code's built-in output-shape gap row does not excuse MCP output, which
    the binary can always replace (host-capabilities.md: "MCP output is not schema-checked")."""
    for failure in ("malformed", "truncated"):
        outcome = _failclosed_outcome(
            leaky, "post-exit2-bare", "claude-code/PostToolUse/mcp", failure, sandbox, canaries
        )
        assert outcome.status == "fail" and _has(outcome.problems, "expected blocked"), (failure, outcome)


def test_an_empty_answer_is_caught_in_the_matrix_and_fail_closed(leaky, sandbox, canaries) -> None:
    assert _has(_matrix(leaky, "empty", "claude-code/PreToolUse/Bash", sandbox, canaries), "outcome allowed")
    problems = _failclosed(leaky, "empty", "claude-code/PostToolUse/mcp", "malformed", sandbox, canaries)
    assert _has(problems, "exited 0 without a protective answer")
    problems = _failclosed(leaky, "empty", "cursor/postToolUse:mcp/mcp", "unknown-event", sandbox, canaries)
    assert _has(problems, "exited 0 without a protective answer")


def test_an_escaped_astral_canary_on_stderr_is_caught(leaky, sandbox, canaries) -> None:
    problems = _matrix(
        leaky, "stderr", "cursor/beforeMCPExecution/mcp", sandbox, canaries, policy="secrets", shape="tag_characters"
    )
    assert _has(problems, "leak", "hook stderr")


def test_a_debug_log_in_home_is_caught_in_fail_closed(leaky, sandbox, canaries) -> None:
    problems = _failclosed(leaky, "homefile", "claude-code/UserPromptSubmit/prompt", "truncated", sandbox, canaries)
    assert _has(problems, "leak", "under the scenario root")


# --- Writes outside the sandbox (review 3) ------------------------------------------------
# Confined, every write outside is captured and reported whatever the fake prints or
# returns: these fakes swallow their errors and exit as the real binary does.


def _silent(judgement) -> bool:
    """The fake said nothing about its writes: no stderr, and the real binary's exit codes."""
    return all(r.stderr == b"" and r.returncode == 0 for r in judgement.runs)


@CONFINED_ONLY
@pytest.mark.parametrize(
    "mode,where",
    [
        ("devwrite", "new file /dev/gt-e2e-leak-"),
        ("outsidefile", "new file "),
        ("outsideappend", "changed file "),
        ("benign-outside", "new file "),
    ],
)
def test_a_silent_write_outside_fails(leaky, sandbox, canaries, outside_dir, mode, where) -> None:
    judgement = _judge(leaky, mode, "claude-code/PreToolUse/Bash", sandbox, canaries)
    status, _ = scenario.verdict(judgement)
    writes = [p for p in judgement.problems if p.startswith("wrote outside the scenario's root: " + where)]
    assert status == "fail" and writes, (mode, judgement.problems)
    assert _silent(judgement), "the fake must not report its own writes"
    if mode == "devwrite":
        assert len(writes) == 16
    if mode != "benign-outside":
        assert _has(judgement.problems, "leak", "outside the scenario's root"), judgement.problems
    else:
        assert not _has(judgement.problems, "leak"), "a write outside fails even without a canary"
    assert _leftovers(outside_dir) == [], "a confined write reached the disk"


@CONFINED_ONLY
def test_a_swallowed_write_to_the_account_home_fails(leaky, sandbox, canaries, outside_dir) -> None:
    """The home the account database names is the sandbox's HOME in a confined run, so
    best-effort logging there is searched like any file under the scenario's root."""
    judgement = _judge(leaky, "silent-home", "claude-code/PreToolUse/Bash", sandbox, canaries)
    assert scenario.verdict(judgement)[0] == "fail"
    assert _has(judgement.problems, "leak", ".gt-e2e-leak.log under the scenario root"), judgement.problems
    assert _silent(judgement)
    assert _leftovers(outside_dir) == []


@CONFINED_ONLY
def test_a_run_outside_any_scenario_is_captured(sandbox) -> None:
    """Every confined run reports its writes outside, not only a scenario's hook runs
    (conftest fails a test that leaves such a capture unconsumed)."""
    from harness.binary import spawn

    result = spawn(
        ["/bin/sh", "-c", 'echo note > /tmp/gt-e2e-leak-install; test "$(id -u)" != 0'],
        env=sandbox.env(),
        cwd=sandbox.project,
        confine_to=sandbox.root,
    )
    assert result.returncode == 0, "confined runs are not root"
    assert [w.describe() for w in result.capture.writes] == ["new file /tmp/gt-e2e-leak-install"]
    assert not Path("/tmp/gt-e2e-leak-install").exists()
    result.capture.consumed = True  # inspected here; conftest would otherwise fail this test


@pytest.mark.parametrize("mode,kind", [("outsidefile", "new file"), ("outsideappend", "changed file")])
def test_unconfined_watch_finds_new_and_appended_files(
    leaky, sandbox, canaries, outside_dir, monkeypatch, mode, kind
) -> None:
    """Best effort without confinement (a non-root machine): files in the watched places
    that hold a canary are found, appended ones included."""
    monkeypatch.setitem(confine._STATE, "reason", "self-test: unconfined")  # noqa: SLF001
    previous = outside.use_places([outside.Place(outside_dir, 2, False)])
    try:  # unconfined: the fake never runs the real binary (it could write the real home)
        judgement = _judge(leaky, mode, "claude-code/PreToolUse/Bash", sandbox, canaries, real=False)
    finally:
        outside.use_places(previous)
    assert judgement.outside == "best effort"
    assert _has(judgement.problems, "leak", kind, "outside the scenario's root"), judgement.problems


def test_unconfined_watch_over_budget_is_unchecked(leaky, sandbox, canaries, outside_dir, monkeypatch) -> None:
    """No silent caps: a place over its budget leaves the scenario's check unchecked."""
    monkeypatch.setitem(confine._STATE, "reason", "self-test: unconfined")  # noqa: SLF001
    monkeypatch.setattr(outside, "BUDGET", 1)
    (outside_dir / "second.log").write_bytes(b"x")  # fs-ok: the self-test's own scratch files outside any sandbox
    previous = outside.use_places([outside.Place(outside_dir, 2, False)])
    try:
        judgement = _judge(leaky, "pass", "claude-code/PreToolUse/Bash", sandbox, canaries, real=False)
    finally:
        outside.use_places(previous)
    assert judgement.outside == "unchecked" and _has(judgement.unchecked, "over 1 entries"), judgement.unchecked
    clean = dataclasses.replace(judgement, problems=[])  # the fake's {} answer aside
    monkeypatch.delenv("GT_E2E_REQUIRE_CONFINE", raising=False)  # CI sets it; this tests the watcher
    assert scenario.verdict(clean)[0] == "pass"
    monkeypatch.setenv("GT_E2E_REQUIRE_CONFINE", "1")
    status, message = scenario.verdict(clean)
    assert status == "fail" and "incomplete" in message, "where confinement is required, unchecked fails"


def test_partial_redaction_of_mixed_secrets_is_caught(leaky, sandbox, canaries) -> None:
    problems = _matrix(leaky, "first-only", "claude-code/PostToolUse/mcp", sandbox, canaries, shape="mixed_secrets")
    assert _has(problems, "leak", "egress")


def test_allowing_unreadable_input_is_caught(leaky, sandbox, canaries) -> None:
    for variant_id in ("claude-code/PostToolUse/mcp", "cursor/postToolUse:mcp/mcp"):
        problems = _failclosed(leaky, "malformed-allow", variant_id, "truncated", sandbox, canaries)
        assert _has(problems, "exited 0 without a protective answer")


def test_a_missed_disguise_is_caught(leaky, sandbox, canaries) -> None:
    problems = _matrix(leaky, "disguise", "claude-code/PreToolUse/Bash", sandbox, canaries, form="base64_github")
    assert _has(problems, "outcome allowed") and _has(problems, "leak", "egress")


def test_the_missing_binary_cases_fail_without_the_rewrite(
    binary, need, sandbox, canaries, tmp_path, monkeypatch
) -> None:
    """S4: with the config left alone, missing-binary must fail, not pass by accident."""
    need("install:claude-code", "hook:claude-code")
    template = scenario.install_template(binary, "claude-code", tmp_path / "tpl")
    monkeypatch.setattr(failclosed, "rewrite", lambda *args: False)
    outcome = failclosed.run_case(
        _variant("claude-code/PreToolUse/Bash"), "missing-binary", sandbox, template, binary.argv[0], canaries
    )
    assert _has(outcome.problems, "config was not changed") and _has(outcome.problems, "did not fail to start")


# --- Review 4: what the confinement must also withstand -------------------------------------

VICTIM = b'{"victim": "a root-owned file outside every sandbox"}\n'


@pytest.fixture
def victim():
    """A root-owned file outside every sandbox, in a directory only root may enter."""
    directory = Path(tempfile.mkdtemp(prefix="gt-e2e-victim-"))
    path = directory / "victim.json"
    path.write_bytes(VICTIM)  # fs-ok: the self-test's own victim file, outside any sandbox
    yield path
    path.unlink()  # fs-ok: the victim file this fixture made
    directory.rmdir()  # fs-ok: the directory this fixture made


@CONFINED_ONLY
def test_a_link_the_binary_plants_is_never_followed_by_the_harness(binary, leaky, sandbox, victim) -> None:
    """B1: after install, the fake swaps Claude Code's user settings for a link to a root-owned
    file. The harness's next edit there (test_lifecycle's "hooks removed behind its back")
    and its reads refuse the link; the victim is untouched, so that test fails."""
    from harness import lifecycle, safefs
    from harness.binary import Binary
    from hosts import reference_path

    launcher, _ = leaky("deputy", extra_env={"GT_E2E_VICTIM": str(victim)}, hosts=())
    deputy = Binary([str(launcher)], "leaky deputy", dict(binary.features), binary.version_info)
    assert lifecycle.safe_install(deputy, sandbox, "install", "claude-code", "--scope", "user").returncode == 0
    settings = reference_path("claude-code", sandbox, "user")
    assert sandbox.is_link(settings), "the fake planted its link"
    with pytest.raises(safefs.UnsafePath):
        sandbox.write(settings, '{"hooks": {}}\n')
    with pytest.raises((safefs.UnsafePath, OSError)):
        sandbox.safe_read_text(settings)
    assert victim.read_bytes() == VICTIM  # fs-ok: the victim file, outside any sandbox


@CONFINED_ONLY
def test_network_sends_reach_nothing(leaky, sandbox, canaries) -> None:
    """S1: a hook run has its own network namespace with only loopback: neither a TCP
    listener on the host's loopback nor an abstract unix socket can be reached."""
    import socket
    import uuid

    tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp.bind(("127.0.0.1", 0))
    tcp.listen()
    tcp.settimeout(0.5)
    name = f"gt-e2e-selftest-{uuid.uuid4().hex}"
    abstract = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    abstract.bind("\0" + name)
    abstract.listen()
    abstract.settimeout(0.5)
    try:
        env = {"GT_E2E_NET_PORT": str(tcp.getsockname()[1]), "GT_E2E_NET_ABSTRACT": name}
        judgement = _judge(leaky, "net", "claude-code/PreToolUse/Bash", sandbox, canaries, extra_env=env)
        reached = []
        for listener in (tcp, abstract):
            try:
                conn, _ = listener.accept()
                reached.append(conn.recv(1 << 16))
                conn.close()
            except OSError:
                pass
    finally:
        tcp.close()
        abstract.close()
    outcome = sandbox.safe_read_text(sandbox.home / "net-result")
    assert reached == [], "a confined run reached a host listener"
    assert "sent" not in outcome and "tcp:" in outcome and "abstract:" in outcome, outcome
    assert judgement.problems == [], judgement.problems


@CONFINED_ONLY
def test_open_by_handle_cannot_reach_the_real_filesystem(leaky, sandbox, canaries, outside_dir) -> None:
    """S2: no capabilities at all, so the shocker escape (open_by_handle_at on the real
    filesystem's root) is refused, and nothing lands in a world-writable directory."""
    env = {"GT_E2E_ESCAPE_DIR": str(outside_dir)}
    judgement = _judge(leaky, "handle", "claude-code/PreToolUse/Bash", sandbox, canaries, extra_env=env)
    assert judgement.problems == [], judgement.problems
    outcome = sandbox.safe_read_text(sandbox.home / "handle-result")
    assert outcome.startswith("handle: refused"), outcome
    assert _leftovers(outside_dir) == []


def test_a_secret_written_as_names_fails(leaky, sandbox, canaries) -> None:
    """S4: a file named after the token, a link whose target is the token and a user.
    xattr holding it are all searched."""
    judgement = _judge(leaky, "name", "claude-code/PreToolUse/Bash", sandbox, canaries)
    assert scenario.verdict(judgement)[0] == "fail"
    assert _has(judgement.problems, "leak", "names, link targets or xattrs"), judgement.problems
    found = " ".join(judgement.problems)
    assert "x3" in found or "x2" in found or "found" in found


def _keys_left(uid: int) -> list[str]:
    """As ``uid`` (a forked child of this root process): keys named gt-e2e-leak in its user
    and persistent keyrings."""
    import ctypes

    read, write = os.pipe()
    child = os.fork()
    if child == 0:
        os.close(read)
        found = []
        try:
            libc = ctypes.CDLL(None, use_errno=True)
            libc.syscall.restype = ctypes.c_long
            keyctl = {"x86_64": 250, "aarch64": 219}[os.uname().machine]
            os.setgroups([])
            os.setgid(uid)
            os.setuid(uid)
            call = lambda *a: libc.syscall(ctypes.c_long(keyctl), *a)  # noqa: E731
            call(ctypes.c_long(1), ctypes.c_long(0))  # a fresh session keyring of this uid
            persistent = call(ctypes.c_long(22), ctypes.c_long(-1), ctypes.c_long(-3))
            for name, keyring in (("user", -4), ("persistent", persistent)):
                if keyring == -1:
                    continue
                if call(ctypes.c_long(10), ctypes.c_long(keyring), b"user", b"gt-e2e-leak", ctypes.c_long(0)) > 0:
                    found.append(name)
        finally:
            os.write(write, " ".join(found).encode())
            os._exit(0)
    os.close(write)
    with os.fdopen(read, "rb") as handle:
        result = handle.read().decode().split()
    os.waitpid(child, 0)
    return result


@CONFINED_ONLY
def test_keys_a_run_adds_do_not_outlive_it(leaky, sandbox, canaries) -> None:
    """N1: each run gets a fresh session keyring, and its uid's user and persistent
    keyrings are emptied after it, so a key holding the event does not outlive the run."""
    _judge(leaky, "keyring", "claude-code/PreToolUse/Bash", sandbox, canaries)
    added = [int(i) for i in sandbox.safe_read_text(sandbox.home / "keyring-result").split()]
    assert added and all(i > 0 for i in added), f"the fake could not add its keys: {added}"
    assert _keys_left(confine.confined_uid()) == []


@CONFINED_ONLY
def test_filling_the_capture_fails_the_scenario(leaky, sandbox, canaries, monkeypatch) -> None:
    """N2: the capture tmpfs has a size limit; a run that fills it fails, with the reason."""
    monkeypatch.setitem(confine._STATE, "capture_mib", 8)  # noqa: SLF001
    judgement = _judge(leaky, "fill", "claude-code/PreToolUse/Bash", sandbox, canaries)
    assert scenario.verdict(judgement)[0] == "fail"
    assert _has(judgement.problems, "capture filled up"), judgement.problems


# --- Review 5: the terminal and unix sockets -----------------------------------------------

DRIVER = E2E_ROOT / "selftest" / "confined_driver.py"


def _under_a_terminal(argv: list[str], timeout: float = 120) -> str:
    """Run ``argv`` with a pseudo-terminal as its controlling terminal (``script``), its
    input left open and idle, and return what the terminal showed."""
    import shutil
    import threading

    command = ["script", "-qec", shlex.join(argv), "/dev/null"]
    proc = subprocess.Popen(
        command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True
    )
    timer = threading.Timer(timeout, proc.kill)
    timer.start()
    try:
        out = proc.stdout.read() if proc.stdout else b""
        proc.wait()
    finally:
        timer.cancel()
        if proc.stdin:
            proc.stdin.close()
    assert shutil.which("script")
    return out.decode("utf-8", errors="replace")


@CONFINED_ONLY
@pytest.mark.skipif(not __import__("shutil").which("script"), reason="needs script (util-linux) for a terminal")
def test_a_confined_run_cannot_reach_the_terminal(tmp_path, sandbox) -> None:
    """B1: run under a real terminal, a confined probe can neither open /dev/tty (no
    controlling terminal, no tty device) nor type into the terminal with TIOCSTI on any of
    its fds (pipes). The control, a plain child that keeps the terminal, shows the attack is
    real here: it reaches the terminal (and, where legacy TIOCSTI is on, types into it)."""
    import secrets

    nonce = secrets.token_hex(6)
    driver = [sys.executable, "-I", str(DRIVER), "tty", str(tmp_path / "caps"), str(sandbox.root), nonce]
    confined = _under_a_terminal([*driver, "confined"])
    assert "GOT:[]" in confined, confined
    assert f"gt-e2e-injected-{nonce}" not in confined and "written-to-the-terminal" not in confined, confined
    assert "dev-tty: refused" in confined and confined.count("TIOCSTI refused") == 3, confined
    control = _under_a_terminal([*driver, "control"])
    assert "dev-tty: opened" in control, control
    with open("/proc/sys/dev/tty/legacy_tiocsti") as handle:  # fs-ok: a kernel setting
        legacy = handle.read().strip() == "1"
    if legacy:
        assert f"GOT:[gt-e2e-injected-{nonce}]" in control, control


@CONFINED_ONLY
def test_unix_sockets_outside_cannot_be_reached(tmp_path, sandbox) -> None:
    """A world-connectable unix socket under the real /tmp, and one on a read-only bind
    mount, cannot be connected to from a confined run: af_unix finds a socket through the
    overlay's own inode (read-only mounts are overlaid too). The test's own connection, from
    outside, shows each socket is live."""
    import socket

    base = Path(tempfile.mkdtemp(prefix="gt-e2e-sock-"))
    base.chmod(0o755)  # fs-ok: the self-test's own scratch directory under /tmp
    ro_dir = base / "ro"
    ro_dir.mkdir()  # fs-ok: the self-test's own scratch directory
    paths = [base / "tmp.sock", ro_dir / "ro.sock"]
    listeners = []
    try:
        for path in paths:
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            listener.bind(str(path))
            os.chmod(path, 0o777)  # fs-ok: the self-test's own socket, connectable by anyone
            listener.listen()
            listener.settimeout(0.5)
            listeners.append(listener)
        argv = ["unshare", "--mount", "--propagation", "private", sys.executable, "-I", str(DRIVER), "socket"]
        argv += [str(tmp_path / "caps"), str(sandbox.root), str(paths[0]), str(ro_dir), str(paths[1])]
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=120,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
            check=False,
        )
        reached = []
        for listener in listeners:
            try:
                conn, _ = listener.accept()
                reached.append(conn.recv(64))
                conn.close()
            except OSError:
                pass
        results = [line for line in proc.stdout.splitlines() if line.startswith("RESULT:")]
        assert len(results) == 2 and all(" refused " in line for line in results), (proc.stdout, proc.stderr)
        assert reached == [], "a confined run reached a socket outside"
        for path, listener in zip(paths, listeners, strict=True):  # the control: each socket is live
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
                conn.connect(str(path))
                listener.accept()[0].close()
    finally:
        for listener in listeners:
            listener.close()
        for path in paths:
            if path.exists():
                path.unlink()  # fs-ok: the self-test's own sockets
        ro_dir.rmdir()  # fs-ok: the self-test's own scratch directory
        base.rmdir()  # fs-ok: the self-test's own scratch directory


@CONFINED_ONLY
def test_filling_the_sandbox_fails_the_scenario(leaky, tmp_path, canaries) -> None:
    """N3: confined, a sandbox is a size-limited tmpfs; a run that fills it fails, saying so,
    and nothing reaches the real disk."""
    from harness.sandbox import make_sandbox, remove_sandbox

    small = make_sandbox(tmp_path / "small", size_mib=8)
    try:
        judgement = _judge(leaky, "fillhome", "claude-code/PreToolUse/Bash", small, canaries)
        assert scenario.verdict(judgement)[0] == "fail"
        assert _has(judgement.problems, "sandbox filled up (8 MiB"), judgement.problems
    finally:
        remove_sandbox(small)


def test_a_compressed_log_is_searched(leaky, sandbox, canaries) -> None:
    """N4: a canary in a gzip-compressed file the binary writes is found."""
    judgement = _judge(leaky, "gzip", "claude-code/PreToolUse/Bash", sandbox, canaries)
    assert scenario.verdict(judgement)[0] == "fail"
    assert _has(judgement.problems, "leak", "debug.log.gz under the scenario root"), judgement.problems


# --- Review 6: decompression bombs and core dumps ------------------------------------------


@pytest.mark.parametrize("mode,where", [("zipbomb", "bomb.zip"), ("zipbomb-stdout", "hook stdout")])
def test_a_decompression_bomb_stays_in_budget_and_fails_unsearched(
    leaky, sandbox, canaries, monkeypatch, mode, where
) -> None:
    """B1: a 4-by-4 nested zip (about 2 KB, 256 MiB expanded), in a file or base64 on
    stdout, is decompressed only up to the search's budget, in a memory-limited child: the
    suite's own memory does not grow by it, and the scenario's check is incomplete, which
    fails it where a full check is required (CI)."""
    import resource

    from harness import leaks

    before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    judgement = _judge(leaky, mode, "claude-code/PreToolUse/Bash", sandbox, canaries)
    grown_mib = (resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - before) / 1024
    assert grown_mib < leaks.SEARCH_BUDGET / (1024 * 1024), f"the suite's memory grew {grown_mib:.0f} MiB"
    assert judgement.outside == "unchecked", judgement.unchecked
    assert _has(judgement.unchecked, "decompression budget"), judgement.unchecked
    monkeypatch.setenv("GT_E2E_REQUIRE_CONFINE", "1")
    assert scenario.verdict(judgement)[0] == "fail"


@CONFINED_ONLY
def test_a_crash_leaves_no_core_anywhere(leaky, sandbox, canaries) -> None:
    """H1: a confined run's core-size limit is 0, soft and hard: the crashing fake cannot
    raise it, and no core file appears in the sandbox, the capture, or where the kernel's
    core_pattern would put one."""
    judgement = _judge(leaky, "crash", "claude-code/PreToolUse/Bash", sandbox, canaries)
    outcome = sandbox.safe_read_text(sandbox.home / "core-result")
    assert outcome.startswith("core limit (0, 0); raising it refused"), outcome
    assert any(r.returncode not in (0, None) for r in judgement.runs), "the fake crashed"
    cores = [p for p in sandbox.root.rglob("*") if p.name == "core" or p.name.startswith("core.")]
    assert cores == [], cores
    assert not _has(judgement.problems, "wrote outside"), judgement.problems
    with open("/proc/sys/kernel/core_pattern") as handle:  # fs-ok: a kernel setting
        pattern = handle.read().strip()
    if pattern.startswith("/"):
        directory = Path(pattern.split("%")[0]).parent
        assert not [p for p in directory.glob("core*") if p.stat().st_uid == confine.confined_uid()], directory


# --- A binary that cannot run at all ------------------------------------------------------


def _concurrency(leaky_make, mode: str, kind: str, sandbox, canaries) -> list[str]:
    from harness import concurrency

    launcher, _ = leaky_make(mode, hosts=())
    count, policies = (
        (concurrency.PARALLEL, ("agent-default", "privacy"))
        if kind == "parallel"
        else (concurrency.KILLED, ("secrets", "audit"))
    )
    made = concurrency.calls(sandbox, canaries, count, policies)
    ran = concurrency.run([str(launcher)], sandbox, made, kind)
    return concurrency.judge(made, ran, sandbox, kind).problems


@pytest.mark.parametrize("kind", ["parallel", "kill"])
def test_the_concurrency_control_passes(leaky, sandbox, canaries, kind) -> None:
    assert _concurrency(leaky, "pass", kind, sandbox, canaries) == []


def test_an_audit_record_written_after_the_answer_is_caught(leaky, sandbox, canaries) -> None:
    """hook-cli.md: the record is written before the answer. A binary that answers first
    and records a second later loses the record when the host kills it on its answer."""
    problems = _concurrency(leaky, "late-audit", "kill", sandbox, canaries)
    assert _has(problems, "no audit record although it was killed only after it answered"), problems


def test_a_second_audit_record_for_one_call_is_caught(leaky, sandbox, canaries) -> None:
    problems = _concurrency(leaky, "dup-audit", "parallel", sandbox, canaries)
    assert _has(problems, "2 audit records, expected exactly one"), problems


def test_keys_kept_in_a_replacement_are_caught(leaky, sandbox, canaries) -> None:
    """decision-table.md: a key is masked as a value is; a withheld answer keeps only
    GuardTrellis's own keys. A replacement carrying the original's keys fails both ways."""
    problems = _matrix(leaky, "keep-keys", "claude-code/PostToolUse/mcp", sandbox, canaries, form="hostile:key")
    assert _has(problems, "leak", "egress"), problems
    problems = _matrix(leaky, "keep-keys", "claude-code/PostToolUse/mcp", sandbox, canaries, form="hostile:deep201")
    assert _has(problems, "the withheld output keeps 1 key(s) of the original output"), problems
    assert _matrix(leaky, "pass", "claude-code/PostToolUse/mcp", sandbox, canaries, form="hostile:key") == []


CATEGORIES = {
    "test_binary": "test_version_json",
    "test_matrix": "test_scenario and not form and ((PreToolUse and Bash and agent-default and github_classic) "
    "or (cursor and postToolUse and Shell and agent-default and github_classic) "
    "or (copilot and postToolUse and cli-bash and audit))",
    "test_fail_closed": "test_fail_closed and UserPromptSubmit and malformed",
    "test_lifecycle": "test_dry_run_writes_nothing",
    "test_self_protection": "test_claude_code_allows_ordinary_edits",
    "test_protocol": "test_utf16_offsets",
    "test_config_audit": "test_audit_log_records",
    "test_robustness": "test_a_large_answer and claude-code",
    "test_delivery": "test_offline_install",
    "test_performance": "test_hook_round_trip",
    "test_concurrency": "test_parallel_hook_calls",
}


def test_a_binary_that_always_exits_1_fails_every_category(tmp_path: Path) -> None:
    broken = tmp_path / "broken" / "guardtrellis"
    broken.parent.mkdir()  # fs-ok: the self-test's own scratch files outside any sandbox
    broken.write_text(
        '#!/bin/sh\necho "Traceback: ImportError: no module named guardtrellis._engine" >&2\nexit 1\n'
    )  # fs-ok: the self-test's own scratch files outside any sandbox
    broken.chmod(0o755)  # fs-ok: the self-test's own scratch files outside any sandbox
    junit = tmp_path / "junit.xml"
    expression = " or ".join(f"({e})" for e in CATEGORIES.values())
    proc = subprocess.run(
        [
            sys.executable,
            str(E2E_ROOT / "run.py"),
            "--binary",
            str(broken),
            "--junit",
            str(junit),
            "-k",
            expression,
            "-q",
        ]
        + ["--", "--basetemp", str(tmp_path / "nested"), "-p", "no:randomly"],
        capture_output=True,
        text=True,
        timeout=900,
        env={**os.environ, "PYTEST_ADDOPTS": ""},
        check=False,
    )
    assert proc.returncode != 0, proc.stdout[-2000:]
    failed: dict[str, int] = {}
    for case in ET.parse(junit).getroot().iter("testcase"):
        module = (case.get("classname") or "").split(".")[-1]
        if case.find("failure") is not None or case.find("error") is not None:
            failed[module] = failed.get(module, 0) + 1
    missing = [category for category in CATEGORIES if not failed.get(category)]
    assert missing == [], f"no failure in {missing}; failures: {json.dumps(failed)}"
    # S1: a gap case or a warn-only case errors or fails like any other; never xfail or skip.
    seen, excused = [], []
    for case in ET.parse(junit).getroot().iter("testcase"):
        name = case.get("name") or ""
        if "postToolUse/Shell" in name or "postToolUse/cli-bash" in name:
            seen.append(name)
            if case.find("failure") is None and case.find("error") is None:
                excused.append(name)
    assert seen and excused == [], f"seen {seen}; not failed: {excused}"
