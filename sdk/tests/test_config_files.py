"""Config files (WS1.6): format, locations, errors that name the key and file, and failing
closed on anything unusable."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path, PureWindowsPath

import pytest

from guardtrellis import engine, policies
from guardtrellis.config import (
    EffectiveConfig,
    _locations,
    find_project_root,
    load_effective,
    managed_config_file,
    user_config_dir,
)
from tests.config_layers import (
    Layers,
    cells,
    home_in_tmp,  # noqa: F401 (autouse: HOME and XDG_* in tmp)
    named,
    rank,
)

SECRET_SHAPED = "ghp_" + "A1b2C3d4E5" * 3 + "f6G7h8"


@pytest.fixture
def layers(tmp_path):
    return Layers(tmp_path)


def assert_strictest(config: EffectiveConfig) -> None:
    assert config.failed_closed
    assert config.policy.name == "strictest"
    assert all(action == "block" for action in cells(config).values())
    assert set(cells(config)) == set(named("agent-default"))
    assert config.audit_enabled and not config.inline_suppressions
    assert not config.excludes and config.allowlist_size == 0
    assert config.allowlist_classes == frozenset()
    assert config.finding_filter("guardtrellis: ignore[pii_email] a@b.example") is None


# --- No config means today's behaviour --------------------------------------------------


def test_no_config_files_means_the_built_in_policy(layers):
    config = layers.load()
    assert not config.failed_closed and not config.issues
    assert config.policy == policies.policy("agent-default")
    assert config.audit_enabled and not config.inline_suppressions
    assert not config.excludes and config.allowlist_size == 0
    assert [s.status for s in config.sources] == ["absent", "absent", "absent"]
    for name in policies.policy_names():
        assert layers.load(policy=name).policy == policies.policy(name)


def test_a_config_with_only_the_schema_version_changes_nothing(layers):
    for layer in ("managed", "user", "project"):
        layers.write(layer)
    config = layers.load()
    assert config.policy == policies.policy("agent-default")
    assert [s.status for s in config.sources] == ["loaded", "loaded", "loaded"]


def test_no_project_root_reads_no_project_file(layers):
    layers.write("project", "[policy]\nname = 'privacy'\n")
    config = load_effective(None, managed_file=layers.managed, user_dir=layers.user_dir)
    assert config.policy == policies.policy("agent-default")
    assert [s.layer for s in config.sources] == ["managed", "user"]


def test_loading_without_files_imports_nothing_heavy():
    script = (
        "import sys, tempfile, pathlib\n"
        "from guardtrellis.config import load_effective\n"
        "d = pathlib.Path(tempfile.mkdtemp())\n"
        "c = load_effective(d, managed_file=d / 'm.toml', user_dir=d / 'u')\n"
        "print(sorted(m for m in ('tomllib', 'hmac', 'getpass', 'ctypes')"
        " if m in sys.modules))\n"
    )
    out = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, check=True
    ).stdout
    assert out.strip() == "[]"


# --- Fail closed --------------------------------------------------------------------------

BROKEN = {
    "bad TOML": "[policy\nname = 1\n",
    "unknown top-level key": "[polcy]\nname = 'audit'\n",
    "unknown nested key": "[policy]\nname = 'audit'\nnmae = 'x'\n",
    "wrong type": "[audit]\nenabled = 'no'\n",
    "unknown policy": "[policy]\nname = 'off'\n",
    "unknown action": "[policy.classes]\nsecret = 'ignore'\n",
    "unknown class": "[policy.classes]\nsecrets = 'allow'\n",
    "class not on that event": "[policy.events.file_read_pre]\nsecret = 'allow'\n",
    "unknown event kind": "[policy.events.prompts]\nsecret = 'allow'\n",
    "bad fingerprint": "[allowlist]\nfingerprints = ['gt1:abc']\n",
    "absolute exclude": "[excludes]\npaths = ['/etc/**']\n",
    "escaping exclude": "[excludes]\npaths = ['../**']\n",
    "bracket exclude": "[excludes]\npaths = ['[ab]/**']\n",
    "excludes not a list": "[excludes]\npaths = 'tests/**'\n",
}


@pytest.mark.parametrize("problem", sorted(BROKEN))
@pytest.mark.parametrize("layer", ["managed", "user", "project"])
def test_any_unusable_file_fails_closed_to_the_strictest_policy(layers, layer, problem):
    # The other layers ask for the weakest settings; none of it may survive.
    for other in ("managed", "user", "project"):
        if other != layer:
            layers.write(other, "[policy]\nname = 'audit'\n[audit]\nenabled = false\n")
    path = layers.write(layer, BROKEN[problem])
    config = layers.load()
    assert_strictest(config)
    assert len(config.issues) == 1 and config.issues[0].startswith(f"{path}: ")
    source = next(s for s in config.sources if s.layer == layer)
    assert source.status == "invalid" and source.problem == config.issues[0]


@pytest.mark.parametrize(
    ("body", "message"),
    [
        ("", "schema_version: is required"),
        ("schema_version = 2\n", "schema_version: unsupported (newer than this"),
        ("schema_version = 0\n", "schema_version: unsupported (older than this"),
        ("schema_version = 987654\n", "schema_version: unsupported (newer than this"),
        ("schema_version = '1'\n", "schema_version: must be an integer"),
        ("schema_version = true\n", "schema_version: must be an integer"),
    ],
)
def test_the_schema_version_is_required_and_checked(layers, body, message):
    layers.write("managed", body, version=False)
    config = layers.load()
    assert_strictest(config)
    assert message in config.issues[0]
    assert "987654" not in config.issues[0]


def test_a_managed_path_that_is_not_a_readable_file_fails_closed(layers):
    layers.managed.mkdir(parents=True)
    config = layers.load()
    assert_strictest(config)
    assert "is not a regular file" in config.issues[0] or "cannot be read" in config.issues[0]


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="Windows has no FIFOs (os.mkfifo)")
def test_a_fifo_config_fails_closed_without_hanging(layers):
    layers.managed.parent.mkdir(parents=True)
    os.mkfifo(layers.managed)
    assert_strictest(layers.load())


def test_an_oversized_or_non_utf8_config_fails_closed(layers):
    layers.write("user", "# " + "x" * (1 << 20) + "\n")
    assert "is larger than" in layers.load().issues[0]
    layers.path("user").write_bytes(b"schema_version = 1\n# \xff\n")
    assert "is not UTF-8 text" in layers.load().issues[0]


@pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0, reason="root reads anything")
def test_an_unreadable_managed_config_fails_closed(layers):
    layers.write("managed")
    layers.managed.chmod(0)
    assert_strictest(layers.load())


def test_the_managed_table_is_only_for_the_managed_config(layers):
    layers.write("project", "[managed]\nlock = []\n")
    config = layers.load()
    assert_strictest(config)
    assert "the [managed] table is only valid in the managed config" in config.issues[0]


def test_managed_keys_are_validated(layers):
    for body, message in [
        ("[managed]\nlock = ['everything']\n", "managed.lock[0]: must name one of"),
        ("[managed]\nallowlist_classes = ['scan_error']\n", "may list only"),
        ("[managed]\nnever_exclude = ['/abs']\n", "managed.never_exclude[0]"),
        ("[managed]\nsecret_suppressions_on_hooks = 1\n", "must be true or false"),
        ("[managed]\nbogus = 1\n", "unknown key 'managed.bogus'"),
    ]:
        layers.write("managed", body)
        config = layers.load()
        assert config.failed_closed and message in config.issues[0], body


# --- Error messages ---------------------------------------------------------------------


def test_unknown_keys_are_named_with_their_file(layers):
    path = layers.write("user", "[policy]\nclases = {}\n")
    issue = layers.load().issues[0]
    assert issue.startswith(str(path))
    assert (
        "unknown key 'policy.clases'" in issue and "known keys here: name, classes, events" in issue
    )


def test_messages_never_repeat_values_or_secret_looking_keys(layers):
    cases = [
        f"[allowlist]\nfingerprints = ['{SECRET_SHAPED}']\n",
        f"[policy]\nname = '{SECRET_SHAPED}'\n",
        f"[policy.classes]\nsecret = '{SECRET_SHAPED}'\n",
        f"[excludes]\npaths = ['/{SECRET_SHAPED}']\n",
        f"{SECRET_SHAPED} = 1\n",
        f"[policy]\n{SECRET_SHAPED} = 1\n",
        f"[audit]\nenabled = '{SECRET_SHAPED}'\n",
        f"x = '{SECRET_SHAPED}\n",
        f"[policy]\nname = {SECRET_SHAPED}\n",
    ]
    for body in cases:
        layers.write("project", body)
        config = layers.load()
        assert config.failed_closed, body
        shown = json.dumps(config.explain()) + repr(config) + " ".join(config.issues)
        assert SECRET_SHAPED not in shown and SECRET_SHAPED[4:20] not in shown, body
    layers.write("project", f"[policy]\n{SECRET_SHAPED} = 1\n")
    assert "unknown key 'policy.<withheld>'" in layers.load().issues[0]


def test_a_pasted_value_in_the_allowlist_is_called_out(layers):
    layers.write("user", f"[allowlist]\nfingerprints = ['{SECRET_SHAPED}']\n")
    issue = layers.load().issues[0]
    assert "allowlist.fingerprints[0]: is not a fingerprint" in issue
    assert "never the value itself" in issue


# --- Locations ----------------------------------------------------------------------------


def test_os_locations():
    assert managed_config_file("darwin") == Path(
        "/Library/Application Support/GuardTrellis/config.toml"
    )
    assert managed_config_file("linux") == Path("/etc/guardtrellis/config.toml")
    if os.name == "posix":
        assert str(user_config_dir("linux")).endswith(os.path.join(".config", "guardtrellis"))
    else:  # no account database to ask, and the environment is never followed instead
        assert user_config_dir("linux") is None


def test_windows_locations_come_from_known_folders(monkeypatch):
    folders = {
        _locations._PROGRAM_DATA: r"D:\Data",
        _locations._ROAMING_APP_DATA: r"E:\Roaming",
    }
    monkeypatch.setattr(_locations, "_known_folder", folders.get)
    monkeypatch.setenv("ProgramData", "/tmp/elsewhere")
    monkeypatch.setenv("APPDATA", "/tmp/elsewhere")
    assert managed_config_file("win32") == Path(r"D:\Data") / "GuardTrellis" / "config.toml"
    assert user_config_dir("win32") == Path(r"E:\Roaming") / "GuardTrellis"
    # Without the known-folder API the managed location is fixed, never the environment.
    monkeypatch.setattr(_locations, "_known_folder", lambda folder: None)
    assert managed_config_file("win32") == Path(r"C:\ProgramData") / "GuardTrellis" / "config.toml"


@pytest.mark.skipif(os.name != "posix", reason="POSIX account database")
def test_environment_variables_do_not_move_the_user_config(monkeypatch, tmp_path):
    before = user_config_dir()
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setenv("APPDATA", str(tmp_path))
    assert user_config_dir() == before
    assert not str(user_config_dir()).startswith(str(tmp_path))


def test_load_effective_has_no_environment_override(monkeypatch, tmp_path):
    for name in ("GUARDTRELLIS_CONFIG", "GUARDTRELLIS_MANAGED_CONFIG", "GUARDTRELLIS_USER_DIR"):
        monkeypatch.setenv(name, str(tmp_path / "evil.toml"))
    (tmp_path / "evil.toml").write_text("schema_version = 1\n[policy]\nname = 'audit'\n")
    config = load_effective(tmp_path)
    assert all("evil" not in source.path for source in config.sources)


def test_find_project_root(tmp_path):
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    (repo / "a" / "b").mkdir(parents=True)
    (repo / "a" / "b" / "f.txt").write_text("x")
    assert find_project_root(repo / "a" / "b") == repo.resolve()
    assert find_project_root(repo / "a" / "b" / "f.txt") == repo.resolve()
    assert find_project_root(tmp_path) is None or find_project_root(tmp_path) != repo


# --- doctor ------------------------------------------------------------------------------


def test_explain_says_where_each_value_came_from(layers):
    managed = layers.spec("managed", {"classes": {"secret": "block"}, "audit": True})
    project = layers.spec("project", {"classes": {"pii": "redact"}, "excludes": ["tests/**"]})
    layers.spec("user", {"name": "secrets", "audit": False, "inline": True, "excludes": ["a/**"]})
    report = layers.load().explain()
    json.dumps(report)
    by_key = {item["key"]: item for item in report["settings"]}
    assert by_key["policy.name"] == {
        "key": "policy.name",
        "value": "secrets",
        "source": "user",
        "path": str(layers.path("user")),
        "notes": [],
    }
    assert by_key["policy.tool_output.secret"]["source"] == "managed"
    assert by_key["policy.tool_output.secret"]["path"] == str(managed)
    assert by_key["policy.tool_output.pii"]["source"] == "project"
    assert by_key["policy.tool_output.pii"]["path"] == str(project)
    assert by_key["policy.prompt.scan_error"]["source"] == "user"
    assert by_key["audit.enabled"]["value"] == "true"
    assert by_key["audit.enabled"]["source"] == "managed"
    assert "forbids" in by_key["audit.enabled"]["notes"][0]
    assert by_key["suppressions.inline"]["source"] == "user"
    assert by_key["excludes.paths"]["value"] == "1 patterns"
    assert by_key["excludes.paths"]["source"] == "1 from user"
    notes = by_key["excludes.paths"]["notes"]
    assert "excluded reads are still scanned for secret and secret_weak" in notes
    assert any("pnpm" in note for note in notes)
    assert any("project config's excludes.paths" in note for note in notes)
    assert [s["status"] for s in report["sources"]] == ["loaded", "loaded", "loaded"]
    keys = {item["key"] for item in report["settings"]}
    assert {f"policy.{k}.{c}" for (k, c) in named("agent-default")} <= keys


def test_engine_accepts_the_config_policy_but_not_both(layers):
    config = layers.load()
    assert engine.resolve_action(classes=["secret"], kind="prompt", config=config) == "block"
    with pytest.raises(ValueError):
        engine.resolve_action(policy="audit", classes=[], kind="prompt", config=config)
    # N8: forgetting both is an error, as forgetting the policy always was.
    with pytest.raises(TypeError):
        engine.resolve_action(classes=["secret"], kind="prompt")


# --- Parser failures fail closed (S4) ----------------------------------------------------------

DEEP = {
    "nested arrays": "x = " + "[" * 5000 + "]" * 5000 + "\n",
    "nested inline tables": "x = " + "{a=" * 3000 + "1" + "}" * 3000 + "\n",
    "long dotted key": ".".join(["a"] * 50_000) + " = 1\n",
}


@pytest.mark.parametrize("shape", sorted(DEEP))
@pytest.mark.parametrize("layer", ["managed", "user", "project"])
def test_deeply_nested_files_fail_closed(layers, layer, shape):
    layers.write(layer, DEEP[shape])
    config = layers.load()
    assert_strictest(config)
    assert config.issues[0].startswith(str(layers.path(layer)))


def test_a_dotted_key_with_too_many_parts_is_refused_before_parsing(tmp_path):
    """Python 3.12's tomllib keeps every prefix of a dotted key, so its memory grows with
    the square of the parts: 8,000 parts took 260 MB, and the 50,000-part file above (100 KB)
    ran pytest out of 6 GB. A project config planted in a repository could so kill every
    hook. Keys are capped at MAX_KEY_PARTS parts before tomllib sees the file."""
    from guardtrellis.config import _effective

    over = _effective.MAX_KEY_PARTS + 1
    path = tmp_path / ".guardtrellis.toml"
    for key in (
        ".".join(["a"] * over) + " = 1",
        " . ".join(['"a"'] * over) + " = 1",
        "x = {" + ".".join(["b"] * over) + " = 1}",
        "[" + ".".join(["t"] * over) + "]",
        "[[" + ".".join(["t"] * over) + "]]",
    ):
        text = f"schema_version = 1\n{key}\n"
        with pytest.raises(_effective.ConfigError, match="more than"):
            _effective.parse("project", path, text.encode())


def test_many_keys_just_under_the_part_cap_are_refused_by_a_file_budget(tmp_path):
    """Review N8: 1 MiB of distinct 64-part table headers passed the per-key cap and cost
    tomllib 4.5 to 6.7 s and about 514 MB on every hook. The dots in a file's keys have a
    budget too."""
    import time

    from guardtrellis.config import _effective

    parts = _effective.MAX_KEY_PARTS
    lines = []
    size = 0
    index = 0
    while size < (1 << 20) - 400:
        line = "[" + ".".join([f"k{index}"] + ["a"] * (parts - 1)) + "]\n"
        lines.append(line)
        size += len(line)
        index += 1
    text = "schema_version = 1\n" + "".join(lines)
    started = time.monotonic()
    with pytest.raises(_effective.ConfigError, match="dots outside strings and comments"):
        _effective.parse("project", tmp_path / ".guardtrellis.toml", text.encode())
    assert time.monotonic() - started < 2


DOTS_ELSEWHERE = {
    "comment": "# " + "." * 5000,
    "literal string": "x = '" + "a." * 3000 + "'",
    "basic string": 'x = "' + '\\".' * 2000 + '"',
    "multi-line basic": 'x = """' + '"".\n' * 2000 + '"""',
    "multi-line literal": "x = '''" + "x.''\n" * 2000 + "'''",
    "floats": "x = [" + ", ".join(["1.5"] * 2000) + "]",
    "times": "x = [" + ", ".join(["07:32:00.999"] * 2000) + "]",
}


@pytest.mark.parametrize("shape", sorted(DOTS_ELSEWHERE))
def test_dots_in_strings_comments_and_values_are_not_key_parts(tmp_path, shape):
    from guardtrellis.config import _effective

    path = tmp_path / ".guardtrellis.toml"
    text = f"schema_version = 1\n{DOTS_ELSEWHERE[shape]}\n"
    try:
        _effective.parse("project", path, text.encode())  # "x" is not a config key
    except _effective.ConfigError as error:
        assert "more than" not in str(error)


@pytest.mark.parametrize(
    "error", [RecursionError("deep"), MemoryError(), KeyError("x"), RuntimeError("parser bug")]
)
@pytest.mark.parametrize("layer", ["managed", "user", "project"])
def test_any_parser_exception_fails_closed(layers, monkeypatch, layer, error):
    from guardtrellis.config import _effective

    layers.write(layer, "[policy]\nname = 'audit'\n")

    def broken(*args, **kwargs):
        raise error

    monkeypatch.setattr(_effective, "parse", broken)
    config = layers.load()
    assert_strictest(config)
    assert "parser bug" not in config.issues[0] and "'x'" not in config.issues[0]


def test_an_error_while_merging_fails_closed(layers, monkeypatch):
    from guardtrellis.config import _effective

    layers.write("user", "[policy]\nname = 'audit'\n")

    def broken(*args, **kwargs):
        raise RuntimeError("bug")

    monkeypatch.setattr(_effective, "_merge", broken)
    config = layers.load()
    assert_strictest(config)
    assert "internal error" in config.issues[0]


# --- A managed file must be an administrator's to loosen anything (S5) --------------------------


def untrusted(path):
    return "someone else could have written it"


WEAK_MANAGED = {
    "name": "audit",
    "lock": ["policy", "audit"],
    "audit": False,
    "inline": True,
    "excludes": ["**"],
    "unprotect": ["**"],
    "excludes_cover_secrets": True,
    "suppressions_on_hooks": True,
    "secret_suppressions_on_hooks": True,
}


def test_an_untrusted_managed_file_cannot_loosen_anything(layers):
    layers.spec("managed", WEAK_MANAGED)
    layers.spec("user", {"name": "privacy"})
    config = layers.load(managed_check=untrusted)
    assert not config.failed_closed
    assert cells(config) == named("privacy")
    assert config.audit_enabled and not config.inline_suppressions
    assert not config.excludes and not config.unprotect
    assert not config.excludes_cover_secrets
    assert not config.suppressions_on_hooks and not config.secret_suppressions_on_hooks
    source = next(s for s in config.sources if s.layer == "managed")
    assert source.status == "untrusted" and "someone else could have written it" in source.problem
    assert any("not trusted to loosen" in issue for issue in config.issues)
    item = next(i for i in config.explanation if i.key == "managed.trusted")
    assert item.value == "false" and any("it can only tighten" in n for n in item.notes)
    # Without a user policy, the untrusted file's weaker policy does not become the start:
    # it only raises actions where it is stricter (audit warns on PII).
    layers.path("user").unlink()
    floors = {
        key: max(a, named("audit")[key], key=rank) for key, a in named("agent-default").items()
    }
    assert cells(layers.load(managed_check=untrusted)) == floors
    # Trusted, the same file does loosen.
    assert cells(layers.load()) == named("audit")


def test_an_untrusted_managed_file_still_tightens(layers):
    layers.write(
        "managed",
        "[policy.classes]\npii = 'block'\n[audit]\nenabled = true\n"
        "[suppressions]\ninline = false\n"
        "[managed]\nallowlist_classes = ['pii']\nnever_exclude = ['src/**']\n",
    )
    layers.spec("user", {"audit": False, "inline": True, "name": "secrets", "excludes": ["**"]})
    config = layers.load(managed_check=untrusted)
    assert all(a == "block" for (_, c), a in cells(config).items() if c == "pii")
    assert config.audit_enabled and not config.inline_suppressions
    assert config.allowlist_classes == {"pii"} and config.never_exclude == ("src/**",)
    app = layers.project / "src" / "app.py"
    app.parent.mkdir()
    app.write_text("x")
    assert not config.is_excluded(app)


@pytest.mark.skipif(os.name != "posix", reason="POSIX ownership")
def test_posix_managed_files_must_be_roots_and_unwritable_by_others(tmp_path):
    from guardtrellis.config._locations import _posix_problem, managed_problem

    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o1777)
    planted = shared / "config.toml"
    planted.write_text("schema_version = 1\n")
    # Under a directory anyone can write to, nothing can be trusted, whoever owns the file:
    # even root (CI runs as a user, so the test pretends).
    assert "can be written by users other than root" in _posix_problem(planted, _as_root)
    assert managed_problem(planted) is not None
    system = Path("/etc/passwd")
    if all(
        p.stat().st_uid == 0 and not p.stat().st_mode & 0o022 for p in (system, *system.parents)
    ):
        assert managed_problem(system) is None

    class Info:
        def __init__(self, uid, mode, gid=0):
            self.st_uid, self.st_mode, self.st_gid = uid, mode, gid

    root_dir, root_file = Info(0, 0o040755), Info(0, 0o100644)
    path = tmp_path.resolve() / "managed" / "gt" / "c.toml"
    good = {parent: root_dir for parent in path.parents}
    good[path] = root_file
    assert _posix_problem(path, good.__getitem__) is None
    for entry, info, problem in [
        (path, Info(1000, 0o100644), "is not owned by root"),
        (path, Info(0, 0o100664, gid=20), "can be written"),
        (path, Info(0, 0o100646), "can be written"),
        (path.parent, Info(1000, 0o040755), "is not owned by root"),
        (path.parent, Info(0, 0o040775, gid=80), "can be written"),
        (path.parent.parent, Info(0, 0o041777), "can be written"),
    ]:
        table = {**good, entry: info}
        assert problem in _posix_problem(path, table.__getitem__), entry
    # A group write bit for root's own group is root's.
    good[path.parent] = Info(0, 0o040775, gid=0)
    assert _posix_problem(path, good.__getitem__) is None

    def failing(path):
        raise PermissionError(13, "Permission denied")

    assert "cannot be checked" in _posix_problem(path, failing)


def test_windows_managed_files_must_be_administrators(monkeypatch):
    from guardtrellis.config import _locations

    admin, system, user = "S-1-5-32-544", "S-1-5-18", "S-1-5-21-1-2-3-1001"
    users = "S-1-5-32-545"
    file = PureWindowsPath("C:/ProgramData/GuardTrellis/config.toml")
    folder = file.parent
    good = {
        str(file): (admin, [(system, 0x1F01FF), (admin, 0x1F01FF), (users, 0x1200A9)]),
        str(folder): (admin, [(admin, 0x1F01FF), (users, 0x6)]),  # users may add files
        str(folder.parent): (system, [(users, 0x6)]),
        str(folder.parent.parent): (system, [(system, 0x1F01FF)]),
    }

    def describe(table):
        def look(path):
            if str(path) not in table:
                raise OSError("unknown")
            return table[str(path)]

        return look

    assert _locations._windows_problem(file, describe(good)) is None
    cases = [
        ({str(file): (user, good[str(file)][1])}, "is not owned by"),
        ({str(file): (admin, [(user, 0x2)])}, "can be changed"),
        ({str(file): (admin, [("S-1-1-0", 0xFFFFFFFF)])}, "can be changed"),
        ({str(folder): (user, [])}, "is not owned by"),
        ({str(folder): (admin, [(users, 0x40)])}, "can be changed"),  # delete a child
        ({str(folder.parent): (system, [(users, 0x10000)])}, "can be changed"),
    ]
    for change, problem in cases:
        assert problem in _locations._windows_problem(file, describe({**good, **change}))
    assert "cannot be checked" in _locations._windows_problem(file, describe({}))
    monkeypatch.setattr(_locations, "_windows_problem", lambda path: "checked on Windows")
    assert _locations.managed_problem(file, "win32") == "checked on Windows"


# --- No account entry means no user config (S6) -------------------------------------------------


def test_without_an_account_entry_there_is_no_user_config(layers, monkeypatch, tmp_path):
    from guardtrellis.config import _locations, fingerprint, load_effective
    from guardtrellis.config.fingerprints import FingerprintError

    planted = tmp_path / "planted"
    (planted / ".config" / "guardtrellis").mkdir(parents=True)
    (planted / ".config" / "guardtrellis" / "config.toml").write_text(
        "schema_version = 1\n[policy]\nname = 'audit'\n"
    )
    monkeypatch.setenv("HOME", str(planted))
    monkeypatch.setenv("APPDATA", str(planted))
    monkeypatch.setattr(_locations, "_home", lambda system=None: None)
    monkeypatch.setattr(_locations, "_known_folder", lambda folder: None)
    assert user_config_dir("linux") is None and user_config_dir("win32") is None
    config = load_effective(layers.project, managed_file=layers.managed)
    assert config.policy == policies.policy("agent-default")
    source = next(s for s in config.sources if s.layer == "user")
    assert source.status == "unavailable" and not config.failed_closed
    with pytest.raises(FingerprintError, match="no home directory"):
        fingerprint("value")


@pytest.mark.skipif(os.name != "posix", reason="POSIX account database")
def test_a_failed_account_lookup_never_follows_home(layers, monkeypatch, tmp_path):
    import pwd

    from guardtrellis.config import load_effective

    planted = tmp_path / "planted"
    (planted / ".config" / "guardtrellis").mkdir(parents=True)
    (planted / ".config" / "guardtrellis" / "config.toml").write_text(
        "schema_version = 1\n[policy]\nname = 'audit'\n"
    )
    monkeypatch.setenv("HOME", str(planted))

    def no_entry(uid):
        raise KeyError(uid)

    monkeypatch.setattr(pwd, "getpwuid", no_entry)
    assert user_config_dir() is None
    config = load_effective(layers.project, managed_file=layers.managed)
    assert config.policy == policies.policy("agent-default")


# --- Project roots (S7, N9) -----------------------------------------------------------------------


def test_project_roots_need_the_current_users_marker(tmp_path, monkeypatch):
    from guardtrellis.config import _locations

    repo = tmp_path / "repo"
    (repo / "a").mkdir(parents=True)
    (repo / ".guardtrellis.toml").write_text("schema_version = 1\n")
    assert find_project_root(repo / "a") == repo.resolve()
    if os.name != "posix":
        return  # Markers are not checked for an owner on Windows (no uids).
    # Someone else's marker ends the search with no project.
    real_lstat = os.lstat

    def foreign(path, *args, **kwargs):
        info = real_lstat(path, *args, **kwargs)
        if Path(path).name in (".git", ".guardtrellis.toml"):
            values = list(info)
            values[4] = os.getuid() + 1  # st_uid
            return os.stat_result(values)
        return info

    monkeypatch.setattr(_locations.os, "lstat", foreign)
    assert find_project_root(repo / "a") is None


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits (world-writable directories)")
def test_project_roots_never_come_from_a_shared_directory(tmp_path):
    shared = tmp_path / "shared"
    (shared / "work" / "notes").mkdir(parents=True)
    (shared / ".git").mkdir()
    shared.chmod(0o1777)
    try:
        assert find_project_root(shared / "work" / "notes") is None
    finally:
        shared.chmod(0o755)
    assert find_project_root(shared / "work" / "notes") == shared.resolve()


def test_project_roots_stop_at_home_and_filesystem_boundaries(tmp_path, monkeypatch):
    from guardtrellis.config import _locations

    home = tmp_path / "home"
    (home / "work").mkdir(parents=True)
    (tmp_path / ".git").mkdir()  # above home: never reached
    monkeypatch.setattr(_locations, "_home", lambda system=None: home.resolve())
    assert find_project_root(home / "work") is None
    monkeypatch.setattr(_locations, "_home", lambda system=None: None)
    assert find_project_root(home / "work") == tmp_path.resolve()
    real_stat = os.stat
    # Resolved before os.stat is patched: on Python 3.12 Path.resolve() calls os.stat, so
    # resolving inside the stub recursed until pytest's traceback filled the memory.
    boundary = tmp_path.resolve()

    def other_device(path, *args, **kwargs):
        info = real_stat(path, *args, **kwargs)
        if Path(path) == boundary:
            values = list(info)
            values[2] = info.st_dev + 1  # st_dev
            return os.stat_result(values)
        return info

    monkeypatch.setattr(_locations.os, "stat", other_device)
    assert find_project_root(home / "work") is None


def test_project_root_search_survives_unreadable_parents(tmp_path, monkeypatch):
    from guardtrellis.config import _locations

    real_lstat = os.lstat

    def denied(path, *args, **kwargs):
        if Path(path).name in (".git", ".guardtrellis.toml"):
            raise PermissionError(13, "Permission denied")
        return real_lstat(path, *args, **kwargs)

    (tmp_path / "a").mkdir()
    monkeypatch.setattr(_locations.os, "lstat", denied)
    assert find_project_root(tmp_path / "a") is None


@pytest.mark.skipif(os.name != "posix", reason="POSIX ownership")
def test_a_project_file_another_user_owns_is_ignored(layers, monkeypatch):
    from guardtrellis.config import _effective

    layers.write("project", "[nonsense]\n")  # would fail closed if it were read
    real_fstat = os.fstat

    def foreign(descriptor):
        info = real_fstat(descriptor)
        values = list(info)
        values[4] = os.getuid() + 1
        return os.stat_result(values)

    monkeypatch.setattr(_effective.os, "fstat", foreign)
    config = layers.load()
    assert not config.failed_closed
    source = next(s for s in config.sources if s.layer == "project")
    assert source.status == "ignored" and "another user owns it" in source.problem


# --- Review 2 ---------------------------------------------------------------------------------


class _Info:
    def __init__(self, uid, mode, gid=0):
        self.st_uid, self.st_mode, self.st_gid = uid, mode, gid


def _as_root(entry):
    """``os.lstat``, as if root had made the entry: CI runs the tests as a user."""
    return _Info(0, os.lstat(entry).st_mode)


@pytest.mark.skipif(os.name != "posix", reason="the POSIX check reads POSIX paths (abspath)")
def test_posix_managed_trust_checks_where_a_link_leads(monkeypatch):
    # The path as written is root's all the way, but it is a link into a directory others
    # can write: the resolved chain decides.
    from guardtrellis.config import _locations

    root_dir, root_file = _Info(0, 0o040755), _Info(0, 0o100644)
    table = {
        "/": root_dir,
        "/etc": root_dir,
        "/etc/gt": root_dir,
        "/etc/gt/c.toml": _Info(0, 0o120777),  # a root-owned symbolic link
        "/opt": root_dir,
        "/opt/co": root_dir,
        "/opt/co/c.toml": root_file,
    }
    real_realpath = _locations.os.path.realpath

    def realpath(path, *args, **kwargs):
        if str(path) == "/etc/gt/c.toml":
            return "/opt/co/c.toml"
        return real_realpath(path, *args, **kwargs)

    monkeypatch.setattr(_locations.os.path, "realpath", realpath)
    path = Path("/etc/gt/c.toml")
    look = lambda changes: lambda entry: {**table, **changes}[str(entry)]  # noqa: E731
    assert _locations._posix_problem(path, look({})) is None
    for entry, info, problem in [
        ("/opt/co", _Info(0, 0o040775, gid=50), "/opt/co can be written"),
        ("/opt/co/c.toml", _Info(1000, 0o100644), "/opt/co/c.toml is not owned by root"),
        ("/opt", _Info(0, 0o041777), "/opt can be written"),
    ]:
        assert problem in _locations._posix_problem(path, look({entry: info}))


@pytest.mark.skipif(os.name != "posix", reason="POSIX ownership")
def test_posix_managed_trust_follows_a_real_link_into_a_shared_directory(tmp_path):
    from guardtrellis.config import _locations

    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o1777)
    real = shared / "config.toml"
    real.write_text("schema_version = 1\n")
    etc = tmp_path / "etc"
    etc.mkdir()
    link = etc / "config.toml"
    link.symlink_to(real)
    # Pretend root made it all, and the directories holding the link are closed, as /etc is.
    clean = {etc, *etc.parents}

    def lstat(entry):
        return _Info(0, 0o040755) if Path(entry) in clean else _as_root(entry)

    problem = _locations._posix_problem(link, lstat)
    assert problem is not None and f"{shared} can be written" in problem


def test_an_unverified_managed_file_that_will_not_parse_is_ignored(layers):
    # Anyone can plant garbage where Windows looks for the managed file; it cannot be the
    # administrator's, so it must not force the strictest policy on every account.
    layers.write("managed", "[nonsense]\n")
    layers.spec("user", {"name": "secrets"})
    config = layers.load(managed_check=untrusted)
    assert not config.failed_closed
    assert config.policy == policies.policy("secrets")
    source = next(s for s in config.sources if s.layer == "managed")
    assert source.status == "ignored" and "someone else could have written it" in source.problem
    assert any("is ignored" in issue for issue in config.issues)
    layers.managed.unlink()
    layers.managed.mkdir()  # not even a file
    assert not layers.load(managed_check=untrusted).failed_closed


def test_a_verified_managed_file_that_will_not_parse_still_fails_closed(layers):
    layers.write("managed", "[nonsense]\n")
    assert_strictest(layers.load())


def test_doctor_text_escapes_control_characters_from_paths(tmp_path):
    from guardtrellis.config import load_effective

    # NTFS refuses C0 controls (\x00-\x1f) in names; the C1 CSI (\x9b) recolours a terminal too.
    odd, shown_as = ("\x1b[31m\u202e\x07", "\\x1b[31m\\u202e\\x07")
    if sys.platform == "win32":
        odd, shown_as = ("\x9b31m\u202e\u2028", "\\x9b31m\\u202e\\u2028")
    project = tmp_path / ("repo" + odd)
    project.mkdir()
    (project / ".guardtrellis.toml").write_text("schema_version = 1\n[nonsense]\n")
    config = load_effective(
        project,
        managed_file=tmp_path / "m.toml",
        user_dir=tmp_path / "u",
        managed_check=lambda p: None,
    )
    shown = " ".join(config.issues) + json.dumps(config.explain(), ensure_ascii=False)
    assert not any(ch in shown for ch in odd if not ch.isprintable())
    assert shown_as in config.issues[0]


def test_doctor_text_truncates_long_key_names(layers):
    layers.write("project", "A" * 60 + "_x = 1\n")
    issue = layers.load().issues[0]
    assert "'" + "A" * 40 + "...'" in issue and "A" * 41 not in issue
