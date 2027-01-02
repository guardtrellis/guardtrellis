"""Config precedence (WS1.6): managed over user over project, and nothing below a managed floor.

The rule for one action (event kind and finding class), as the package doc states it:
start from the policy a person named, else the managed action, else the built-in one; the
project can raise it; the user's own action replaces it; the managed action is a floor
(or, locked, the exact action).
"""

from __future__ import annotations

import itertools

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from guardtrellis import policies
from guardtrellis.config import CONFIGURABLE_CLASSES
from tests.config_layers import (
    Layers,
    cells,
    home_in_tmp,  # noqa: F401 (autouse: HOME and XDG_* in tmp)
    named,
    rank,
)

ACTIONS = ("allow", "log", "warn", "redact", "block")
KIND, CLS = "file_read_content", "pii"  # agent-default: allow


@pytest.fixture
def layers(tmp_path):
    return Layers(tmp_path)


def strongest(*actions: str) -> str:
    return max(actions, key=rank)


def stricter(*names: str) -> dict[tuple[str, str], str]:
    """Cell by cell, the stricter of named policies."""
    tables = [named(name) for name in names]
    return {key: strongest(*(table[key] for table in tables)) for key in tables[0]}


# --- The done-when cases: a project cannot weaken a managed policy -----------------------


def test_a_project_cannot_lower_a_managed_action(layers):
    layers.spec("managed", {"classes": {"secret": "block", "pii": "redact"}})
    layers.spec("project", {"classes": {"secret": "allow", "pii": "log"}})
    config = layers.load()
    for (kind, cls), action in cells(config).items():
        if cls == "secret":
            assert action == "block", kind
        if cls == "pii":
            assert rank(action) >= rank("redact"), kind
    notes = [n for item in config.explanation if item.key.endswith(".secret") for n in item.notes]
    assert any("a project can only raise strictness" in note for note in notes)


def test_a_project_cannot_lower_a_managed_policy_by_naming_a_weaker_one(layers):
    layers.spec("managed", {"name": "privacy"})
    layers.spec("project", {"name": "audit"})
    assert cells(layers.load()) == named("privacy")


def test_a_project_cannot_lower_one_event_kind_of_a_managed_policy(layers):
    layers.spec("managed", {"name": "privacy"})
    layers.spec(
        "project",
        {"events": {"tool_args": {"pii": "allow", "secret": "log"}, "prompt": {"secret": "warn"}}},
    )
    assert cells(layers.load()) == named("privacy")


def test_a_project_cannot_disable_a_class(layers):
    # Disabling a class is asking for allow everywhere it applies.
    layers.spec("managed", {"classes": {"invisible": "warn"}})
    layers.spec("project", {"classes": dict.fromkeys(CONFIGURABLE_CLASSES, "allow")})
    config = layers.load()
    assert all(rank(a) >= rank("warn") for (_, c), a in cells(config).items() if c == "invisible")
    # Every other class keeps its built-in action: the project lowered nothing.
    for key, action in cells(config).items():
        if key[1] != "invisible":
            assert action == named("agent-default")[key]


def test_a_project_cannot_lower_the_built_in_policy_either(layers):
    layers.spec("project", {"classes": {"secret": "allow", "sensitive_path": "log"}})
    assert cells(layers.load()) == named("agent-default")
    # Naming audit raises only where audit is stricter (it warns on PII).
    layers.spec("project", {"name": "audit"})
    assert cells(layers.load()) == stricter("agent-default", "audit")


def test_a_project_cannot_turn_audit_off(layers):
    layers.spec("project", {"audit": False})
    assert layers.load().audit_enabled is True
    layers.spec("managed", {"audit": True})
    assert layers.load().audit_enabled is True


def test_a_project_can_never_add_excludes(layers):
    # B1: a cloned repository's config cannot switch scanning off for any file.
    fixture = layers.project / "tests" / "fixture.txt"
    fixture.parent.mkdir()
    fixture.write_text("x", encoding="utf-8")
    path = layers.spec("project", {"excludes": ["**", "tests/**"]})
    config = layers.load()
    assert not config.excludes and not config.is_excluded(fixture)
    assert not config.failed_closed
    assert any(str(path) in issue and "excludes.paths" in issue for issue in config.issues)
    item = next(i for i in config.explanation if i.key == "excludes.paths")
    assert any("a repository cannot exclude files" in note for note in item.notes)
    # Only the user's and managed config's own excludes count.
    layers.spec("user", {"excludes": ["docs/**"]})
    layers.spec("managed", {"excludes": ["build/**"]})
    assert [pattern for pattern, _ in layers.load().excludes] == ["build/**", "docs/**"]


def test_managed_exclude_rules_bind_the_user(layers):
    (layers.project / "src").mkdir()
    (layers.project / "src" / "app.py").write_text("x", encoding="utf-8")
    (layers.project / "tests").mkdir()
    (layers.project / "tests" / "fixture.txt").write_text("x", encoding="utf-8")
    layers.spec("user", {"excludes": ["src/**", "tests/**"]})
    layers.spec("managed", {"never_exclude": ["src/**"]})
    config = layers.load()
    assert not config.is_excluded(layers.project / "src" / "app.py")
    assert config.is_excluded(layers.project / "tests" / "fixture.txt")
    layers.spec("managed", {"lock": ["excludes"]})
    config = layers.load()
    assert not config.is_excluded(layers.project / "tests" / "fixture.txt")
    notes = next(item for item in config.explanation if item.key == "excludes.paths").notes
    assert any("user" in note and "locks" in note for note in notes)


def test_a_project_cannot_enable_inline_suppressions(layers):
    layers.spec("project", {"inline": True})
    assert layers.load().inline_suppressions is False


# --- Every combination for one action ----------------------------------------------------


def expected(managed: str | None, user: str | None, project: str | None, locked: bool) -> str:
    """The rule, written out: see the module doc."""
    default = policies.policy("agent-default").rows[KIND][CLS]
    value = managed if managed is not None else default
    if project is not None and rank(project) > rank(value):
        value = project
    if user is not None:
        value = user
    if locked:
        return managed if managed is not None else default
    return strongest(value, managed) if managed is not None else value


CHOICES = (None, *ACTIONS)


@pytest.mark.parametrize("locked", [False, True])
def test_every_combination_of_layers_for_one_action(layers, locked):
    for managed, user, project in itertools.product(CHOICES, repeat=3):
        for layer, action in (("managed", managed), ("user", user), ("project", project)):
            spec = {"events": {KIND: {CLS: action}}} if action else {}
            if layer == "managed" and locked:
                spec["lock"] = [f"policy.{CLS}"]
            layers.spec(layer, spec)
        config = layers.load()
        assert not config.failed_closed
        got = config.policy.rows[KIND][CLS]
        assert got == expected(managed, user, project, locked), (managed, user, project)
        if managed is not None:
            assert rank(got) >= rank(managed)


def test_the_user_config_overrides_the_project(layers):
    layers.spec("project", {"classes": {"pii": "block"}})
    layers.spec("user", {"classes": {"pii": "warn"}})
    config = layers.load()
    assert config.policy.rows["tool_args"]["pii"] == "warn"
    item = next(i for i in config.explanation if i.key == "policy.tool_args.pii")
    assert item.source == "user" and any("replaces the project" in n for n in item.notes)


def test_a_user_policy_name_does_not_undo_a_project_raise(layers):
    layers.spec("user", {"name": "agent-default"})
    layers.spec("project", {"classes": {"pii": "block"}})
    assert layers.load().policy.rows["file_read_content"]["pii"] == "block"


def test_the_user_can_lower_the_built_in_policy_but_not_a_managed_floor(layers):
    layers.spec("user", {"name": "audit"})
    assert cells(layers.load()) == named("audit")
    layers.spec("managed", {"name": "agent-default"})
    config = layers.load()
    assert cells(config) == stricter("audit", "agent-default")
    item = next(i for i in config.explanation if i.key == "policy.prompt.secret")
    assert item.source == "managed" and any("managed floor" in n for n in item.notes)


def test_the_user_can_raise_above_a_managed_policy(layers):
    layers.spec("managed", {"name": "audit"})
    layers.spec("user", {"name": "privacy"})
    assert cells(layers.load()) == named("privacy")


def test_the_managed_policy_replaces_the_built_in_one_when_nobody_names_one(layers):
    # A trial roll-out: the organisation chooses audit, and that is what runs.
    layers.spec("managed", {"name": "audit"})
    assert cells(layers.load()) == named("audit")
    layers.spec("managed", {"classes": {"secret": "warn"}})
    config = layers.load()
    assert all(a == "warn" for (_, c), a in cells(config).items() if c == "secret")


def test_cli_policy_replaces_the_user_name_and_is_held_to_managed_floors(layers):
    layers.spec("user", {"name": "privacy"})
    assert cells(layers.load(policy="secrets")) == named("secrets")
    layers.spec("managed", {"name": "agent-default"})
    config = layers.load(policy="audit")
    assert cells(config) == stricter("audit", "agent-default")
    assert next(i for i in config.explanation if i.key == "policy.name").source == "--policy"
    with pytest.raises(ValueError):
        layers.load(policy="nope")


def test_a_lock_fixes_the_managed_action_even_against_raises(layers):
    layers.spec("managed", {"name": "agent-default", "lock": ["policy"]})
    layers.spec("user", {"name": "privacy", "classes": {"pii": "block"}})
    layers.spec("project", {"classes": {"secret_weak": "block"}})
    config = layers.load(policy="privacy")
    assert cells(config) == named("agent-default")
    item = next(i for i in config.explanation if i.key == "policy.tool_args.pii")
    assert any("locks" in note for note in item.notes)


def test_a_class_lock_fixes_only_that_class(layers):
    layers.spec("managed", {"classes": {"pii": "warn"}, "lock": ["policy.pii"]})
    layers.spec("user", {"classes": {"pii": "block", "secret_weak": "block"}})
    config = layers.load()
    assert all(a == "warn" for (_, c), a in cells(config).items() if c == "pii")
    assert all(a == "block" for (_, c), a in cells(config).items() if c == "secret_weak")


def test_fail_closed_classes_follow_named_policies_only(layers):
    layers.spec("project", {"name": "audit"})
    assert layers.load().policy.rows["prompt"]["scan_error"] == "block"
    for layer in ("managed", "user", "project"):
        layers.spec(layer, {"classes": {"scan_error": "allow"}})
        config = layers.load()
        assert config.failed_closed, layer
        assert "unknown key 'policy.classes.scan_error'" in config.issues[0]
        layers.path(layer).unlink()


def test_the_policy_name_says_when_a_config_changed_it(layers):
    assert layers.load().policy.name == "agent-default"
    layers.spec("user", {"name": "secrets"})
    assert layers.load().policy.name == "secrets"
    layers.spec("project", {"classes": {"pii": "block"}})
    assert layers.load().policy.name == "secrets+config"


# --- Audit and inline suppressions --------------------------------------------------------


@pytest.mark.parametrize(
    ("managed", "user", "project", "lock", "want"),
    [
        (None, None, None, False, True),
        (None, False, None, False, False),
        (None, None, False, False, True),
        (None, False, True, False, False),
        (False, None, None, False, False),
        (False, None, True, False, True),
        (False, True, None, False, True),
        (True, False, None, False, True),
        (True, None, False, False, True),
        (False, True, True, True, False),
        (None, False, None, True, True),
    ],
)
def test_audit(layers, managed, user, project, lock, want):
    for layer, value in (("managed", managed), ("user", user), ("project", project)):
        spec = {} if value is None else {"audit": value}
        if layer == "managed" and lock:
            spec["lock"] = ["audit"]
        layers.spec(layer, spec)
    assert layers.load().audit_enabled is want


@pytest.mark.parametrize(
    ("managed", "user", "project", "lock", "want"),
    [
        (None, None, None, False, False),
        (None, True, None, False, True),
        (None, None, True, False, False),
        (None, True, False, False, True),
        (False, True, None, False, False),
        (True, None, None, False, True),
        (True, False, None, False, False),
        (True, None, False, False, False),
        (True, False, False, True, True),
        (None, True, None, True, False),
    ],
)
def test_inline_suppressions(layers, managed, user, project, lock, want):
    for layer, value in (("managed", managed), ("user", user), ("project", project)):
        spec = {} if value is None else {"inline": value}
        if layer == "managed" and lock:
            spec["lock"] = ["suppressions"]
        layers.spec(layer, spec)
    assert layers.load().inline_suppressions is want


def test_only_the_managed_config_enables_suppressions_on_hooks(layers):
    config = layers.load()
    assert not config.suppressions_on_hooks and not config.secret_suppressions_on_hooks
    layers.spec("managed", {"suppressions_on_hooks": True})
    config = layers.load()
    assert config.suppressions_on_hooks and not config.secret_suppressions_on_hooks
    layers.spec("managed", {"suppressions_on_hooks": True, "secret_suppressions_on_hooks": True})
    assert layers.load().secret_suppressions_on_hooks
    # The credential switch alone is a mistake, so the file fails closed.
    layers.spec("managed", {"secret_suppressions_on_hooks": True})
    config = layers.load()
    assert config.failed_closed and "needs managed.suppressions_on_hooks" in config.issues[0]
    layers.path("managed").unlink()
    keys = ("suppressions_on_hooks", "secret_suppressions_on_hooks", "excludes_cover_secrets")
    for layer in ("user", "project"):
        for key in keys:
            layers.write(layer, f"[managed]\n{key} = true\n")
            config = layers.load()
            assert config.failed_closed and "only valid in the managed config" in config.issues[0]
        layers.path(layer).unlink()


# --- Properties over random layers --------------------------------------------------------

_KINDS = sorted(policies.EVENT_KINDS)
_ROWS = policies.policy("agent-default").rows
_action = st.sampled_from(ACTIONS)
_classes = st.dictionaries(st.sampled_from(CONFIGURABLE_CLASSES), _action, max_size=3)
_events = st.dictionaries(
    st.sampled_from([k for k in _KINDS if k != "file_read_pre"]),
    st.dictionaries(st.sampled_from(["secret", "pii", "invisible"]), _action, max_size=2),
    max_size=2,
)
_layer = st.fixed_dictionaries(
    {},
    optional={
        "name": st.sampled_from(policies.policy_names()),
        "classes": _classes,
        "events": _events,
        "audit": st.booleans(),
        "inline": st.booleans(),
    },
)
_managed = st.tuples(
    _layer, st.lists(st.sampled_from(["policy", "policy.pii", "audit"]), max_size=2)
)


def _floor(spec, kind, cls):
    if cls in spec.get("events", {}).get(kind, {}):
        return spec["events"][kind][cls]
    if cls in spec.get("classes", {}) and cls in _ROWS[kind]:
        return spec["classes"][cls]
    if "name" in spec:
        return policies.policy(spec["name"]).rows[kind][cls]
    return None


@settings(
    max_examples=60, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture]
)
@given(
    managed=_managed,
    user=st.one_of(st.none(), _layer),
    project=_layer,
    cli=st.none() | st.sampled_from(policies.policy_names()),
)
def test_properties_of_random_layers(layers, managed, user, project, cli):
    managed_spec, locks = managed
    layers.spec("managed", {**managed_spec, "lock": locks} if locks else managed_spec)
    if user is None:
        layers.path("user").unlink(missing_ok=True)
    else:
        layers.spec("user", user)
    layers.path("project").unlink(missing_ok=True)
    without = layers.load(policy=cli)
    layers.spec("project", project)
    with_project = layers.load(policy=cli)
    assert not without.failed_closed and not with_project.failed_closed
    for (kind, cls), action in cells(with_project).items():
        floor = _floor(managed_spec, kind, cls)
        locked = "policy" in locks or f"policy.{cls}" in locks
        if locked:
            assert action == (floor or _ROWS[kind][cls])
        elif floor is not None:
            assert rank(action) >= rank(floor)
        # Adding a project never lowers anything.
        assert rank(action) >= rank(without.policy.rows[kind][cls])
    assert with_project.audit_enabled >= without.audit_enabled
    assert with_project.inline_suppressions <= without.inline_suppressions
    if managed_spec.get("audit") is True:
        assert with_project.audit_enabled


_SECRET = "ghp_" + "Zq7Xw2Kp9Lm4Nv6Bc8Df1Gh3Jk5Rt0Ys2Ua4Wo"
_TEXT_PARTS = st.lists(
    st.sampled_from(
        [
            f"key {_SECRET}",
            "mail someone@example.org",
            "hidden\u200b here",
            " # guardtrellis: ignore[pii_email]",
            " # guardtrellis: ignore[secret_github_classic]",
            " # guardtrellis: ignore[invisible_control]",
            "\n",
            "plain words",
        ]
    ),
    min_size=1,
    max_size=6,
)
_project_extra = st.fixed_dictionaries(
    {},
    optional={"excludes": st.just(["**"]), "inline": st.booleans(), "audit": st.booleans()},
)


@settings(
    max_examples=40, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture]
)
@given(
    project=_layer,
    extra=_project_extra,
    user_inline=st.booleans(),
    parts=_TEXT_PARTS,
    kind=st.sampled_from(["file_read_content", "tool_output"]),
    origin=st.sampled_from(["hook", "editor"]),
)
def test_adding_a_project_never_removes_a_finding(
    layers, project, extra, user_inline, parts, kind, origin
):
    from guardtrellis.engine import decide

    text = "".join(parts)
    target = layers.project / "src" / "file.txt"
    target.parent.mkdir(exist_ok=True)
    target.write_text(text, encoding="utf-8")
    layers.spec("user", {"inline": user_inline, "excludes": ["docs/**"]})
    layers.spec("managed", {"suppressions_on_hooks": True})
    layers.path("project").unlink(missing_ok=True)
    without = decide(text, kind=kind, config=layers.load(), file_path=target, origin=origin)
    layers.spec("project", {**project, **extra})
    with_project = decide(text, kind=kind, config=layers.load(), file_path=target, origin=origin)
    assert set(with_project.findings) >= set(without.findings)
    assert rank(with_project.action) >= rank(without.action)
