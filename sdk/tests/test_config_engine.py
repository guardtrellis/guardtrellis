"""The engine applying an effective config (WS1.6): unchanged without config files; allowlist,
inline suppressions and path excludes when configured."""

from __future__ import annotations

import random
import string

import pytest

from guardtrellis import Action, Check, Finding, Stage, policies
from guardtrellis.config import fingerprint
from guardtrellis.engine import Detector, decide
from guardtrellis.models import DecisionAction
from tests.config_layers import Layers


def token() -> str:
    alphabet = string.ascii_letters + string.digits
    return "ghp_" + "".join(random.SystemRandom().choice(alphabet) for _ in range(36))


EMAIL = "someone@example.org"


@pytest.fixture
def layers(tmp_path):
    return Layers(tmp_path)


def texts() -> list[str]:
    secret = token()
    return [
        "",
        "nothing to see",
        f"key {secret}",
        f"mail {EMAIL}",
        f"hidden\u200b{secret[:8]}\u200b{secret[8:]}",
        f"{secret} and {EMAIL} and \u202e",
        f"line {EMAIL}  # guardtrellis: ignore[pii_email]\n"
        f"key {secret} # guardtrellis: ignore[secret_github_classic]",
    ]


TARGETS = [
    {"kind": "prompt"},
    {"kind": "tool_output"},
    {"kind": "file_read_content"},
    {"host": "claude-code", "event": "PostToolUse"},
    {"host": "codex", "event": "PostToolUse"},
    {"host": "cursor", "event": "beforeReadFile"},
    {"host": "copilot", "event": "userPromptSubmitted"},
]


@pytest.mark.parametrize("name", policies.policy_names())
def test_no_config_files_decide_exactly_as_today(layers, name):
    config = layers.load(policy=name)
    for text in texts():
        for target in TARGETS:
            origins = ["hook"] if "host" in target else ["hook", "editor", "cli"]
            for origin in origins:
                want = decide(text, policy=name, **target)
                got = decide(text, config=config, origin=origin, **target)
                assert got == want and got.text == want.text and got.masked == want.masked
    default = layers.load()
    assert decide("x", kind="prompt", config=default) == decide("x", kind="prompt")


def test_a_config_and_a_policy_name_together_are_refused(layers):
    with pytest.raises(ValueError):
        decide("x", kind="prompt", policy="audit", config=layers.load())


def test_config_actions_apply(layers):
    layers.spec("project", {"classes": {"pii": "block"}})
    config = layers.load()
    decision = decide(f"mail {EMAIL}", kind="tool_args", config=config)
    assert decision.action == "block" and decision.policy == "agent-default+config"
    assert decide(f"mail {EMAIL}", kind="tool_args").action == "allow"


def test_a_failed_closed_config_blocks_what_the_default_would_only_warn_on(layers):
    layers.write("user", "[nonsense]\n")
    config = layers.load()
    decision = decide(f"mail {EMAIL}", kind="prompt", config=config)
    assert decision.action == "block" and decision.policy == "strictest"
    assert decide("clean text", kind="prompt", config=config).action == "allow"


# --- Allowlist -------------------------------------------------------------------------------


def test_an_allowlisted_secret_is_dropped_and_others_are_not(layers):
    mine, other = token(), token()
    layers.spec("user", {"fingerprints": [fingerprint(mine, user_dir=layers.user_dir)]})
    config = layers.load()
    assert decide(f"key {mine}", kind="prompt").action == "block"
    decision = decide(f"key {mine}", kind="prompt", config=config)
    assert decision.action == "allow" and not decision.findings
    both = decide(f"{mine} {other}", kind="tool_output", config=config)
    assert both.action == "redact" and both.text == f"{mine} [SECRET]"
    # The same value disguised with a zero-width space is the same value.
    disguised = decide(f"key {mine[:9]}\u200b{mine[9:]}", kind="tool_output", config=config)
    assert "secret" not in dict(disguised.classes)


def test_allowlisting_respects_the_managed_classes(layers):
    mine = token()
    layers.spec("user", {"fingerprints": [fingerprint(mine, user_dir=layers.user_dir)]})
    layers.write("managed", "[managed]\nallowlist_classes = ['pii']\n")
    assert decide(f"key {mine}", kind="prompt", config=layers.load()).action == "block"


# --- Inline suppressions --------------------------------------------------------------------


def marked(code: str, value: str) -> str:
    return f"value = {value}  # guardtrellis: ignore[{code}]"


def test_inline_suppressions_are_off_by_default(layers):
    config = layers.load()
    assert decide(marked("pii_email", EMAIL), kind="prompt", config=config).action == "warn"
    for origin in ("editor", "cli"):
        text = marked("secret_github_classic", token())
        assert decide(text, kind="prompt", config=config, origin=origin).action == "block"


def test_a_project_cannot_turn_inline_suppressions_on(layers):
    layers.spec("project", {"inline": True})
    text = marked("secret_github_classic", token())
    assert decide(text, kind="prompt", config=layers.load(), origin="editor").action == "block"


def test_enabled_suppressions_drop_named_pii_on_hooks(layers):
    layers.spec("user", {"inline": True})
    config = layers.load()
    assert decide(marked("pii_email", EMAIL), kind="prompt", config=config).action == "allow"
    assert (
        decide(
            marked("pii_email", EMAIL), host="claude-code", event="UserPromptSubmit", config=config
        ).action
        == "allow"
    )


def test_credentials_are_never_suppressed_on_hook_events(layers):
    layers.spec("user", {"inline": True})
    config = layers.load()
    text = marked("secret_github_classic", token())
    assert decide(text, kind="prompt", config=config).action == "block"
    assert decide(text, host="claude-code", event="PreToolUse", config=config).action == "block"
    redacted = decide(text, kind="tool_output", config=config)
    assert redacted.action == "redact" and "ghp_" not in (redacted.text or "")
    # A person's own scan honours the marker.
    for origin in ("editor", "cli"):
        assert decide(text, kind="prompt", config=config, origin=origin).action == "allow"
    with pytest.raises(ValueError):
        decide(text, host="claude-code", event="PreToolUse", config=config, origin="editor")
    with pytest.raises(ValueError):
        decide(text, kind="prompt", config=config, origin="agent")


def test_only_the_managed_config_can_allow_credential_suppressions_on_hooks(layers):
    layers.spec("user", {"inline": True})
    layers.write("managed", "[managed]\nsecret_suppressions_on_hooks = true\n")
    text = marked("secret_github_classic", token())
    assert decide(text, kind="prompt", config=layers.load()).action == "allow"


def test_the_managed_config_can_forbid_inline_suppressions(layers):
    layers.spec("user", {"inline": True})
    layers.spec("managed", {"inline": False})
    config = layers.load()
    assert not config.inline_suppressions
    text = marked("secret_github_classic", token())
    assert decide(text, kind="prompt", config=config, origin="editor").action == "block"


@pytest.mark.parametrize(
    "text",
    [
        # No blanket forms.
        f"{EMAIL} # guardtrellis: ignore",
        f"{EMAIL} # guardtrellis: ignore[]",
        f"{EMAIL} # guardtrellis: ignore[*]",
        f"{EMAIL} # guardtrellis: ignore[all]",
        f"{EMAIL} # guardtrellis: ignore[pii]",
        # Another code.
        f"{EMAIL} # guardtrellis: ignore[pii_phone]",
        # Another line, however the line ends.
        f"# guardtrellis: ignore[pii_email]\n{EMAIL}",
        f"{EMAIL}\n# guardtrellis: ignore[pii_email]",
        f"{EMAIL}\r# guardtrellis: ignore[pii_email]",
        f"{EMAIL}\u2028# guardtrellis: ignore[pii_email]",
        f"{EMAIL}\x85# guardtrellis: ignore[pii_email]",
        # Disguised markers are not markers.
        f"{EMAIL} # guardtrellis: ignore[pii_\u200bemail]",
        f"{EMAIL} # GUARDTRELLIS: IGNORE[pii_email]",
    ],
)
def test_markers_must_name_the_code_on_the_same_line(layers, text):
    layers.spec("user", {"inline": True})
    decision = decide(text, kind="prompt", config=layers.load(), origin="editor")
    assert "pii_email" in decision.counts()


@pytest.mark.parametrize(
    "text",
    [
        f"{EMAIL} # guardtrellis: ignore[pii_email]",
        f"# guardtrellis: ignore[pii_email] {EMAIL}",
        f"{EMAIL} # guardtrellis:ignore[ pii_phone , pii_email ]",
        f"first line\r\n{EMAIL} // guardtrellis: ignore[pii_email]\r\nlast",
    ],
)
def test_markers_that_name_the_code_on_the_line_suppress_it(layers, text):
    layers.spec("user", {"inline": True})
    decision = decide(text, kind="prompt", config=layers.load())
    assert "pii_email" not in decision.counts()


class _Whole:
    """A scanner reporting the whole text as one pii_email finding."""

    name = "whole"

    def scan(self, text: str, *, stage: Stage) -> Check:
        return Check(Action.BLOCK, (Finding("pii_email", 0, len(text)),)) if text else Check()


def test_a_marker_inside_the_finding_does_not_suppress_it(layers):
    layers.spec("user", {"inline": True})
    detector = Detector("whole", frozenset({"pii"}), _Whole)
    text = f"x{EMAIL} guardtrellis: ignore[pii_email] y"
    decision = decide(text, kind="prompt", config=layers.load(), detectors=[detector])
    assert decision.counts() == {"pii_email": 1}


# --- Path excludes ---------------------------------------------------------------------------


def test_excluded_file_reads_are_not_scanned(layers):
    layers.spec("project", {"excludes": ["tests/fixtures/**"]})
    config = layers.load()
    fixture = layers.project / "tests" / "fixtures" / "keys.txt"
    fixture.parent.mkdir(parents=True)
    text = f"key {token()}"
    fixture.write_text(text)
    for target in (
        {"kind": "file_read_content"},
        {"host": "cursor", "event": "beforeReadFile"},
        {"host": "claude-code", "event": "PostToolUse"},
    ):
        decision = decide(text, config=config, file_path=fixture, **target)
        assert decision.action == DecisionAction.ALLOW and decision.text == text
        assert (
            decide(text, config=config, file_path=layers.project / "src.py", **target).action
            != "allow"
        )
    assert decide(text, kind="file_read_content", config=config, file_path=fixture).findings == ()


def test_protected_files_are_scanned_even_under_an_exclude(layers):
    layers.spec("project", {"excludes": ["**"]})
    config = layers.load()
    env = layers.project / "tests" / ".env.test"
    env.parent.mkdir(parents=True)
    text = f"TOKEN={token()}"
    env.write_text(text)
    assert decide(text, kind="file_read_content", config=config, file_path=env).action == "block"


def test_excludes_apply_to_file_reads_only(layers):
    layers.spec("project", {"excludes": ["**"]})
    config = layers.load()
    for kind in ("prompt", "tool_args", "tool_error"):
        with pytest.raises(ValueError):
            decide("x", kind=kind, config=config, file_path=layers.project / "a.txt")
    # Without file_path a tool's output is scanned whatever the excludes say.
    assert decide(f"key {token()}", kind="tool_output", config=config).action == "redact"
