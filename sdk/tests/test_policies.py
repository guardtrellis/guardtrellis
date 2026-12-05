"""Named hook policies are read from the shipped copy of the decision table (WS1.2)."""

from __future__ import annotations

import json
import os
from importlib import resources
from pathlib import Path

import pytest

from guardtrellis import policies

SPEC_TABLE = Path(__file__).resolve().parents[2] / "docs" / "spec" / "decision-table.json"


def shipped_bytes() -> bytes:
    return resources.files("guardtrellis").joinpath("decision-table.json").read_bytes()


@pytest.mark.skipif(
    not SPEC_TABLE.is_file() and not os.environ.get("GT_REQUIRE_SPEC"),
    reason="Needs the platform repository checkout",
)
def test_shipped_table_is_byte_identical_to_the_spec():
    assert shipped_bytes() == SPEC_TABLE.read_bytes(), (
        "sdk/src/guardtrellis/decision-table.json must be a byte-identical copy of "
        "docs/spec/decision-table.json; copy the spec file over it"
    )


def test_policies_are_the_tables_rows_and_nothing_else():
    table = json.loads(shipped_bytes())
    assert policies.policy_names() == tuple(table["policies"])
    assert set(policies.policy_names()) == {"agent-default", "secrets", "privacy", "audit"}
    for name, rows in table["policies"].items():
        policy = policies.policy(name)
        assert policy.name == name
        assert {kind: dict(row) for kind, row in policy.rows.items()} == rows
        for kind, row in rows.items():
            for cls in table["finding_classes"]:
                assert policy.wanted(kind, cls) == row.get(cls, "allow")


def test_unknown_classes_fail_closed_and_unknown_names_raise():
    agent = policies.policy("agent-default")
    assert agent.wanted("prompt", "a_class_from_the_future") == "block"
    assert policies.policy("audit").wanted("prompt", "a_class_from_the_future") == "warn"
    for bad in ("legacy-0.2", "", "AGENT-DEFAULT"):
        with pytest.raises(ValueError):
            policies.policy(bad)
    with pytest.raises(ValueError):
        agent.wanted("model_response", "secret")
    with pytest.raises(ValueError):
        policies.host_event("vscode", "check")
    with pytest.raises(ValueError):
        policies.host_event("claude-code", "Stop")


def test_host_events_carry_kind_capabilities_and_delivery_routes():
    table = json.loads(shipped_bytes())
    events = policies.host_events()
    assert len(events) == sum(len(items) for items in table["host_events"].values())
    for item in events:
        spec = table["host_events"][item.host][item.event]
        assert item.kind == spec["kind"]
        assert item.can == frozenset(spec["can"])
        assert item.block_via == spec.get("block_via")
        assert item.redact_via == spec.get("redact_via")
    assert policies.host_event("codex", "PostToolUse").redact_via == "block_with_reason"


def test_the_loaded_table_is_read_only():
    table = policies.load_table()
    with pytest.raises(TypeError):
        table["policies"]["audit"] = {}  # type: ignore[index]
    with pytest.raises(TypeError):
        table["policies"]["agent-default"]["prompt"]["secret"] = "allow"  # type: ignore[index]
    assert isinstance(table["actions"], tuple)
    assert policies.policy("agent-default").wanted("prompt", "secret") == "block"
