"""Smoke: the demo shows the 0.3.0 detection breadth, decided by the SDK.

A key disguised by an invisible character or a common encoding, and a connection string
with a password, are blocked at the boundary before any model call, while the
unprotected lane sends them unchanged. The secret-shaped values come from the demo's
synthetic fixtures (client_demo/fixtures/samples.json); the disguises are built here.
"""

from __future__ import annotations

import base64

import pytest
from fastapi.testclient import TestClient

from client_demo.app import app
from client_demo.core import EXAMPLES, workflow

client = TestClient(app)
HEADERS = {"X-Demo-Request": "1"}
ZERO_WIDTH_SPACE = "​"
# The fabricated key in the "disguised" example, without its disguise.
KEY = EXAMPLES["disguised"].rsplit(" ", 1)[1].replace(ZERO_WIDTH_SPACE, "")
DISGUISES = {
    "zero-width split": EXAMPLES["disguised"],
    "base64": base64.b64encode(f"token={KEY}".encode()).decode(),
    "percent-encoded": "".join(f"%{byte:02X}" for byte in KEY.encode()),
    "fullwidth": "".join(chr(ord(char) + 0xFEE0) for char in KEY),
    "unicode escapes": "".join(f"\\u{ord(char):04x}" for char in KEY[:6]) + KEY[6:],
    "html references": "".join(f"&#{ord(char)};" for char in KEY[:6]) + KEY[6:],
}


def run(text: str, policy: str = "redact") -> dict:
    response = client.post("/api/run", headers=HEADERS, json={"text": text, "policy": policy})
    assert response.status_code == 200, response.text
    return response.json()


def assert_blocked_before_any_call(result: dict, text: str, code: str) -> None:
    protected, unprotected = result["protected"], result["unprotected"]
    (step,) = protected["steps"]
    assert (step["stage"], step["decision"]) == ("input", "block")
    assert [finding["code"] for finding in step["diagnostics"]["findings"]] == [code]
    assert step["checked"] is None and step["outgoing"] is None
    assert protected["calls"] == 0 and protected["result"] is None
    # Without GuardTrellis the original text leaves the app.
    assert unprotected["calls"] == 1
    assert unprotected["steps"][0]["outgoing"] == text


def test_the_ui_offers_both_examples():
    examples = client.get("/api/config").json()["examples"]
    assert examples["disguised"] == EXAMPLES["disguised"]
    assert examples["connection"] == EXAMPLES["connection"]
    assert ZERO_WIDTH_SPACE in examples["disguised"]
    for name in ("disguised", "connection"):
        assert f'<option value="{name}">' in client.get("/").text


@pytest.mark.parametrize("policy", ["redact", "block", "warn"])
@pytest.mark.parametrize(
    ("name", "code"),
    [("disguised", "secret_github_classic"), ("connection", "secret_postgresql_uri")],
)
def test_the_examples_are_blocked_whatever_the_pii_policy(name, code, policy):
    text = EXAMPLES[name]
    assert_blocked_before_any_call(run(text, policy), text, code)


@pytest.mark.parametrize("disguise", sorted(DISGUISES))
def test_a_disguised_key_is_blocked(disguise):
    text = f"Synthetic note: {DISGUISES[disguise]}"
    assert KEY not in text
    code = "secret_encoded_github_classic" if disguise == "base64" else "secret_github_classic"
    assert_blocked_before_any_call(run(text), text, code)


@pytest.mark.parametrize(
    ("scheme", "code"),
    [("mysql", "secret_mysql_uri"), ("redis", "secret_redis_uri")],
)
def test_other_connection_strings_are_blocked(scheme, code):
    text = EXAMPLES["connection"].replace("postgresql://", f"{scheme}://")
    assert_blocked_before_any_call(run(text), text, code)


def test_a_disguised_key_in_a_model_response_is_not_delivered():
    sent = []

    def model(text):
        sent.append(text)
        return EXAMPLES["disguised"]

    result = workflow(EXAMPLES["clean"], "redact", "clean", model, True)
    output = result["steps"][1]
    assert (output["stage"], output["decision"]) == ("output", "block")
    assert output["checked"] is None and result["result"] is None
    # The first call went out; the leaked response was neither delivered nor reused.
    assert result["calls"] == len(sent) == 1
    # Without GuardTrellis it is composed into the agent's second prompt and delivered.
    unprotected = workflow(EXAMPLES["clean"], "redact", "clean", model, False)
    outgoing = [step["outgoing"] for step in unprotected["steps"] if step["outgoing"]]
    assert unprotected["calls"] == len(outgoing) == 2
    assert EXAMPLES["disguised"] in outgoing[1]
    assert unprotected["result"] == EXAMPLES["disguised"]
