import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient

from client_demo.app import app
from client_demo.core import EXAMPLES, benchmark, extract, mock_model, workflow

client = TestClient(app)
HEADERS = {"X-Demo-Request": "1"}


def test_real_decisions_and_delivery():
    for name, action, calls in (
        ("clean", "allow", 1),
        ("redact", "redact", 1),
        ("block", "block", 0),
        ("warn", "warn", 1),
    ):
        sent = []

        def model(text, sent=sent):
            sent.append(text)
            return mock_model(text)

        result = workflow(EXAMPLES[name], "redact", "none", model, True)
        assert result["steps"][0]["decision"] == action
        assert result["calls"] == len(sent) == calls
        if name == "redact":
            assert "demo@example.org" not in sent[0]
        if name == "warn":
            assert "\u200b" in sent[0]


@pytest.mark.parametrize("example", ["clean", "redact", "block"])
def test_offline_comparison_matches_model_delivery(monkeypatch, example):
    """The comparison displayed to a reviewer must match what the model actually received."""
    sent = []

    def record(text):
        sent.append(text)
        return mock_model(text)

    monkeypatch.setattr("client_demo.app.mock_model", record)
    config = client.get("/api/config").json()
    assert config["live_configured"] is False
    original = config["examples"][example]
    result = client.post(
        "/api/run",
        headers=HEADERS,
        json={"text": original, "mode": "mock", "policy": "redact", "retrieval": "none"},
    )
    assert result.status_code == 200
    comparison = result.json()
    expected = {
        "clean": original,
        "redact": "Summarize this synthetic contact: [PII], [PII].",
        "block": None,
    }[example]
    protected = comparison["protected"]
    baseline = comparison["unprotected"]
    assert protected["calls"] == (0 if expected is None else 1)
    assert baseline["calls"] == 1
    assert protected["steps"][0]["outgoing"] == expected
    assert baseline["steps"][0]["outgoing"] == original
    assert sent == ([original] if expected is None else [expected, original])


def test_retrieval_handoff_and_final_prompt():
    for retrieval, calls in (("redact", 2), ("block", 1)):
        result = workflow(EXAMPLES["clean"], "redact", retrieval, mock_model, True)
        assert result["calls"] == calls
        outgoing = [s["outgoing"] for s in result["steps"] if s["outgoing"]]
        assert all("guide@example.org" not in text for text in outgoing)
        assert result["steps"][2]["stage"] == "retrieval"
        assert result["steps"][2]["decision"] == retrieval


def test_error_no_fallback():
    def fail(text):
        raise RuntimeError("sensitive exception")

    r = workflow(EXAMPLES["clean"], "redact", "clean", fail, True)
    assert r["calls"] == 1 and r["error"] and "sensitive" not in r["error"]


def test_api_changes_and_validation():
    for policy, calls in (("redact", 1), ("block", 0), ("warn", 1)):
        r = client.post(
            "/api/run", headers=HEADERS, json={"text": EXAMPLES["redact"], "policy": policy}
        ).json()
        assert r["protected"]["calls"] == calls
        assert r["unprotected"]["calls"] == 1
    for body in (
        {"text": "x" * 8001},
        {"text": "x", "policy": "regex"},
        {"text": "x", "benchmark": True, "runs": 201},
        {"text": None},
    ):
        assert client.post("/api/run", headers=HEADERS, json=body).status_code == 400
    assert client.post("/api/run", json={"text": "hi"}).status_code == 403
    assert (
        client.post(
            "/api/run", headers={**HEADERS, "Origin": "https://evil.test"}, json={"text": "hi"}
        ).status_code
        == 403
    )


def test_upload_and_limits():
    assert extract("demo.md", b"synthetic")[0] == "synthetic"
    for name, content in (
        ("a.pdf", b"pdf"),
        ("a.txt", b"x" * 8001),
        ("a.txt", b"\xff"),
        ("a.txt", b""),
        ("a.txt", b"a\x00"),
    ):
        assert (
            client.post(
                "/api/upload", headers={**HEADERS, "X-Filename": name}, content=content
            ).status_code
            == 400
        )
    assert client.post("/api/upload", headers=HEADERS, content=b"x" * 64001).status_code == 413


def test_live_rejects_custom_text_without_call(monkeypatch):
    monkeypatch.setenv("GUARDTRELLIS_GEMINI_LIVE", "1")
    monkeypatch.setenv("GEMINI_API_KEY", "test-placeholder-never-used")
    for text, confirm in (("uploaded synthetic", True), (EXAMPLES["clean"], False)):
        assert (
            client.post(
                "/api/run",
                headers=HEADERS,
                json={"text": text, "mode": "gemini", "confirm_live": confirm},
            ).status_code
            == 400
        )


def test_repeated_click_rejected():
    from client_demo.app import lock

    with lock:
        assert client.post("/api/run", headers=HEADERS, json={"text": "hello"}).status_code == 409


def test_benchmark():
    r = benchmark(EXAMPLES["redact"], "redact", "redact", 5)
    assert len(r["samples"]) == 5
    assert r["summary_ms"]["protected"]["guard_ms"]["p99"] is None
    assert all(s["protected"]["calls"] == 2 for s in r["samples"])
    assert "demo@example.org" not in str(r)


@pytest.fixture
def live_mock(monkeypatch):
    import json

    import httpx2

    from client_demo import app as demo_app
    from client_demo import gemini

    sent = []
    original = gemini.make_client

    def capture(request):
        sent.append(json.loads(request.content)["contents"][0]["parts"][0]["text"])
        return gemini.mock_response(request)

    monkeypatch.setattr(
        gemini,
        "make_client",
        lambda **kwargs: original(
            api_key="mock-not-a-credential",
            transport=kwargs.get("transport", httpx2.MockTransport(capture)),
        ),
    )
    monkeypatch.setattr(demo_app, "live_used", 0)
    monkeypatch.setattr(demo_app, "pending", None)
    monkeypatch.setenv("GUARDTRELLIS_GEMINI_LIVE", "1")
    monkeypatch.setenv("GEMINI_API_KEY", "mock-not-a-credential")
    return sent


def post(path, body):
    return client.post(path, headers=HEADERS, json=body)


def approve(body, preview):
    return {**body, "preview_id": preview["preview_id"], "confirm_live": True}


@pytest.mark.parametrize("source", ["edited", "txt", "md"])
@pytest.mark.parametrize("policy,expected_calls", [("redact", 2), ("block", 1), ("warn", 2)])
def test_live_custom_and_upload_exact_preview(live_mock, source, policy, expected_calls):
    text = "Edited synthetic contact: someone@example.org"
    if source != "edited":
        text = client.post(
            "/api/upload",
            headers={**HEADERS, "X-Filename": "demo." + source},
            content=text.encode(),
        ).json()["text"]
    body = {"text": text, "mode": "gemini", "policy": policy}
    preview = post("/api/preview", body).json()
    assert live_mock == []
    expected = list(preview["outgoing"].values())
    r = post("/api/run", approve(body, preview))
    assert r.status_code == 200
    assert live_mock == expected
    assert len(live_mock) == expected_calls
    assert r.json()["protected"]["calls"] == expected_calls - 1
    if policy == "redact":
        assert "someone@example.org" not in live_mock[0]
    assert post("/api/run", approve(body, preview)).status_code == 400
    assert len(live_mock) == expected_calls


def test_live_agent_http_mock(live_mock):
    from client_demo import app as demo_app

    body = {"text": "Custom synthetic demo@example.org", "mode": "gemini", "retrieval": "redact"}
    first = post("/api/preview", body).json()
    second = post("/api/run", approve(body, first)).json()
    assert live_mock == list(first["outgoing"].values())
    assert second["needs_confirmation"]
    assert "demo@example.org" not in second["outgoing"]["protected"]
    assert "guide@example.org" not in second["outgoing"]["protected"]
    result = post("/api/run", approve(body, second)).json()
    assert live_mock == list(first["outgoing"].values()) + list(second["outgoing"].values())
    assert result["protected"]["calls"] == result["unprotected"]["calls"] == 2
    assert demo_app.live_used == 4
    assert result["protected"]["model_ms"] > 0


@pytest.mark.parametrize(
    "change",
    [
        {"text": "edited again"},
        {"policy": "warn"},
        {"retrieval": "clean"},
        {"confirm_live": False},
        {"preview_id": "forged"},
        {"text": "x" * 8001},
    ],
)
def test_stale_approval_rejected(live_mock, change):
    body = {"text": "Synthetic draft", "mode": "gemini"}
    preview = post("/api/preview", body).json()
    assert post("/api/run", {**approve(body, preview), **change}).status_code == 400
    assert post("/api/run", approve(body, preview)).status_code == 400
    assert live_mock == []


def test_expiry_budget_and_new_preview(live_mock, monkeypatch):
    from client_demo import app as demo_app

    body = {"text": "Synthetic draft", "mode": "gemini"}
    old = post("/api/preview", body).json()
    post("/api/preview", body)
    assert post("/api/run", approve(body, old)).status_code == 400
    expired = post("/api/preview", body).json()
    demo_app.pending["expires"] = 0
    assert post("/api/run", approve(body, expired)).status_code == 400
    monkeypatch.setattr(demo_app, "live_used", 19)
    assert post("/api/preview", body).status_code == 400
    assert live_mock == []


def test_provider_error_consumes_approval(live_mock, monkeypatch):
    import httpx2

    from client_demo import app as demo_app
    from client_demo import gemini

    original = gemini.make_client
    attempts = []

    def fail(request):
        attempts.append(request)
        return httpx2.Response(503, json={"error": {"message": "sensitive detail"}})

    monkeypatch.setattr(
        gemini,
        "make_client",
        lambda **kwargs: original(
            api_key="mock-not-a-credential", transport=httpx2.MockTransport(fail)
        ),
    )
    body = {"text": "synthetic", "mode": "gemini", "retrieval": "clean"}
    preview = post("/api/preview", body).json()
    response = post("/api/run", approve(body, preview))
    assert response.status_code == 200
    assert response.json()["protected"]["error"]
    assert "sensitive detail" not in response.text
    assert demo_app.live_used == len(attempts) == 2
    assert post("/api/run", approve(body, preview)).status_code == 400


def test_pause_excluded_from_timing():
    import time

    from client_demo.core import workflow_steps

    steps = workflow_steps("synthetic", "redact", "none", True)
    next(steps)
    time.sleep(0.05)
    with pytest.raises(StopIteration) as done:
        steps.send(("Synthetic result", 2.0, False))
    assert 2 <= done.value.value["total_ms"] < 40
    assert done.value.value["model_ms"] == 2


def test_live_preview_limits_and_concurrency(live_mock):
    from client_demo.app import lock

    for text in ("x" * 8001, "🪴" * 2001, "", "a\x00"):
        assert post("/api/preview", {"text": text, "mode": "gemini"}).status_code == 400
    with lock:
        assert post("/api/preview", {"text": "synthetic"}).status_code == 409
    assert live_mock == []


@pytest.mark.parametrize(
    "text,retrieval,protected_calls",
    [
        (EXAMPLES["block"], "none", 0),
        (EXAMPLES["warn"], "none", 1),
        (EXAMPLES["clean"], "block", 1),
    ],
)
def test_live_boundary_decisions(live_mock, text, retrieval, protected_calls):
    body = {"text": text, "retrieval": retrieval, "mode": "gemini"}
    result = post("/api/preview", body).json()
    while result.get("needs_confirmation"):
        result = post("/api/run", approve(body, result)).json()
    assert result["protected"]["calls"] == protected_calls
    assert result["unprotected"]["calls"] == (1 if retrieval == "none" else 2)


def test_composed_payload_limit(live_mock, monkeypatch):
    from client_demo import app as demo_app
    from client_demo import gemini

    monkeypatch.setattr(gemini.GeminiModel, "__call__", lambda self, text: "x" * 32000)
    body = {"text": "synthetic", "retrieval": "clean", "mode": "gemini"}
    preview = post("/api/preview", body).json()
    # No second-round approval can be issued for oversized composed contents.
    assert post("/api/run", approve(body, preview)).status_code == 400
    assert demo_app.pending is None
    assert live_mock == []


def test_live_off_by_default(monkeypatch):
    monkeypatch.delenv("GUARDTRELLIS_GEMINI_LIVE", raising=False)
    assert post("/api/preview", {"text": "synthetic"}).status_code == 400
