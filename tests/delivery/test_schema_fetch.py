"""Retry short gateway outages without accepting unavailable or unpinned schemas."""

from __future__ import annotations

import hashlib
import io
import urllib.error
from email.utils import formatdate

import _schemas
import pytest

URL = "https://example.invalid/schema.json"
DATA = b'{"title": "synthetic"}'


def serve(monkeypatch, *replies, headers=None):
    calls, waits = [], []
    responses = iter(replies)

    def fetch(url, *, timeout):
        calls.append((url, timeout))
        reply = next(responses)
        if isinstance(reply, int):
            raise urllib.error.HTTPError(url, reply, "test", headers or {}, io.BytesIO())
        return io.BytesIO(reply)

    monkeypatch.setenv("GT_REQUIRE_TOOLS", "1")
    monkeypatch.setitem(_schemas.PINNED, "test", (URL, hashlib.sha256(DATA).hexdigest()))
    monkeypatch.setattr(_schemas.urllib.request, "urlopen", fetch)
    monkeypatch.setattr(_schemas.time, "sleep", waits.append)
    return calls, waits


@pytest.mark.parametrize("status", [502, 503, 504])
def test_transient_error_then_success_is_verified_and_cached(tmp_path, monkeypatch, status):
    calls, waits = serve(monkeypatch, status, 503, DATA)
    assert _schemas.load("test", tmp_path) == {"title": "synthetic"}
    assert _schemas.load("test", tmp_path) == {"title": "synthetic"}
    assert calls == [(URL, 30)] * 3 and waits == [1, 3]
    (tmp_path / "test.json").write_bytes(b"{}")
    with pytest.raises(AssertionError, match="cached test schema was modified"):
        _schemas.load("test", tmp_path)


def test_persistent_outage_still_fails_the_required_check(tmp_path, monkeypatch):
    calls, waits = serve(monkeypatch, *[503] * 6)
    with pytest.raises(pytest.fail.Exception, match="cannot fetch.*503"):
        _schemas.load("test", tmp_path)
    assert calls == [(URL, 30)] * 6 and waits == [1, 3, 8, 16, 32]
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("status", [401, 403, 404, 429])
def test_permanent_or_rate_limit_error_is_not_retried(tmp_path, monkeypatch, status):
    calls, waits = serve(monkeypatch, status)
    with pytest.raises(pytest.fail.Exception, match=f"cannot fetch.*{status}"):
        _schemas.load("test", tmp_path)
    assert calls == [(URL, 30)] and not waits


@pytest.mark.parametrize("headers", [None, {"Retry-After": "0"}])
def test_hash_mismatch_after_outage_stops_immediately(tmp_path, monkeypatch, headers):
    calls, waits = serve(monkeypatch, 503, b"{}", headers=headers)
    with pytest.raises(pytest.fail.Exception, match="pinned SHA-256"):
        _schemas.load("test", tmp_path)
    assert calls == [(URL, 30)] * 2 and waits == [1]
    assert not list(tmp_path.iterdir())


def test_server_requested_backoff_is_not_shortened(tmp_path, monkeypatch):
    calls, waits = serve(monkeypatch, 503, headers={"Retry-After": "120"})
    with pytest.raises(pytest.fail.Exception, match="cannot fetch.*503"):
        _schemas.load("test", tmp_path)
    assert calls == [(URL, 30)] and not waits


@pytest.mark.parametrize(("header", "delay"), [("0", 1), (" 5 ", 5), ("60", 60)])
def test_short_retry_after_preserves_local_backoff_and_pins(
    tmp_path, monkeypatch, header, delay
):
    calls, waits = serve(monkeypatch, 503, DATA, headers={"Retry-After": header})
    assert _schemas.load("test", tmp_path) == {"title": "synthetic"}
    assert _schemas.load("test", tmp_path) == {"title": "synthetic"}
    assert calls == [(URL, 30)] * 2 and waits == [delay]


def test_retry_after_date_rounds_up_the_remaining_wait(tmp_path, monkeypatch):
    monkeypatch.setattr(_schemas.time, "time", lambda: 1_800_000_000.25)
    header = formatdate(1_800_000_005, usegmt=True)
    calls, waits = serve(monkeypatch, 503, DATA, headers={"Retry-After": header})
    assert _schemas.load("test", tmp_path) == {"title": "synthetic"}
    assert calls == [(URL, 30)] * 2 and waits == [5]


def test_cumulative_retry_after_cannot_exceed_the_sleep_budget(tmp_path, monkeypatch):
    calls, waits = serve(monkeypatch, 503, 503, headers={"Retry-After": "31"})
    with pytest.raises(pytest.fail.Exception, match="cannot fetch.*503"):
        _schemas.load("test", tmp_path)
    assert calls == [(URL, 30)] * 2 and waits == [31]
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize(
    "header",
    ["-1", "invalid", "1.5", "9" * 5000],
    ids=["negative", "invalid", "fraction", "oversized"],
)
def test_unusable_retry_after_does_not_guess_a_delay(tmp_path, monkeypatch, header):
    calls, waits = serve(monkeypatch, 503, headers={"Retry-After": header})
    with pytest.raises(pytest.fail.Exception, match="cannot fetch.*503"):
        _schemas.load("test", tmp_path)
    assert calls == [(URL, 30)] and not waits
    assert not list(tmp_path.iterdir())


def test_retry_after_does_not_turn_a_rate_limit_into_a_retry(tmp_path, monkeypatch):
    calls, waits = serve(monkeypatch, 429, headers={"Retry-After": "1"})
    with pytest.raises(pytest.fail.Exception, match="cannot fetch.*429"):
        _schemas.load("test", tmp_path)
    assert calls == [(URL, 30)] and not waits
