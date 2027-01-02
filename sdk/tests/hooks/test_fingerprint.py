"""guardtrellis fingerprint: the value comes from stdin only and is never printed."""

from __future__ import annotations

import functools
import io
import sys

import pytest

from guardtrellis import cli
from guardtrellis.cli import _config

VALUE = "Value-ToFingerprint-77ab"


class FakeError(ValueError):
    pass


def fake_api(seen: list[str]):
    def read_value(stream=None):
        value = sys.stdin.read().removesuffix("\n")
        seen.append(value)
        if not value:
            raise FakeError("the value is empty")
        return value

    return read_value, lambda value: "gt1:" + "a" * 64, FakeError


def streams(monkeypatch, data: str) -> tuple[io.StringIO, io.StringIO]:
    out, err = io.StringIO(), io.StringIO()
    monkeypatch.setattr(sys, "stdin", io.StringIO(data))
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.setattr(sys, "stderr", err)
    return out, err


def test_prints_the_fingerprint_and_never_the_value(monkeypatch):
    seen: list[str] = []
    monkeypatch.setattr(_config, "fingerprint_api", lambda: fake_api(seen))
    out, err = streams(monkeypatch, VALUE + "\n")
    assert cli.main(["fingerprint"]) == 0
    assert out.getvalue() == "gt1:" + "a" * 64 + "\n" and err.getvalue() == ""
    assert seen == [VALUE] and VALUE not in out.getvalue() + err.getvalue()


def test_a_value_given_as_an_argument_is_refused_unread(monkeypatch):
    out, err = streams(monkeypatch, "")
    assert cli.main(["fingerprint", VALUE]) == 2
    assert VALUE not in out.getvalue() + err.getvalue() and "stdin" in err.getvalue()


def test_errors_name_the_problem_not_the_value(monkeypatch):
    monkeypatch.setattr(_config, "fingerprint_api", lambda: fake_api([]))
    out, err = streams(monkeypatch, "")
    assert cli.main(["fingerprint"]) == 2 and "empty" in err.getvalue() and out.getvalue() == ""


def test_without_config_support_it_says_so(monkeypatch):
    monkeypatch.setattr(_config, "fingerprint_api", lambda: None)
    _, err = streams(monkeypatch, VALUE)
    assert cli.main(["fingerprint"]) == 2 and "config support" in err.getvalue()


def test_the_real_api_when_it_is_present(monkeypatch, tmp_path):
    api = _config.fingerprint_api()
    if api is None:
        pytest.skip("WS1.6 config is not in this build")
    read_value, fingerprint, error = api
    # Never the real user directory: the salt goes under tmp_path.
    bound = functools.partial(fingerprint, user_dir=tmp_path / "config")
    monkeypatch.setattr(_config, "fingerprint_api", lambda: (read_value, bound, error))
    out, _ = streams(monkeypatch, VALUE)
    assert cli.main(["fingerprint"]) == 0
    first = out.getvalue()
    out, _ = streams(monkeypatch, VALUE + "\n")
    assert cli.main(["fingerprint"]) == 0
    assert out.getvalue() == first and first.startswith("gt1:") and VALUE not in first
