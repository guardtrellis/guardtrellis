"""Every demo test runs offline, without provider credentials from the environment.

Providers are mocked (an in-memory httpx2 transport, or a plain callable), so a test that
reaches for the network is a bug: socket connections and name lookups raise
NetworkBlocked instead. Credentials and the live opt-in are removed from the environment
before each test; the tests that exercise the live path set placeholders themselves.
"""

from __future__ import annotations

import socket

import pytest

PROVIDER_ENVIRONMENT = (
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "GUARDTRELLIS_GEMINI_LIVE",
    "GOOGLE_GENAI_HTTP_CLIENT",
)


class NetworkBlocked(RuntimeError):
    """A demo test tried to open a network connection or resolve a host name."""


def _refuse(*args: object, **kwargs: object) -> None:
    raise NetworkBlocked("The demo's tests never use the network; mock the transport.")


@pytest.fixture(autouse=True)
def offline(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in PROVIDER_ENVIRONMENT:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(socket.socket, "connect", _refuse)
    monkeypatch.setattr(socket.socket, "connect_ex", _refuse)
    monkeypatch.setattr(socket, "create_connection", _refuse)
    monkeypatch.setattr(socket, "getaddrinfo", _refuse)
