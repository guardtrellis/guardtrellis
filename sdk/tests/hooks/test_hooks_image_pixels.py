"""Image pixels in tool output, in this process: only real image bytes (PNG, JPEG, GIF and
WebP by their signature) under an image block's declared image type are left unscanned;
anything else that claims to be an image is read like any other string."""

from __future__ import annotations

import base64
import random
import string
from typing import Any

import pytest
from hookutil import load_fixture

from guardtrellis.hooks._base import iter_strings


def secret() -> str:
    alphabet = string.ascii_letters + string.digits
    return "ghp_" + "".join(random.SystemRandom().choice(alphabet) for _ in range(36))


def blob(head: bytes, token: str) -> str:
    """Base64 of ``head`` followed by text holding ``token``."""
    return base64.b64encode(head + f" GITHUB_TOKEN={token} ".encode() + b"\x00" * 8).decode()


def post(response: Any) -> dict[str, Any]:
    payload = load_fixture("claude-code/PostToolUse.json")["payload"]
    return {**payload, "tool_name": "mcp__vault__read", "tool_response": response}


def run(inprocess, response: Any) -> dict[str, Any]:
    status, streams = inprocess("claude-code", post(response), event="PostToolUse")
    assert status == 0
    answer: dict[str, Any] = streams.output()
    return answer


SIGNED = {
    "png": b"\x89PNG\r\n\x1a\n",
    "jpeg": b"\xff\xd8\xff\xe0",
    "gif87": b"GIF87a",
    "gif89": b"GIF89a",
    "webp": b"RIFF\x24\x00\x00\x00WEBP",
}
UNSIGNED = {
    "riff-wave": b"RIFF\x24\x00\x00\x00WAVE",
    "riff-lowercase-webp": b"RIFF\x24\x00\x00\x00webp",
    "webp-without-riff": b"RIFX\x24\x00\x00\x00WEBP",
    "plain": b"just some text",
}


@pytest.mark.parametrize("head", list(SIGNED.values()), ids=list(SIGNED))
def test_real_image_bytes_pass_untouched(inprocess, head):
    data = blob(head, secret())
    answer = run(inprocess, [{"type": "image", "data": data, "mimeType": "image/webp"}])
    assert answer == {}


@pytest.mark.parametrize("head", list(UNSIGNED.values()), ids=list(UNSIGNED))
def test_bytes_without_an_image_signature_are_scanned(inprocess, head):
    token = secret()
    data = blob(head, token)
    answer = run(inprocess, [{"type": "image", "data": data, "mimeType": "image/webp"}])
    assert "updatedToolOutput" in answer["hookSpecificOutput"]
    assert data not in str(answer)


@pytest.mark.parametrize(
    "block",
    [
        lambda d: {
            "type": "image",
            "source": {"type": "base64", "media_type": "image/webp", "data": d},
        },
        lambda d: {"type": "image", "file": {"base64": d, "type": "image/webp"}},
        lambda d: {"type": "image", "data": d, "media_type": "image/webp"},
    ],
    ids=["source", "file", "media-type"],
)
def test_every_documented_image_block_shape_is_recognised(inprocess, block):
    data = blob(SIGNED["webp"], secret())
    assert run(inprocess, [block(data)]) == {}


@pytest.mark.parametrize(
    "block",
    [
        lambda d: {"type": "images", "data": d, "mimeType": "image/webp"},
        lambda d: {"type": "image", "data": d, "mimeType": "text/plain"},
        lambda d: {"type": "image", "data": d},
        lambda d: {"type": "image", "source": {"media_type": "image/webp", "bytes": d}},
        lambda d: {"type": "image", "file": {"base64": d, "mimeType": "image/webp"}},
    ],
    ids=["not-image-type", "not-image-mime", "no-mime", "wrong-data-key", "wrong-kind-key"],
)
def test_image_bytes_outside_an_image_block_are_scanned(inprocess, block):
    data = blob(SIGNED["png"], secret())
    answer = run(inprocess, [block(data)])
    assert "updatedToolOutput" in answer["hookSpecificOutput"]
    assert data not in str(answer)


def test_short_or_non_base64_data_is_not_an_image():
    # Fewer than 16 characters, or characters outside base64: read as text.
    short = base64.b64encode(SIGNED["png"]).decode()[:15]
    spaced = blob(SIGNED["png"], "x") + " tail"
    for data in (short, spaced):
        value = [{"type": "image", "data": data, "mimeType": "image/png"}]
        assert ("data", data) in list(iter_strings(value))


def test_the_pixels_are_left_out_of_the_scanned_strings():
    data = blob(SIGNED["webp"], "x")
    value = [
        {"type": "image", "data": data, "mimeType": "image/webp"},
        {"type": "text", "text": "hi"},
    ]
    assert list(iter_strings(value)) == [
        ("type", "image"),
        ("mimeType", "image/webp"),
        ("type", "text"),
        ("text", "hi"),
    ]
