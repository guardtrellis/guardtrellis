"""The demo's Gemini adapter: one bounded, complete text response per call.

Ported from the SDK's sdk/examples/gemini_app.py at 0.3.0 (Google Gen AI SDK 3, HTTPX2),
without that example's standalone smoke command, which stays in the SDK. The demo app
(client_demo.app) builds a live client only after server opt-in and per-round approval;
tests replace the transport with mock_response and never reach the network.
"""

from __future__ import annotations

import os

import httpx2
from google import genai
from google.genai import types

MODEL = "gemini-3.5-flash-lite"
MAX_OUTPUT_TOKENS = 128
TIMEOUT_MS = 20_000


def make_client(*, api_key: str, transport: httpx2.BaseTransport | None = None) -> genai.Client:
    """Own this client with a context manager. A missing transport permits live HTTP."""
    if os.environ.get("GOOGLE_GENAI_HTTP_CLIENT", "").lower().strip() not in {"", "auto", "httpx2"}:
        raise ValueError("This example requires the HTTPX2 backend.")
    return genai.Client(
        api_key=api_key,
        enterprise=False,
        vertexai=False,
        http_options=types.HttpOptions(
            base_url="https://generativelanguage.googleapis.com",
            api_version="v1beta",
            timeout=TIMEOUT_MS,
            retry_options=types.HttpRetryOptions(attempts=1),
            client_args={"transport": transport, "follow_redirects": False},
        ),
    )


class GeminiModel:
    """One complete text response, with no automatic tool execution or content logging."""

    def __init__(self, client: genai.Client):
        self.client = client
        self.requests = 0
        self.usage: dict[str, int | None] | None = None

    def __call__(self, text: str) -> str:
        self.usage = None
        self.requests += 1
        config = types.GenerateContentConfig(
            candidate_count=1,
            max_output_tokens=MAX_OUTPUT_TOKENS,
            response_mime_type="text/plain",
            response_modalities=["TEXT"],
            thinking_config=types.ThinkingConfig(
                thinking_level=types.ThinkingLevel.MINIMAL, include_thoughts=False
            ),
            tools=[],
            automatic_function_calling=types.AutomaticFunctionCallingConfig(disable=True),
            automatic_continuation=False,
        )
        response = self.client.models.generate_content(
            model=MODEL,
            contents=text,
            config=config,
        )
        feedback = response.prompt_feedback
        if feedback is not None and (
            feedback.block_reason not in (None, types.BlockedReason.BLOCKED_REASON_UNSPECIFIED)
            or any(rating.blocked for rating in feedback.safety_ratings or [])
        ):
            raise ValueError("Provider rejected the prompt")
        if not response.candidates or len(response.candidates) != 1:
            raise ValueError("Provider did not return one response")
        candidate = response.candidates[0]
        content = candidate.content
        if (
            candidate.finish_reason != types.FinishReason.STOP
            or any(rating.blocked for rating in candidate.safety_ratings or [])
            or content is None
            or content.role != "model"
            or not content.parts
        ):
            raise ValueError("Provider did not return complete text")
        pieces = []
        for part in content.parts:
            # Opaque thought signatures are metadata, never delivery or report content.
            # Reject mixed text/tool/media parts instead of silently selecting .text.
            fields = part.model_dump(exclude_none=True)
            if (
                not isinstance(part.text, str)
                or part.thought
                or fields.keys() - {"text", "thought", "thought_signature"}
            ):
                raise ValueError("Provider returned unsupported content")
            pieces.append(part.text)
        complete_text = "".join(pieces)
        if not complete_text.strip():
            raise ValueError("Provider returned empty text")
        if response.usage_metadata is not None:
            usage = {
                "input_tokens": response.usage_metadata.prompt_token_count,
                "output_tokens": response.usage_metadata.candidates_token_count,
                "thought_tokens": response.usage_metadata.thoughts_token_count,
                "total_tokens": response.usage_metadata.total_token_count,
            }
            if any(
                value is not None and (type(value) is not int or value < 0)
                for value in usage.values()
            ):
                raise ValueError("Provider returned invalid usage metadata")
            self.usage = usage
        return complete_text


def mock_response(request: httpx2.Request) -> httpx2.Response:
    """Fabricated fixture served in memory, without socket access."""
    return httpx2.Response(
        200,
        json={
            "candidates": [
                {
                    "content": {"role": "model", "parts": [{"text": "Contact demo@example.org"}]},
                    "finishReason": "STOP",
                    "index": 0,
                }
            ],
            "usageMetadata": {
                "promptTokenCount": 12,
                "candidatesTokenCount": 6,
                "thoughtsTokenCount": 0,
                "totalTokenCount": 18,
            },
            "modelVersion": MODEL,
            "responseId": "mock-response-never-print",
        },
        request=request,
    )
