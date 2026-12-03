"""Loopback-only review app. Run with python -m client_demo.app."""

from __future__ import annotations

import os
import secrets
import threading
from importlib.metadata import version
from pathlib import Path
from time import monotonic
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse

from client_demo.core import (
    EXAMPLES,
    RETRIEVAL,
    benchmark,
    extract,
    invoke,
    mock_model,
    validate_text,
    workflow,
    workflow_steps,
)

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


@app.exception_handler(RequestValidationError)
async def invalid_request(request, exc):
    return JSONResponse({"detail": "Invalid request shape."}, status_code=422)


lock = threading.Lock()
live_used = 0
pending = None
PREVIEW_TTL = 600


@app.middleware("http")
async def boundary(request: Request, call_next):
    if request.headers.get("host") not in ("127.0.0.1:8765", "localhost:8765", "testserver"):
        return JSONResponse({"detail": "Loopback host required."}, status_code=403)
    if request.method == "POST":
        origin = request.headers.get("origin")
        if origin and origin not in ("http://127.0.0.1:8765", "http://localhost:8765"):
            return JSONResponse({"detail": "Same-origin requests required."}, status_code=403)
        if request.headers.get("x-demo-request") != "1":
            return JSONResponse({"detail": "Demo request header required."}, status_code=403)
        body = bytearray()
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body) > 64_000:
                return JSONResponse({"detail": "Request too large."}, status_code=413)
        request._body = bytes(body)
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"
    )
    return response


@app.get("/", response_class=HTMLResponse)
def index():
    return Path(__file__).with_name("index.html").read_text()


@app.get("/api/config")
def config():
    return {
        "examples": EXAMPLES,
        # The workspace SDK this server runs on (a path dependency on ../../sdk).
        "sdk_version": version("guardtrellis"),
        "live_configured": live_ready(),
        "live_remaining_calls": max(0, 20 - live_used),
        "provider": "Google Gemini Developer API",
        "model": "gemini-3.5-flash-lite",
        "max_output_tokens": 128,
        "max_input_bytes": 8000,
        "max_composed_bytes": 32000,
        "max_run_calls": 4,
        "session_call_limit": 20,
    }


def live_ready():
    return os.getenv("GUARDTRELLIS_GEMINI_LIVE") == "1" and bool(os.getenv("GEMINI_API_KEY"))


@app.post("/api/upload")
async def upload(request: Request):
    try:
        text, ms = extract(request.headers.get("x-filename", ""), await request.body())
        return {"text": text, "extraction_ms": ms}
    except (ValueError, UnicodeError):
        raise HTTPException(
            400, "Use nonempty UTF-8 .txt/.md, up to 8,000 bytes; no binary files."
        ) from None


@app.post("/api/run")
def run(body: dict):
    global live_used, pending
    if not lock.acquire(blocking=False):
        raise HTTPException(409, "A run is already active; wait for completion.")
    try:
        text = body.get("text")
        validate_text(text)
        policy = body.get("policy", "redact")
        retrieval = body.get("retrieval", "none")
        mode = body.get("mode", "mock")
        if policy not in ("redact", "block", "warn") or retrieval not in ("none", *RETRIEVAL):
            raise ValueError("Invalid policy or workflow.")
        if body.get("benchmark"):
            if mode != "mock":
                raise ValueError("Repeated benchmarks are mock-only in v1.")
            return benchmark(text, policy, retrieval, body.get("runs", 20))
        if mode == "mock":
            return compare(text, policy, retrieval, mock_model, mode)
        if mode != "gemini" or not live_ready():
            raise ValueError("Live Gemini needs approved account setup and server opt-in.")
        saved, pending = pending, None  # consume before validation or provider setup
        if (
            not saved
            or body.get("preview_id") != saved["id"]
            or body.get("confirm_live") is not True
            or saved["config"] != (text, policy, retrieval)
            or monotonic() > saved["expires"]
        ):
            raise ValueError(
                "Preview expired or changed; preview again and confirm synthetic/authorized data."
            )
        if live_used + len(saved["outgoing"]) > 20:
            raise ValueError("Session live call budget exhausted (20). Restart only with approval.")
        try:
            from client_demo.gemini import GeminiModel, make_client

            with make_client(api_key=os.environ["GEMINI_API_KEY"]) as client:
                model = GeminiModel(client)
                try:
                    for lane, outgoing in list(saved["outgoing"].items()):
                        advance(saved, lane, invoke(model, outgoing))
                    return present(saved)
                finally:
                    live_used += model.requests
        except ValueError:
            raise
        except Exception:
            raise HTTPException(502, "Provider setup failed; details suppressed.") from None
    except ValueError as exc:
        pending = None
        raise HTTPException(400, str(exc)) from None
    finally:
        lock.release()


def advance(saved, lane, response=None):
    iterator = saved["iterators"][lane]
    try:
        outgoing = next(iterator) if response is None else iterator.send(response)
        if len(outgoing.encode()) > 32_000:
            iterator.close()
            raise ValueError(
                "Next composed payload exceeds 32,000 UTF-8 bytes; no further call sent."
            )
        saved["outgoing"][lane] = outgoing
    except StopIteration as done:
        saved["results"][lane] = done.value
        saved["outgoing"].pop(lane, None)


def present(saved):
    global pending
    if not saved["outgoing"]:
        return {"mode": "gemini", **saved["results"]}
    saved["id"] = secrets.token_urlsafe(32)
    saved["expires"] = monotonic() + PREVIEW_TTL
    pending = saved
    return {
        "mode": "gemini",
        "needs_confirmation": True,
        "preview_id": saved["id"],
        "outgoing": saved["outgoing"].copy(),
        "completed": saved["results"],
        "expires_in_seconds": PREVIEW_TTL,
        "payload_scope": "Exact Gemini contents text; excludes SDK envelope/headers",
    }


@app.post("/api/preview")
def preview(body: dict):
    global pending
    if not lock.acquire(blocking=False):
        raise HTTPException(409, "A run is already active; wait for completion.")
    try:
        pending = None
        text = body.get("text")
        validate_text(text)
        policy, retrieval = body.get("policy", "redact"), body.get("retrieval", "none")
        if policy not in ("redact", "block", "warn") or retrieval not in ("none", *RETRIEVAL):
            raise ValueError("Invalid policy or workflow.")
        if not live_ready():
            raise ValueError("Live Gemini needs approved account setup and server opt-in.")
        budget = 2 if retrieval == "none" else 4
        if live_used + budget > 20:
            raise ValueError("Insufficient session call budget for this comparison.")
        saved: dict[str, Any] = {
            "config": (text, policy, retrieval),
            "iterators": {},
            "outgoing": {},
            "results": {},
        }
        for lane in ("protected", "unprotected"):
            saved["iterators"][lane] = workflow_steps(text, policy, retrieval, lane == "protected")
            advance(saved, lane)
        return present(saved)
    except ValueError as exc:
        pending = None
        raise HTTPException(400, str(exc)) from None
    finally:
        lock.release()


def compare(text, policy, retrieval, model, mode):
    return {
        "mode": mode,
        "payload_scope": "Exact Gemini contents text; excludes SDK envelope/headers",
        "protected": workflow(text, policy, retrieval, model, True),
        "unprotected": workflow(text, policy, retrieval, model, False),
    }


if __name__ == "__main__":
    import logging

    import uvicorn

    logging.disable(logging.CRITICAL)
    uvicorn.run(app, host="127.0.0.1", port=8765, access_log=False)
