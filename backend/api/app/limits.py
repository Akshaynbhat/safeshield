"""Request-size and load limits, outside every route (1 December 2026).

  * Body size: the API is reachable directly (on Render, without Vercel's 4.5 MB cap), and FastAPI reads a whole JSON body
    before the field limits (text 20 KB, email 1 MB, page HTML 2 MB) apply. A body over MAX_REQUEST_BYTES is refused
    with 413, by its declared length or while it streams in.
  * Checks in flight: each check can take up to half a minute of link checks and model work, so at most
    ANALYZE_IN_FLIGHT run at once; more get 429 with Retry-After. The per-account limits in security.py still apply.
"""

from __future__ import annotations

import json
import os
import threading
from typing import Any

DEFAULT_MAX_BYTES = 8_000_000  # 2 MB of HTML in a non-Latin script is about 6 MB as UTF-8 JSON
DEFAULT_IN_FLIGHT = 16
ANALYZE_PATH = "/api/cases/analyze"


def _int_env(name: str, default: int) -> int:
    try:
        value = int(os.getenv(name, ""))
    except ValueError:
        return default
    return value if value > 0 else default




async def _answer(send: Any, status: int, detail: str, headers: list[tuple[bytes, bytes]] | None = None) -> None:
    body = json.dumps({"detail": detail}).encode()
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()), *(headers or [])]})
    await send({"type": "http.response.body", "body": body})


class RequestLimits:
    """Pure ASGI middleware, so a refused body is never read into memory."""

    def __init__(self, app: Any) -> None:
        self.app = app
        self._lock = threading.Lock()
        self._in_flight = 0

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        limit = _int_env("MAX_REQUEST_BYTES", DEFAULT_MAX_BYTES)
        declared = dict(scope.get("headers") or []).get(b"content-length")
        if declared is not None and declared.isdigit() and int(declared) > limit:
            await _answer(send, 413, f"The request is larger than this server accepts ({limit // 1_000_000} MB).")
            return
        analyzing = scope.get("method") == "POST" and scope.get("path") == ANALYZE_PATH
        if analyzing:
            with self._lock:
                if self._in_flight >= _int_env("ANALYZE_IN_FLIGHT", DEFAULT_IN_FLIGHT):
                    busy = True
                else:
                    busy = False
                    self._in_flight += 1
            if busy:
                await _answer(send, 429, "The server is busy with other checks. Try again in a few seconds.", [(b"retry-after", b"5")])
                return
        received = 0
        too_large = False

        async def counted() -> dict[str, Any]:
            # A body without a declared length is counted as it arrives. Past the limit the rest is never read: the app
            # is handed an empty end instead, and whatever it answers is replaced by 413 below. (Raising here doesn't
            # work: FastAPI turns any error while reading a body into its own 400.)
            nonlocal received, too_large
            if too_large:
                return {"type": "http.request", "body": b"", "more_body": False}
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > limit:
                    too_large = True
                    return {"type": "http.request", "body": b"", "more_body": False}
            return message

        async def watched(message: dict[str, Any]) -> None:
            if too_large:
                if message["type"] == "http.response.start":
                    await _answer(send, 413, f"The request is larger than this server accepts ({limit // 1_000_000} MB).")
                return
            await send(message)

        try:
            await self.app(scope, counted, watched)
        finally:
            if analyzing:
                with self._lock:
                    self._in_flight -= 1
