from __future__ import annotations

import hashlib
import secrets
import time
import uuid
from collections import defaultdict

from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.types import ASGIApp


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    def __init__(self, app: ASGIApp) -> None:
        super().__init__(app)

    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "0"
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        response.headers["Cache-Control"] = "no-store"
        return response


class AuditMiddleware(BaseHTTPMiddleware):
    def __init__(self, app: ASGIApp) -> None:
        super().__init__(app)

    async def dispatch(self, request: Request, call_next):
        request_id = uuid.uuid4().hex[:12]
        request.state.request_id = request_id
        request.state.start_time = time.time()

        response = await call_next(request)

        duration = time.time() - request.state.start_time
        response.headers["X-Request-ID"] = request_id

        if request.url.path.startswith("/api/"):
            import logging
            logger = logging.getLogger("blast.audit")
            logger.info(
                "API request",
                extra={
                    "request_id": request_id,
                    "method": request.method,
                    "path": request.url.path,
                    "client_ip": request.client.host if request.client else "unknown",
                    "status": response.status_code,
                    "duration_ms": round(duration * 1000, 2),
                },
            )

        return response


class RateLimiter:
    def __init__(self, max_requests: int = 60, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._clients: dict[str, list[float]] = defaultdict(list)

    async def check(self, client_ip: str) -> bool:
        now = time.time()
        window_start = now - self.window_seconds
        self._clients[client_ip] = [t for t in self._clients[client_ip] if t > window_start]
        if len(self._clients[client_ip]) >= self.max_requests:
            return False
        self._clients[client_ip].append(now)
        return True


class APIKeyAuth:
    def __init__(self, api_key: str | None = None) -> None:
        self.api_key = api_key

    def verify(self, request: Request) -> None:
        if not self.api_key:
            return
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            provided_key = auth_header.removeprefix("Bearer ")
            if secrets.compare_digest(provided_key, self.api_key):
                return
        raise HTTPException(status_code=401, detail="Unauthorized: valid API key required")
