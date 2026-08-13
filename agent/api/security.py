from __future__ import annotations

import ipaddress
import json
import logging
import secrets
import time
import uuid
from collections import defaultdict, deque
from logging.handlers import RotatingFileHandler
from pathlib import Path

from fastapi import HTTPException, Request
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

# Champs posés par logging sur l'enregistrement : non réexportés dans le JSON d'audit.
_STD_LOG_ATTRS = {
    "name",
    "msg",
    "args",
    "levelname",
    "levelno",
    "pathname",
    "filename",
    "module",
    "exc_info",
    "exc_text",
    "stack_info",
    "lineno",
    "funcName",
    "created",
    "msecs",
    "relativeCreated",
    "thread",
    "threadName",
    "processName",
    "process",
    "message",
    "taskName",
    "asctime",
}


def _normalize_ip(value: str) -> str:
    """Normalise une adresse, en retirant port/zones éventuels. Retourne "" si vide."""
    value = value.strip()
    if not value:
        return ""
    if value.startswith("["):
        end = value.find("]")
        return value[1:end] if end != -1 else value
    try:
        return str(ipaddress.ip_address(value.split("%")[0]))
    except ValueError:
        pass
    host, _, port = value.rpartition(":")
    if port.isdigit():
        return host.strip("[]")
    return value


def effective_client_ip(request: Request) -> str:
    """IP effective du client.

    Par défaut, l'IP directe du socket est utilisée. Lorsque le serveur est
    délibérément placé derrière un proxy de confiance (opt-in
    `BLAST_TRUST_PROXY_HEADERS`), la première entrée de X-Forwarded-For est
    retenue pour les rate limits, le lockout et l'audit.
    """
    trust = False
    try:
        app = request.app
    except (KeyError, AttributeError):
        app = None
    if app is not None:
        trust = bool(getattr(app.state, "trust_proxy_headers", False))
    if trust:
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            for part in forwarded.split(","):
                ip = _normalize_ip(part)
                if ip:
                    return ip
    return request.client.host if request.client else "unknown"


class AuditJSONFormatter(logging.Formatter):
    """Formate les enregistrements d'audit en une ligne JSON par événement.

    Les champs fournis via `extra={...}` (request_id, client_ip, ...) sont
    réexportés tels quels dans le JSON.
    """

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, object] = {
            "ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S%z"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        for key, value in record.__dict__.items():
            if key.startswith("_") or key in _STD_LOG_ATTRS:
                continue
            payload[key] = value
        try:
            return json.dumps(payload, ensure_ascii=False, default=str)
        except TypeError:
            return json.dumps({k: str(v) for k, v in payload.items()}, ensure_ascii=False)


_audit_path_configured: str | None = None


def configure_audit_logging(path: str | None) -> None:
    """Configure un fichier d'audit JSON rotatif pour le logger `blast.audit`.

    Appeler au démarrage du serveur. Idempotent : appelé une seconde fois avec
    le même chemin, il ne réinstalle rien. Sans chemin, l'audit remonte par la
    propagation au logger racine (console).
    """
    global _audit_path_configured
    if _audit_path_configured == path:
        return

    logger = logging.getLogger("blast.audit")
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()
    logger.setLevel(logging.INFO)

    if path:
        try:
            directory = Path(path).parent
            if directory != Path("."):
                directory.mkdir(parents=True, exist_ok=True)
            handler = RotatingFileHandler(
                path, maxBytes=10_000_000, backupCount=5, encoding="utf-8"
            )
            handler.setFormatter(AuditJSONFormatter())
            logger.addHandler(handler)
            logger.propagate = False
        except OSError as exc:
            logger.warning("audit log disabled (%s): %s", path, exc)
            logger.propagate = True
    else:
        logger.propagate = True

    _audit_path_configured = path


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


class RequestSizeLimitMiddleware:
    def __init__(self, app: ASGIApp, max_bytes: int = 1_048_576) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = {key.lower(): value for key, value in scope.get("headers", [])}
        content_length = headers.get(b"content-length")
        if content_length:
            try:
                declared_size = int(content_length)
            except ValueError:
                await self._reject(scope, receive, send, 400, "Invalid Content-Length")
                return
            if declared_size < 0:
                await self._reject(scope, receive, send, 400, "Invalid Content-Length")
                return
            if declared_size > self.max_bytes:
                await self._reject(scope, receive, send, 413, "Request body too large")
                return

        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            if message["type"] != "http.request":
                continue
            body.extend(message.get("body", b""))
            if len(body) > self.max_bytes:
                await self._reject(scope, receive, send, 413, "Request body too large")
                return
            if not message.get("more_body", False):
                break

        delivered = False

        async def replay_receive() -> Message:
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
            return await receive()

        await self.app(scope, replay_receive, send)

    @staticmethod
    async def _reject(
        scope: Scope,
        receive: Receive,
        send: Send,
        status_code: int,
        detail: str,
    ) -> None:
        response = JSONResponse({"detail": detail}, status_code=status_code)
        await response(scope, receive, send)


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
            logger = logging.getLogger("blast.audit")
            logger.info(
                "API request",
                extra={
                    "request_id": request_id,
                    "method": request.method,
                    "path": request.url.path,
                    "client_ip": effective_client_ip(request),
                    "status": response.status_code,
                    "duration_ms": round(duration * 1000, 2),
                },
            )

        return response


class RateLimiter:
    def __init__(self, max_requests: int = 60, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._clients: dict[str, deque[float]] = defaultdict(deque)
        self._last_cleanup = time.monotonic()

    async def check(self, client_ip: str) -> bool:
        now = time.monotonic()
        window_start = now - self.window_seconds
        requests = self._clients[client_ip]
        while requests and requests[0] <= window_start:
            requests.popleft()
        if len(requests) >= self.max_requests:
            return False
        requests.append(now)

        if now - self._last_cleanup >= self.window_seconds:
            stale = [
                ip
                for ip, values in self._clients.items()
                if not values or values[-1] <= window_start
            ]
            for ip in stale:
                self._clients.pop(ip, None)
            self._last_cleanup = now
        return True


class FailedAuthLimiter:
    """Compte les échecs d'authentification par IP pour détecter le brute-force.

    Un IP dépassant le seuil sur la fenêtre glissante est mis en lockout :
    les requêtes suivantes sont rejetées en 429 jusqu'à expiration.
    """

    def __init__(self, max_failures: int = 10, window_seconds: int = 300) -> None:
        self.max_failures = max_failures
        self.window_seconds = window_seconds
        self._failures: dict[str, deque[float]] = defaultdict(deque)
        self._last_cleanup = time.monotonic()

    def is_locked(self, client_ip: str) -> bool:
        now = time.monotonic()
        window_start = now - self.window_seconds
        failures = self._failures[client_ip]
        while failures and failures[0] <= window_start:
            failures.popleft()
        return len(failures) >= self.max_failures

    def record_failure(self, client_ip: str) -> None:
        now = time.monotonic()
        self._failures[client_ip].append(now)
        window_start = now - self.window_seconds
        if now - self._last_cleanup >= self.window_seconds:
            stale = [
                ip
                for ip, values in self._failures.items()
                if not values or values[-1] <= window_start
            ]
            for ip in stale:
                self._failures.pop(ip, None)
            self._last_cleanup = now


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
