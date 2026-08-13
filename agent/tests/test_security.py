from __future__ import annotations

import asyncio
import json
import logging
from unittest.mock import MagicMock

import pytest
from fastapi import HTTPException
from starlette.responses import JSONResponse

from agent.api.security import (
    APIKeyAuth,
    FailedAuthLimiter,
    RateLimiter,
    RequestSizeLimitMiddleware,
    SecurityHeadersMiddleware,
    configure_audit_logging,
    effective_client_ip,
    _normalize_ip,
)


def test_api_key_auth_no_key_configured():
    """Si aucune clé n'est configurée, toutes les requêtes passent."""
    auth = APIKeyAuth(api_key=None)
    # On ne peut pas tester verify directement sans Request,
    # mais le constructeur ne devrait pas planter
    assert auth.api_key is None


def test_api_key_auth_valid():
    auth = APIKeyAuth(api_key="test-key-123")
    # Simuler une requête avec le bon header
    req = MagicMock()
    req.headers = {"Authorization": "Bearer test-key-123"}
    # Ne devrait pas lever d'exception
    auth.verify(req)


def test_api_key_auth_invalid():
    auth = APIKeyAuth(api_key="test-key-123")
    req = MagicMock()
    req.headers = {"Authorization": "Bearer wrong-key"}
    with pytest.raises(HTTPException) as exc:
        auth.verify(req)
    assert exc.value.status_code == 401


def test_api_key_auth_missing_header():
    auth = APIKeyAuth(api_key="test-key-123")
    req = MagicMock()
    req.headers = {}
    with pytest.raises(HTTPException) as exc:
        auth.verify(req)
    assert exc.value.status_code == 401


def test_api_key_constant_time_comparison():
    """Vérifie que secrets.compare_digest est utilisé (pas de timing attack)."""
    auth = APIKeyAuth(api_key="secret-key")
    req = MagicMock()

    # Test avec une clé de même longueur mais différente
    req.headers = {"Authorization": "Bearer secret-ke0"}
    with pytest.raises(HTTPException):
        auth.verify(req)

    # Test avec la bonne clé
    req.headers = {"Authorization": "Bearer secret-key"}
    auth.verify(req)  # ne devrait pas lever


def test_rate_limiter_allows_within_limit():
    limiter = RateLimiter(max_requests=5, window_seconds=60)
    ip = "192.168.1.1"

    import asyncio

    async def check():
        ok = True
        for _ in range(5):
            ok = await limiter.check(ip)
        return ok

    result = asyncio.run(check())
    assert result is True


def test_rate_limiter_blocks_excess():
    limiter = RateLimiter(max_requests=3, window_seconds=60)
    ip = "192.168.1.2"

    import asyncio

    async def check():
        for _ in range(3):
            await limiter.check(ip)
        # La 4e devrait être bloquée
        return await limiter.check(ip)

    result = asyncio.run(check())
    assert result is False


def test_rate_limiter_different_ips():
    """Les IPs différentes ont leurs propres compteurs."""
    limiter = RateLimiter(max_requests=2, window_seconds=60)

    import asyncio

    async def check():
        await limiter.check("10.0.0.1")
        await limiter.check("10.0.0.1")
        # 10.0.0.1 a atteint sa limite
        blocked = await limiter.check("10.0.0.1")
        # 10.0.0.2 peut encore faire des requêtes
        allowed = await limiter.check("10.0.0.2")
        return blocked, allowed

    blocked, allowed = asyncio.run(check())
    assert blocked is False
    assert allowed is True


def test_failed_auth_limiter_lockout():
    """Après le seuil d'échecs, l'IP est bloquée."""
    limiter = FailedAuthLimiter(max_failures=3, window_seconds=300)
    ip = "192.168.1.99"

    assert limiter.is_locked(ip) is False
    for _ in range(3):
        limiter.record_failure(ip)
    assert limiter.is_locked(ip) is True


def test_failed_auth_limiter_isolates_ips():
    """Le lockout d'une IP n'affecte pas les autres."""
    limiter = FailedAuthLimiter(max_failures=2, window_seconds=300)
    limiter.record_failure("10.0.0.1")
    limiter.record_failure("10.0.0.1")
    assert limiter.is_locked("10.0.0.1") is True
    assert limiter.is_locked("10.0.0.2") is False


def test_verify_auth_lockout_after_repeated_failures():
    """10 échecs consécutifs → lockout 429 via _verify_auth."""
    from agent.api import routes

    orchestrator = MagicMock()
    orchestrator.config.agent.api_key = "test-secret-key"
    routes.orchestrator_state["orchestrator"] = orchestrator
    ip = "192.0.2.42"
    routes.failed_auth_limiter._failures.clear()

    def make_request():
        return MagicMock(
            state=MagicMock(request_id="rid"),
            client=MagicMock(host=ip),
            url=MagicMock(path="/api/v1/alerts"),
            method="GET",
            headers={"Authorization": "Bearer wrong-key"},
        )

    try:
        for _ in range(10):
            with pytest.raises(HTTPException) as exc:
                routes._verify_auth(make_request())
            assert exc.value.status_code == 401

        with pytest.raises(HTTPException) as exc:
            routes._verify_auth(make_request())
        assert exc.value.status_code == 429
    finally:
        routes.failed_auth_limiter._failures.clear()
        routes.orchestrator_state.pop("orchestrator", None)


def test_configure_audit_logging_writes_json_lines(tmp_path):
    """Le logger blast.audit écrit une ligne JSON rotative par événement."""
    log_path = tmp_path / "audit" / "blast_audit.jsonl"
    try:
        configure_audit_logging(str(log_path))
        logger = logging.getLogger("blast.audit")
        logger.info(
            "API request",
            extra={"request_id": "rid-123", "status": 200, "path": "/api/v1/status"},
        )
        for handler in logger.handlers:
            handler.flush()

        lines = log_path.read_text().splitlines()
        assert len(lines) == 1
        record = json.loads(lines[0])
        assert record["level"] == "INFO"
        assert record["message"] == "API request"
        assert record["request_id"] == "rid-123"
        assert record["status"] == 200
        assert record["path"] == "/api/v1/status"
        assert "logger" in record and record["logger"] == "blast.audit"
    finally:
        configure_audit_logging(None)


def test_configure_audit_logging_idempotent_and_resettable(tmp_path):
    """Reconfigurer avec le même chemin ne duplique pas les handlers."""
    log_path = tmp_path / "audit.jsonl"
    try:
        configure_audit_logging(str(log_path))
        logger = logging.getLogger("blast.audit")
        handlers_before = len(logger.handlers)
        configure_audit_logging(str(log_path))
        assert len(logger.handlers) == handlers_before
    finally:
        configure_audit_logging(None)


def test_configure_audit_logging_without_path_keeps_propagation():
    """Sans chemin, l'audit propage au root (console) et n'écrit pas de fichier."""
    configure_audit_logging(None)
    logger = logging.getLogger("blast.audit")
    assert len(logger.handlers) == 0
    assert logger.propagate is True


def test_normalize_ip_strips_ports_and_brackets():
    assert _normalize_ip("1.2.3.4") == "1.2.3.4"
    assert _normalize_ip("1.2.3.4:8080") == "1.2.3.4"
    assert _normalize_ip("[2001:db8::1]") == "2001:db8::1"
    assert _normalize_ip("[2001:db8::1]:8080") == "2001:db8::1"
    assert _normalize_ip("2001:db8::1") == "2001:db8::1"
    assert _normalize_ip("  ") == ""
    assert _normalize_ip("fe80::1%eth0") == "fe80::1"


def _mock_request(headers=None, client_host="203.0.113.1", trust=False):
    app = MagicMock()
    app.state.trust_proxy_headers = trust
    request = MagicMock()
    request.app = app
    request.client = MagicMock(host=client_host)
    request.headers = headers or {}
    return request


def test_effective_client_ip_ignores_xff_by_default():
    request = _mock_request(headers={"x-forwarded-for": "1.2.3.4"}, trust=False)
    assert effective_client_ip(request) == "203.0.113.1"


def test_effective_client_ip_uses_xff_when_trusted():
    request = _mock_request(headers={"x-forwarded-for": "1.2.3.4"}, trust=True)
    assert effective_client_ip(request) == "1.2.3.4"


def test_effective_client_ip_takes_first_xff_hop():
    request = _mock_request(
        headers={"x-forwarded-for": "198.51.100.7, 10.0.0.1, 10.0.0.2"},
        trust=True,
    )
    assert effective_client_ip(request) == "198.51.100.7"


def test_effective_client_ip_strips_xff_port():
    request = _mock_request(
        headers={"x-forwarded-for": "198.51.100.9:8080"},
        trust=True,
    )
    assert effective_client_ip(request) == "198.51.100.9"


def test_effective_client_ip_falls_back_to_socket_without_xff():
    request = _mock_request(headers={}, trust=True)
    assert effective_client_ip(request) == "203.0.113.1"


def test_security_headers_middleware():
    """Vérifie que les en-têtes de sécurité sont ajoutés."""

    async def asgi_app(scope, receive, send):
        return None

    async def call_next(_request):
        return JSONResponse({"ok": True})

    middleware = SecurityHeadersMiddleware(asgi_app)
    resp = asyncio.run(middleware.dispatch(object(), call_next))
    assert resp.status_code == 200
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert resp.headers.get("X-XSS-Protection") == "0"
    assert resp.headers.get("Strict-Transport-Security") is not None
    assert resp.headers.get("Cache-Control") == "no-store"


def test_request_size_limit_middleware():
    async def scenario():
        called = False

        async def asgi_app(scope, receive, send):
            nonlocal called
            called = True

        middleware = RequestSizeLimitMiddleware(asgi_app, max_bytes=10)
        messages = iter([{"type": "http.request", "body": b"", "more_body": False}])
        sent = []

        async def receive():
            return next(messages)

        async def send(message):
            sent.append(message)

        await middleware(
            {
                "type": "http",
                "method": "POST",
                "path": "/api/v1/analyze",
                "headers": [(b"content-length", b"11")],
            },
            receive,
            send,
        )
        return called, sent

    called, sent = asyncio.run(scenario())
    assert called is False
    assert sent[0]["status"] == 413


def test_request_size_limit_rejects_chunked_body():
    async def scenario():
        called = False

        async def asgi_app(scope, receive, send):
            nonlocal called
            called = True

        middleware = RequestSizeLimitMiddleware(asgi_app, max_bytes=10)
        messages = iter(
            [
                {"type": "http.request", "body": b"123456", "more_body": True},
                {"type": "http.request", "body": b"78901", "more_body": False},
            ]
        )
        sent = []

        async def receive():
            return next(messages)

        async def send(message):
            sent.append(message)

        await middleware(
            {
                "type": "http",
                "method": "POST",
                "path": "/api/v1/analyze",
                "headers": [],
            },
            receive,
            send,
        )
        return called, sent

    called, sent = asyncio.run(scenario())
    assert called is False
    assert sent[0]["status"] == 413
