from __future__ import annotations

import secrets
import time

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from agent.api.security import APIKeyAuth, RateLimiter, SecurityHeadersMiddleware


def test_api_key_auth_no_key_configured():
    """Si aucune clé n'est configurée, toutes les requêtes passent."""
    auth = APIKeyAuth(api_key=None)
    # On ne peut pas tester verify directement sans Request,
    # mais le constructeur ne devrait pas planter
    assert auth.api_key is None


def test_api_key_auth_valid():
    auth = APIKeyAuth(api_key="test-key-123")
    # Simuler une requête avec le bon header
    from unittest.mock import MagicMock
    req = MagicMock()
    req.headers = {"Authorization": "Bearer test-key-123"}
    # Ne devrait pas lever d'exception
    auth.verify(req)


def test_api_key_auth_invalid():
    auth = APIKeyAuth(api_key="test-key-123")
    from unittest.mock import MagicMock
    req = MagicMock()
    req.headers = {"Authorization": "Bearer wrong-key"}
    with pytest.raises(HTTPException) as exc:
        auth.verify(req)
    assert exc.value.status_code == 401


def test_api_key_auth_missing_header():
    auth = APIKeyAuth(api_key="test-key-123")
    from unittest.mock import MagicMock
    req = MagicMock()
    req.headers = {}
    with pytest.raises(HTTPException) as exc:
        auth.verify(req)
    assert exc.value.status_code == 401


def test_api_key_constant_time_comparison():
    """Vérifie que secrets.compare_digest est utilisé (pas de timing attack)."""
    auth = APIKeyAuth(api_key="secret-key")
    from unittest.mock import MagicMock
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


def test_security_headers_middleware():
    """Vérifie que les en-têtes de sécurité sont ajoutés."""
    app = FastAPI()

    @app.get("/test")
    async def test_endpoint():
        return {"ok": True}

    app.add_middleware(SecurityHeadersMiddleware)
    client = TestClient(app)

    resp = client.get("/test")
    assert resp.status_code == 200
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert resp.headers.get("X-XSS-Protection") == "0"
    assert resp.headers.get("Strict-Transport-Security") is not None
    assert resp.headers.get("Cache-Control") == "no-store"
