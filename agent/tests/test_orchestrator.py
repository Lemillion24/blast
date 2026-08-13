from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import HTTPException
from starlette.requests import Request

from agent.api import routes
from agent.api.schemas import AnalysisRequest
from agent.orchestrator.config import AppConfig
from agent.orchestrator.context_manager import ContextManager
from agent.orchestrator.orchestrator import Orchestrator
from agent.orchestrator.task_router import TaskRouter
from agent.shared.models.events import SecurityAlert, SecurityEvent, Severity, SystemEvent


def _request(path: str) -> Request:
    return Request(
        {
            "type": "http",
            "method": "GET",
            "path": path,
            "raw_path": path.encode(),
            "root_path": "",
            "scheme": "http",
            "query_string": b"",
            "headers": [],
            "client": ("orchestrator-test", 1234),
            "server": ("testserver", 80),
        }
    )


def test_orchestrator_ingestion_and_routes() -> None:
    async def scenario() -> None:
        orchestrator = Orchestrator(AppConfig())
        await orchestrator.start()
        routes.orchestrator_state["orchestrator"] = orchestrator
        try:
            event = SystemEvent(
                cpu_percent=96,
                mem_used_bytes=90,
                mem_total_bytes=100,
                mem_percent=90,
                disk_used_bytes=50,
                disk_total_bytes=100,
                disk_percent=50,
            )
            result = await routes.ingest_system(event, _request("/api/v1/events/system"))
            assert result == {"status": "received", "events_count": 1}

            security_event = SecurityEvent(
                alerts=[
                    SecurityAlert(
                        severity=Severity.HIGH,
                        rule_name="test_rule",
                        target="/tmp/sample",
                        detail="test detection",
                        source="yara",
                    )
                ]
            )
            await routes.ingest_security(
                security_event,
                _request("/api/v1/events/security"),
            )
            await orchestrator.drain()

            api_status = await routes.status(_request("/api/v1/status"))
            assert api_status.running is True
            assert api_status.events_processed == 2
            assert api_status.alerts_generated >= 2

            alerts = await routes.get_alerts(_request("/api/v1/alerts"), limit=20)
            assert any(alert.title == "security: test_rule" for alert in alerts)
            assert await routes.health() == {"status": "ok", "version": "0.1.0"}
        finally:
            await orchestrator.stop()
            routes.orchestrator_state.pop("orchestrator", None)

    asyncio.run(scenario())


def test_task_router_parses_fenced_json() -> None:
    parsed = TaskRouter._parse_analysis(
        """```json
        {"threat_level": "high", "confidence": 0.8}
        ```"""
    )
    assert parsed == {"threat_level": "high", "confidence": 0.8}


def test_task_router_allowlists_response_keys() -> None:
    """Un champ inconnu (injecté) est écarté de la réponse LLM."""
    parsed = TaskRouter._parse_analysis(
        """{"threat_level": "high", "confidence": 0.8,
            "reasoning": "ok", "suggested_action": "kill",
            "secret_leak": "data", "exec": "rm -rf /"}"""
    )
    assert parsed == {
        "threat_level": "high",
        "confidence": 0.8,
        "reasoning": "ok",
        "suggested_action": "kill",
    }


def test_task_router_parses_non_dict_as_empty() -> None:
    assert TaskRouter._parse_analysis('["not", "a", "dict"]') == {}
    assert TaskRouter._parse_analysis("not json at all") == {}


def test_remote_bind_requires_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BLAST_HOST", "0.0.0.0")
    monkeypatch.setenv("BLAST_API_KEY", "")
    with pytest.raises(ValueError, match="BLAST_API_KEY"):
        AppConfig.from_env()


def test_remote_bind_requires_tls(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BLAST_HOST", "0.0.0.0")
    monkeypatch.setenv("BLAST_API_KEY", "secret")
    monkeypatch.delenv("BLAST_TLS_CERT", raising=False)
    monkeypatch.delenv("BLAST_TLS_KEY", raising=False)
    with pytest.raises(ValueError, match="BLAST_TLS_CERT"):
        AppConfig.from_env()


def test_remote_bind_with_tls_ok(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BLAST_HOST", "0.0.0.0")
    monkeypatch.setenv("BLAST_API_KEY", "secret")
    monkeypatch.setenv("BLAST_TLS_CERT", "/etc/blast/cert.pem")
    monkeypatch.setenv("BLAST_TLS_KEY", "/etc/blast/key.pem")
    config = AppConfig.from_env()
    assert config.agent.tls_cert == "/etc/blast/cert.pem"
    assert config.agent.tls_key == "/etc/blast/key.pem"


def test_tls_partial_config_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BLAST_HOST", "127.0.0.1")
    monkeypatch.setenv("BLAST_TLS_CERT", "/etc/blast/cert.pem")
    monkeypatch.delenv("BLAST_TLS_KEY", raising=False)
    with pytest.raises(ValueError, match="must be set together"):
        AppConfig.from_env()


def test_loopback_bind_without_tls_ok(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BLAST_HOST", "127.0.0.1")
    monkeypatch.delenv("BLAST_TLS_CERT", raising=False)
    monkeypatch.delenv("BLAST_TLS_KEY", raising=False)
    config = AppConfig.from_env()
    assert config.agent.tls_cert == ""


def test_trust_proxy_headers_config(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BLAST_HOST", "127.0.0.1")
    monkeypatch.delenv("BLAST_TLS_CERT", raising=False)
    monkeypatch.delenv("BLAST_TLS_KEY", raising=False)
    monkeypatch.setenv("BLAST_TRUST_PROXY_HEADERS", "true")
    assert AppConfig.from_env().agent.trust_proxy_headers is True
    monkeypatch.setenv("BLAST_TRUST_PROXY_HEADERS", "false")
    assert AppConfig.from_env().agent.trust_proxy_headers is False


def _mock_orchestrator_with_key(api_key: str) -> MagicMock:
    orchestrator = MagicMock()
    orchestrator.config.agent.api_key = api_key
    orchestrator.is_running = True
    orchestrator.context.build_prompt_context.return_value = {}
    orchestrator.task_router.analyze = AsyncMock(
        return_value={
            "analysis": {
                "threat_level": "low",
                "confidence": 0.5,
                "reasoning": "ok",
                "suggested_action": "watch",
            },
            "content": "raw",
            "provider": "ollama",
            "model": "llama3.2:latest",
        }
    )
    return orchestrator


def _post_request(
    path: str, headers: list[tuple[bytes, bytes]], client: tuple[str, int]
) -> Request:
    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": path,
            "raw_path": path.encode(),
            "root_path": "",
            "scheme": "http",
            "query_string": b"",
            "headers": headers,
            "client": client,
            "server": ("testserver", 80),
        }
    )


def test_analyze_rate_limited_per_api_key() -> None:
    """/analyze est plafonné par clé API : le 21e appel de la même clé est en 429."""
    orchestrator = _mock_orchestrator_with_key("test-analyze-key")
    routes.orchestrator_state["orchestrator"] = orchestrator
    routes.analyze_limiter._clients.clear()
    routes.control_limiter._clients.clear()

    def analyze_request(key: str) -> Request:
        return _post_request(
            "/api/v1/analyze",
            [(b"authorization", f"Bearer {key}".encode())],
            ("analyze-test", 1234),
        )

    body = AnalysisRequest(context="test", instruction="analyze this", data={})

    async def scenario():
        for _ in range(20):
            result = await routes.analyze(analyze_request("test-analyze-key"), body)
            assert result.threat_level == "low"
        with pytest.raises(HTTPException) as exc:
            await routes.analyze(analyze_request("test-analyze-key"), body)
        assert exc.value.status_code == 429

    try:
        asyncio.run(scenario())
    finally:
        routes.analyze_limiter._clients.clear()
        routes.control_limiter._clients.clear()
        routes.orchestrator_state.pop("orchestrator", None)


def test_analyze_fingerprint_isolation() -> None:
    """Le fingerprint distingue les clés et retombe sur l'IP sans clé."""
    request_a = _post_request(
        "/api/v1/analyze",
        [(b"authorization", b"Bearer key-one")],
        ("client-a", 1234),
    )
    request_b = _post_request(
        "/api/v1/analyze",
        [(b"authorization", b"Bearer key-two")],
        ("client-a", 1234),
    )
    request_no_key = _post_request("/api/v1/analyze", [], ("client-a", 1234))
    request_other_ip = _post_request("/api/v1/analyze", [], ("client-b", 1234))

    assert routes._analyze_fingerprint(request_a).startswith("key:")
    assert routes._analyze_fingerprint(request_a) != routes._analyze_fingerprint(request_b)
    assert routes._analyze_fingerprint(request_a) == routes._analyze_fingerprint(
        _post_request(
            "/api/v1/analyze",
            [(b"authorization", b"Bearer key-one")],
            ("different-host", 1234),
        )
    )
    assert routes._analyze_fingerprint(request_no_key) == "ip:client-a"
    assert routes._analyze_fingerprint(request_other_ip) == "ip:client-b"


def test_prompt_context_is_bounded() -> None:
    context = ContextManager(max_events=50)
    context.push({"source": "network", "payload": "x" * 200_000})
    rendered = context.build_prompt_context(max_chars=1_000)
    assert len(rendered) <= 1_000
    assert '"truncated": true' in rendered
