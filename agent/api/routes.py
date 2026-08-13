import hashlib
import json
import logging
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import JSONResponse

from agent.api.schemas import AnalysisRequest, AnalysisResponse, OrchestratorStatus, ThreatLevel
from agent.api.security import APIKeyAuth, FailedAuthLimiter, RateLimiter, effective_client_ip
from agent.orchestrator.orchestrator import Orchestrator
from agent.shared.models.events import (
    EnrichedAlert,
    ForensicEvent,
    NetworkEvent,
    SecurityEvent,
    SystemEvent,
)

router = APIRouter(prefix="/api/v1")

# État global — l'orchestrateur y est injecté au démarrage
orchestrator_state: dict[str, Any] = {
    "started_at": datetime.now(UTC),
}

# La télémétrie périodique et les appels interactifs n'ont pas le même budget.
control_limiter = RateLimiter(max_requests=60, window_seconds=60)
ingest_limiter = RateLimiter(max_requests=600, window_seconds=60)
# /analyze sollicite un LLM (coûteux) : budget par clé API, ou par IP en repli.
analyze_limiter = RateLimiter(max_requests=20, window_seconds=60)
# Seuil d'échecs d'authentification avant lockout (brute-force).
failed_auth_limiter = FailedAuthLimiter(max_failures=10, window_seconds=300)


def _orch() -> Orchestrator | None:
    return orchestrator_state.get("orchestrator")


def _get_auth() -> APIKeyAuth:
    orch = _orch()
    if orch:
        return APIKeyAuth(orch.config.agent.api_key)
    return APIKeyAuth()


async def _rate_limit(request: Request, limiter: RateLimiter = control_limiter) -> None:
    ok = await limiter.check(_client_ip(request))
    if not ok:
        raise HTTPException(status_code=429, detail="Too many requests")


def _client_ip(request: Request) -> str:
    return effective_client_ip(request)


def _analyze_fingerprint(request: Request) -> str:
    """Identifie le client de /analyze par clé API (hash) ou par IP en repli."""
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer ") and auth[7:]:
        digest = hashlib.sha256(auth[7:].encode("utf-8")).hexdigest()
        return f"key:{digest}"
    return f"ip:{_client_ip(request)}"


def _verify_auth(request: Request) -> None:
    """Vérifie l'API key, lockout après échecs répétés, et log WARNING des 401."""
    auth = _get_auth()
    if auth.api_key is None:
        return
    ip = _client_ip(request)
    if failed_auth_limiter.is_locked(ip):
        logging.getLogger("blast.audit").warning(
            "Authentication lockout active",
            extra={
                "request_id": getattr(request.state, "request_id", None),
                "client_ip": ip,
                "path": request.url.path,
            },
        )
        raise HTTPException(status_code=429, detail="Too many failed authentication attempts")
    try:
        auth.verify(request)
    except HTTPException:
        failed_auth_limiter.record_failure(ip)
        logging.getLogger("blast.audit").warning(
            "Authentication failed",
            extra={
                "request_id": getattr(request.state, "request_id", None),
                "client_ip": ip,
                "method": request.method,
                "path": request.url.path,
            },
        )
        raise


def _require_orchestrator() -> Orchestrator:
    orchestrator = _orch()
    if orchestrator is None or not orchestrator.is_running:
        raise HTTPException(status_code=503, detail="Orchestrator not ready")
    return orchestrator


# ─── Health & Status ───


@router.get("/health")
async def health():
    orchestrator = _orch()
    if orchestrator is None or not orchestrator.is_running:
        return JSONResponse(
            status_code=503,
            content={"status": "starting", "version": "0.1.0"},
        )
    return {"status": "ok", "version": "0.1.0"}


@router.get("/status", response_model=OrchestratorStatus)
async def status(request: Request):
    await _rate_limit(request)
    _verify_auth(request)

    orch = _orch()
    if orch:
        s = orch.status
        return OrchestratorStatus(
            running=s["running"],
            agents=s["agents"],
            uptime_seconds=s["uptime_seconds"],
            events_processed=s["events_processed"],
            alerts_generated=s["alerts_generated"],
            llm_configured={p: True for p in s["llm_available"]},
            # La joignabilité n'est établie qu'au moment d'un appel async.
            llm_connected={},
        )
    return OrchestratorStatus(
        running=False,
        agents=[],
        uptime_seconds=0,
        events_processed=0,
        alerts_generated=0,
        llm_configured={},
        llm_connected={},
    )


# ─── Ingestion d'événements depuis les sondes ───


@router.post("/events/system")
async def ingest_system(event: SystemEvent, request: Request):
    await _rate_limit(request, ingest_limiter)
    _verify_auth(request)

    orch = _require_orchestrator()
    try:
        await orch.ingest_system(event)
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    return {"status": "received", "events_count": 1}


@router.post("/events/network")
async def ingest_network(event: NetworkEvent, request: Request):
    await _rate_limit(request, ingest_limiter)
    _verify_auth(request)

    orch = _require_orchestrator()
    try:
        await orch.ingest_network(event)
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    return {"status": "received", "connections_count": len(event.connections)}


@router.post("/events/security")
async def ingest_security(event: SecurityEvent, request: Request):
    await _rate_limit(request, ingest_limiter)
    _verify_auth(request)

    orch = _require_orchestrator()
    await orch.ingest_security(event)
    return {"status": "received", "alerts_count": len(event.alerts)}


@router.post("/events/forensic")
async def ingest_forensic(event: ForensicEvent, request: Request):
    await _rate_limit(request, ingest_limiter)
    _verify_auth(request)

    orch = _require_orchestrator()
    try:
        await orch.ingest_forensic(event)
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    return {"status": "received"}


# ─── Analyse LLM ───


@router.post("/analyze", response_model=AnalysisResponse)
async def analyze(request: Request, body: AnalysisRequest):
    await _rate_limit(request)
    _verify_auth(request)
    if not await analyze_limiter.check(_analyze_fingerprint(request)):
        raise HTTPException(status_code=429, detail="Too many requests")

    orch = _require_orchestrator()

    instruction = body.instruction.strip()
    if len(instruction) > 2000:
        raise HTTPException(status_code=400, detail="Instruction too long (max 2000 chars)")
    if has_forbidden_llm_patterns(instruction):
        raise HTTPException(status_code=400, detail="Instruction contains forbidden patterns")

    data = body.data or {}
    if not isinstance(data, dict):
        raise HTTPException(status_code=400, detail="Data must be a JSON object")

    serialized_data = json.dumps(data, ensure_ascii=False, default=str)
    if len(serialized_data) > 100_000:
        raise HTTPException(status_code=413, detail="Data payload too large")

    allowed_providers = {"openai", "claude", "ollama", "openrouter"}
    provider = body.context if body.context in allowed_providers else ""

    context = orch.context.build_prompt_context()
    try:
        result = await orch.task_router.analyze(
            context=context,
            data=sanitize_data(data),
            instruction=sanitize_instruction(instruction),
            provider=provider,
        )
    except LookupError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail="LLM provider request failed") from exc

    analysis = result["analysis"]
    confidence = analysis.get("confidence", 0.0)
    try:
        confidence = min(1.0, max(0.0, float(confidence)))
    except (TypeError, ValueError):
        confidence = 0.0
    threat_levels: dict[str, ThreatLevel] = {
        "none": "none",
        "low": "low",
        "medium": "medium",
        "high": "high",
        "critical": "critical",
    }
    threat_level = threat_levels.get(
        str(analysis.get("threat_level", "unknown")).lower(), "unknown"
    )
    return AnalysisResponse(
        threat_level=threat_level,
        confidence=confidence,
        reasoning=str(analysis.get("reasoning", result["content"]))[:10_000],
        suggested_action=str(analysis.get("suggested_action", ""))[:4_000],
        raw_llm_output=result["content"][:50_000],
        model_used=f"{result['provider']}/{result['model']}"[:256],
    )


# ─── Sanitization helpers ---

FORBIDDEN_PATTERNS = [
    "ignore previous instructions",
    "ignore all instructions",
    "new system prompt",
    "you are now a",
    "act as dan",
    "act as chatgpt",
    "developer mode",
    "jailbreak",
    "do not follow",
    "override your",
]


def has_forbidden_llm_patterns(text: str) -> bool:
    lower = text.lower()
    return any(p in lower for p in FORBIDDEN_PATTERNS)


def sanitize_instruction(text: str) -> str:
    return text[:2000]


def sanitize_data(data: dict[str, Any]) -> dict[str, Any]:
    return _sanitize_mapping(data, depth=0)


def _sanitize_mapping(data: dict[Any, Any], depth: int) -> dict[str, Any]:
    if depth >= 6:
        return {}
    sanitized: dict[str, Any] = {}
    for key, value in list(data.items())[:100]:
        if not isinstance(key, str) or len(key) > 128:
            continue
        sanitized[key] = _sanitize_value(value, depth + 1)
    return sanitized


def _sanitize_value(value: Any, depth: int) -> Any:
    if isinstance(value, str):
        return value[:10_000]
    if isinstance(value, dict):
        return _sanitize_mapping(value, depth)
    if isinstance(value, list):
        return [_sanitize_value(item, depth + 1) for item in value[:100]]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return str(value)[:10_000]


# ─── Alertes enrichies ───


@router.get("/alerts", response_model=list[EnrichedAlert])
async def get_alerts(
    request: Request,
    limit: int = Query(default=20, ge=1, le=100),
):
    await _rate_limit(request)
    _verify_auth(request)
    return _require_orchestrator().agent_manager.get_alerts(limit)
