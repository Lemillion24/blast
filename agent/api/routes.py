from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request

from agent.api.schemas import AnalysisRequest, AnalysisResponse, OrchestratorStatus
from agent.api.security import APIKeyAuth, RateLimiter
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
    "running": True,
    "started_at": datetime.now(timezone.utc),
}

# Rate limiter: 60 requêtes/min par IP
rate_limiter = RateLimiter(max_requests=60, window_seconds=60)


def _orch() -> Orchestrator | None:
    return orchestrator_state.get("orchestrator")


def _get_auth() -> APIKeyAuth:
    orch = _orch()
    if orch:
        return APIKeyAuth(orch.config.agent.api_key)
    return APIKeyAuth()


async def _rate_limit(request: Request) -> None:
    client_ip = request.client.host if request.client else "unknown"
    ok = await rate_limiter.check(client_ip)
    if not ok:
        raise HTTPException(status_code=429, detail="Too many requests")


# ─── Health & Status ───


@router.get("/health")
async def health():
    return {"status": "ok", "version": "0.1.0"}


@router.get("/status", response_model=OrchestratorStatus)
async def status(request: Request):
    auth = _get_auth()
    auth.verify(request)
    await _rate_limit(request)

    orch = _orch()
    if orch:
        s = orch.status
        return OrchestratorStatus(
            running=s["running"],
            agents=s["agents"],
            uptime_seconds=s["uptime_seconds"],
            events_processed=s["events_processed"],
            alerts_generated=0,
            llm_connected={p: True for p in s["llm_available"]},
        )
    return OrchestratorStatus(
        running=False, agents=[], uptime_seconds=0,
        events_processed=0, alerts_generated=0, llm_connected={},
    )


# ─── Ingestion d'événements depuis les sondes ───


@router.post("/events/system")
async def ingest_system(event: SystemEvent, request: Request):
    auth = _get_auth()
    auth.verify(request)
    await _rate_limit(request)

    orch = _orch()
    if orch:
        orch.agent_manager.buffer_system(event)
    return {"status": "received", "events_count": 1}


@router.post("/events/network")
async def ingest_network(event: NetworkEvent, request: Request):
    auth = _get_auth()
    auth.verify(request)
    await _rate_limit(request)

    orch = _orch()
    if orch:
        orch.agent_manager.buffer_network(event)
    return {"status": "received", "connections_count": len(event.connections)}


@router.post("/events/security")
async def ingest_security(event: SecurityEvent, request: Request):
    auth = _get_auth()
    auth.verify(request)
    await _rate_limit(request)

    orch = _orch()
    if orch:
        orch.agent_manager.buffer_security(event)
    return {"status": "received", "alerts_count": len(event.alerts)}


@router.post("/events/forensic")
async def ingest_forensic(event: ForensicEvent, request: Request):
    auth = _get_auth()
    auth.verify(request)
    await _rate_limit(request)

    orch = _orch()
    if orch:
        orch.agent_manager.buffer_forensic(event)
    return {"status": "received"}


# ─── Analyse LLM ───


@router.post("/analyze", response_model=AnalysisResponse)
async def analyze(request: Request, body: AnalysisRequest):
    auth = _get_auth()
    auth.verify(request)
    await _rate_limit(request)

    orch = _orch()
    if not orch:
        raise HTTPException(status_code=503, detail="Orchestrator not ready")

    instruction = body.instruction.strip()
    if len(instruction) > 2000:
        raise HTTPException(status_code=400, detail="Instruction too long (max 2000 chars)")
    if has_forbidden_llm_patterns(instruction):
        raise HTTPException(status_code=400, detail="Instruction contains forbidden patterns")

    data = body.data or {}
    if not isinstance(data, dict):
        raise HTTPException(status_code=400, detail="Data must be a JSON object")

    ALLOWED_PROVIDERS = {"openai", "claude", "ollama", "openrouter"}
    provider = body.context if body.context in ALLOWED_PROVIDERS else ""

    context = orch.agent_manager.get_context_for_llm()
    result = await orch.task_router.analyze(
        context=context,
        data=sanitize_data(data),
        instruction=sanitize_instruction(instruction),
        provider=provider,
    )
    return AnalysisResponse(
        threat_level="unknown",
        confidence=0.0,
        reasoning=result["content"],
        suggested_action="",
        raw_llm_output=result["content"],
        model_used=f"{result['provider']}/{result['model']}",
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
    sanitized: dict[str, Any] = {}
    for k, v in data.items():
        if not isinstance(k, str):
            continue
        if len(k) > 128:
            continue
        if isinstance(v, str) and len(v) > 10000:
            v = v[:10000]
        sanitized[k] = v
    return sanitized


# ─── Alertes enrichies ───


@router.get("/alerts", response_model=list[EnrichedAlert])
async def get_alerts(limit: int = 20):
    return []
