from __future__ import annotations

from pydantic import BaseModel


class AnalysisRequest(BaseModel):
    context: str
    data: dict | None = None
    instruction: str = "Analyze this security data and detect anomalies."


class AnalysisResponse(BaseModel):
    threat_level: str  # none, low, medium, high, critical
    confidence: float
    reasoning: str
    suggested_action: str
    raw_llm_output: str | None = None
    model_used: str = ""


class OrchestratorStatus(BaseModel):
    running: bool
    agents: list[str]
    uptime_seconds: float
    events_processed: int
    alerts_generated: int
    llm_connected: dict[str, bool]


class AgentCommand(BaseModel):
    """Commande envoyée à un sub-agent."""

    agent_name: str
    command: str
    payload: dict | None = None
