from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

ThreatLevel = Literal["none", "low", "medium", "high", "critical", "unknown"]


class AnalysisRequest(BaseModel):
    context: str = Field(max_length=64)
    data: dict[str, Any] | None = None
    instruction: str = Field(
        default="Analyze this security data and detect anomalies.",
        min_length=1,
        max_length=2000,
    )


class AnalysisResponse(BaseModel):
    threat_level: ThreatLevel
    confidence: float = Field(ge=0, le=1)
    reasoning: str = Field(max_length=10_000)
    suggested_action: str = Field(max_length=4_000)
    raw_llm_output: str | None = Field(default=None, max_length=50_000)
    model_used: str = Field(default="", max_length=256)


class OrchestratorStatus(BaseModel):
    running: bool
    agents: list[str]
    uptime_seconds: float
    events_processed: int
    alerts_generated: int
    llm_configured: dict[str, bool]
    llm_connected: dict[str, bool]


class AgentCommand(BaseModel):
    """Commande envoyée à un sub-agent."""

    agent_name: str
    command: str
    payload: dict | None = None
