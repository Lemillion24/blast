from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class CommandType(StrEnum):
    ANALYZE_SYSTEM = "analyze_system"
    ANALYZE_NETWORK = "analyze_network"
    ANALYZE_LOGS = "analyze_logs"
    ANALYZE_PROCESS_TREE = "analyze_process_tree"
    SCAN_MEMORY = "scan_memory"
    CORRELATE_EVENTS = "correlate_events"
    GENERATE_REPORT = "generate_report"
    CHECK_HEALTH = "check_health"
    SHUTDOWN = "shutdown"


class AgentMessage(BaseModel):
    """Message échangé entre l'orchestrateur et les sub-agents."""

    command: CommandType
    payload: dict[str, Any] = Field(default_factory=dict)
    source: str = "orchestrator"
    target: str = ""
    correlation_id: str = ""


class AgentResult(BaseModel):
    """Résultat retourné par un sub-agent à l'orchestrateur."""

    success: bool
    correlation_id: str = ""
    data: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None
