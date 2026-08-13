from __future__ import annotations

import uuid
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class Severity(StrEnum):
    INFO = "info"
    WARNING = "warning"
    HIGH = "high"
    CRITICAL = "critical"


class EventType(StrEnum):
    SYSTEM = "system"
    NETWORK = "network"
    SECURITY = "security"
    FORENSIC = "forensic"
    PROCESS = "process"


def _utcnow() -> datetime:
    return datetime.now(UTC)


class SystemEvent(BaseModel):
    id: str = Field(default_factory=lambda: uuid.uuid4().hex[:12])
    timestamp: datetime = Field(default_factory=_utcnow)
    cpu_percent: float
    mem_used_bytes: int
    mem_total_bytes: int
    mem_percent: float
    disk_used_bytes: int
    disk_total_bytes: int
    disk_percent: float
    top_processes: list[ProcessBrief] = Field(default_factory=list, max_length=200)


class ProcessBrief(BaseModel):
    pid: int
    name: str
    cpu_percent: float
    mem_rss_bytes: int
    username: str
    status: str


class NetworkConnection(BaseModel):
    pid: int
    process_name: str
    local_addr: str
    remote_addr: str
    state: str
    hostname: str
    protocol: str


class NetworkEvent(BaseModel):
    id: str = Field(default_factory=lambda: uuid.uuid4().hex[:12])
    timestamp: datetime = Field(default_factory=_utcnow)
    connections: list[NetworkConnection] = Field(default_factory=list, max_length=5000)


class SecurityAlert(BaseModel):
    id: str = Field(default_factory=lambda: uuid.uuid4().hex[:12])
    timestamp: datetime = Field(default_factory=_utcnow)
    severity: Severity
    rule_name: str
    target: str
    detail: str
    source: str


class SecurityEvent(BaseModel):
    alerts: list[SecurityAlert] = Field(default_factory=list, max_length=1000)


class ForensicEvent(BaseModel):
    id: str = Field(default_factory=lambda: uuid.uuid4().hex[:12])
    timestamp: datetime = Field(default_factory=_utcnow)
    event_type: str
    source: str
    detail: str
    severity: str
    pid: int | None = None


class EnrichedAlert(BaseModel):
    """Alerte enrichie par l'agent IA (avec analyse LLM)."""

    id: str = Field(default_factory=lambda: uuid.uuid4().hex[:12])
    timestamp: datetime = Field(default_factory=_utcnow)
    original_event: Any  # L'event source
    severity: Severity
    title: str
    detail: str
    confidence: float = Field(ge=0.0, le=1.0)
    reasoning: str
    suggested_action: str
    llm_model: str = ""
