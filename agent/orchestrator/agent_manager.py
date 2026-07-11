from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from agent.shared.models.events import (
    EnrichedAlert,
    ForensicEvent,
    NetworkEvent,
    SecurityEvent,
    SystemEvent,
)
from agent.shared.messaging.commands import AgentMessage, AgentResult, CommandType


@dataclass
class AgentInfo:
    name: str
    status: str = "idle"  # idle, busy, error
    tasks_processed: int = 0
    last_heartbeat: float = field(default_factory=time.time)


class AgentManager:
    """Gère le cycle de vie et l'état des sub-agents."""

    def __init__(self) -> None:
        self.agents: dict[str, AgentInfo] = {
            name: AgentInfo(name=name)
            for name in [
                "surveillance",
                "log_analyzer",
                "malware_detector",
                "network_analyzer",
                "forensic",
            ]
        }
        self.event_buffer: dict[str, list[dict]] = {
            "system": [],
            "network": [],
            "security": [],
            "forensic": [],
        }
        self.max_buffer = 100
        self._started_at = time.time()

    @property
    def uptime(self) -> float:
        return time.time() - self._started_at

    @property
    def events_processed(self) -> int:
        return sum(len(buf) for buf in self.event_buffer.values())

    def get_agent(self, name: str) -> AgentInfo | None:
        return self.agents.get(name)

    def mark_busy(self, name: str) -> None:
        if agent := self.agents.get(name):
            agent.status = "busy"

    def mark_done(self, name: str) -> None:
        if agent := self.agents.get(name):
            agent.status = "idle"
            agent.tasks_processed += 1

    def mark_error(self, name: str) -> None:
        if agent := self.agents.get(name):
            agent.status = "error"

    # ─── Event buffering ───

    def buffer_system(self, event: SystemEvent) -> None:
        buf = self.event_buffer["system"]
        buf.append(event.model_dump(mode="json"))
        if len(buf) > self.max_buffer:
            buf.pop(0)

    def buffer_network(self, event: NetworkEvent) -> None:
        buf = self.event_buffer["network"]
        buf.append(event.model_dump(mode="json"))
        if len(buf) > self.max_buffer:
            buf.pop(0)

    def buffer_security(self, event: SecurityEvent) -> None:
        buf = self.event_buffer["security"]
        for a in event.alerts:
            buf.append(a.model_dump(mode="json"))
            if len(buf) > self.max_buffer:
                buf.pop(0)

    def buffer_forensic(self, event: ForensicEvent) -> None:
        buf = self.event_buffer["forensic"]
        buf.append(event.model_dump(mode="json"))
        if len(buf) > self.max_buffer:
            buf.pop(0)

    def get_context_for_llm(self) -> str:
        """Construit un contexte JSON pour le LLM à partir du buffer d'events."""
        return json.dumps(self.event_buffer, indent=2, default=str)

    # ─── Task routing (stub — sera connecté au message broker) ───

    def route_task(self, message: AgentMessage) -> AgentResult:
        agent = self.get_agent(message.target)
        if not agent:
            return AgentResult(
                success=False,
                correlation_id=message.correlation_id,
                error=f"Agent '{message.target}' inconnu",
            )
        self.mark_busy(message.target)
        # TODO Phase D : appeler réellement le sub-agent
        self.mark_done(message.target)
        return AgentResult(
            success=True,
            correlation_id=message.correlation_id,
            data={"status": "routed", "agent": message.target},
        )
