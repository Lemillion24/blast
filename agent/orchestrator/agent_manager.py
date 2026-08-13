from __future__ import annotations

import json
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any

from agent.shared.messaging.commands import AgentMessage, AgentResult
from agent.shared.models.events import (
    EnrichedAlert,
    ForensicEvent,
    NetworkEvent,
    SecurityEvent,
    Severity,
    SystemEvent,
)
from agent.sub_agents.base import BaseSubAgent
from agent.sub_agents.forensic_agent.agent import ForensicAgent
from agent.sub_agents.log_analyzer_agent.agent import LogAnalyzerAgent
from agent.sub_agents.malware_detector_agent.agent import MalwareDetectorAgent
from agent.sub_agents.network_analyzer_agent.agent import NetworkAnalyzerAgent
from agent.sub_agents.surveillance_agent.agent import SurveillanceAgent


@dataclass
class AgentInfo:
    name: str
    status: str = "idle"  # idle, busy, error
    tasks_processed: int = 0
    last_heartbeat: float = field(default_factory=time.time)


class AgentManager:
    """Gère le cycle de vie et l'état des sub-agents."""

    def __init__(self) -> None:
        self.workers: dict[str, BaseSubAgent] = {
            "surveillance": SurveillanceAgent(),
            "log_analyzer": LogAnalyzerAgent(),
            "malware_detector": MalwareDetectorAgent(),
            "network_analyzer": NetworkAnalyzerAgent(),
            "forensic": ForensicAgent(),
        }
        self.agents: dict[str, AgentInfo] = {name: AgentInfo(name=name) for name in self.workers}
        self.max_buffer = 100
        self.event_buffer: dict[str, deque[dict[str, Any]]] = {
            "system": deque(maxlen=self.max_buffer),
            "network": deque(maxlen=self.max_buffer),
            "security": deque(maxlen=self.max_buffer),
            "forensic": deque(maxlen=self.max_buffer),
        }
        self._alerts: deque[EnrichedAlert] = deque(maxlen=500)
        self._alert_cooldowns: dict[str, float] = {}
        self._events_processed = 0
        self._started_at = time.time()

    @property
    def uptime(self) -> float:
        return time.time() - self._started_at

    @property
    def events_processed(self) -> int:
        return self._events_processed

    @property
    def alerts_generated(self) -> int:
        return len(self._alerts)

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
        self.event_buffer["system"].append(event.model_dump(mode="json"))
        self._events_processed += 1

    def buffer_network(self, event: NetworkEvent) -> None:
        self.event_buffer["network"].append(event.model_dump(mode="json"))
        self._events_processed += 1

    def buffer_security(self, event: SecurityEvent) -> None:
        buf = self.event_buffer["security"]
        for a in event.alerts:
            buf.append(a.model_dump(mode="json"))
        self._events_processed += 1

    def buffer_forensic(self, event: ForensicEvent) -> None:
        self.event_buffer["forensic"].append(event.model_dump(mode="json"))
        self._events_processed += 1

    def get_context_for_llm(self) -> str:
        """Construit un contexte JSON pour le LLM à partir du buffer d'events."""
        context = {name: list(events) for name, events in self.event_buffer.items()}
        return json.dumps(context, ensure_ascii=False, default=str)

    def get_alerts(self, limit: int = 20) -> list[EnrichedAlert]:
        return list(self._alerts)[: max(0, min(limit, 100))]

    async def process(self, agent_name: str, data: dict[str, Any]) -> list[EnrichedAlert]:
        worker = self.workers.get(agent_name)
        if worker is None:
            raise KeyError(f"Agent '{agent_name}' inconnu")

        self.mark_busy(agent_name)
        try:
            result = await worker.analyze(data)
        except Exception:
            self.mark_error(agent_name)
            raise
        self.mark_done(agent_name)
        return self._record_insights(agent_name, data, result.get("insights", []))

    def record_security_alerts(self, event: SecurityEvent) -> list[EnrichedAlert]:
        generated: list[EnrichedAlert] = []
        for alert in event.alerts:
            generated.extend(
                self._record_insights(
                    "security",
                    alert.model_dump(mode="json"),
                    [
                        {
                            "type": alert.rule_name,
                            "severity": alert.severity.value,
                            "detail": alert.detail,
                            "target": alert.target,
                        }
                    ],
                )
            )
        return generated

    def _record_insights(
        self,
        agent_name: str,
        original_event: dict[str, Any],
        insights: list[dict[str, Any]],
    ) -> list[EnrichedAlert]:
        now = time.monotonic()
        generated: list[EnrichedAlert] = []
        for insight in insights:
            detail = str(insight.get("detail", "Anomalie détectée"))[:4000]
            key = "|".join(
                [
                    agent_name,
                    str(insight.get("type", "anomaly")),
                    str(insight.get("pid", "")),
                    str(insight.get("remote", "")),
                    detail,
                ]
            )
            if now - self._alert_cooldowns.get(key, 0.0) < 30:
                continue
            self._alert_cooldowns[key] = now

            raw_severity = str(insight.get("severity", "warning")).lower()
            severity = {
                "info": Severity.INFO,
                "low": Severity.INFO,
                "medium": Severity.WARNING,
                "warning": Severity.WARNING,
                "high": Severity.HIGH,
                "critical": Severity.CRITICAL,
            }.get(raw_severity, Severity.WARNING)
            alert = EnrichedAlert(
                original_event=original_event,
                severity=severity,
                title=f"{agent_name}: {insight.get('type', 'anomaly')}",
                detail=detail,
                confidence=0.75,
                reasoning=f"Détection heuristique locale par {agent_name}",
                suggested_action="Vérifier l'événement et corréler avec les journaux système.",
                llm_model="local-rules",
            )
            self._alerts.appendleft(alert)
            generated.append(alert)

        if len(self._alert_cooldowns) > 2000:
            self._alert_cooldowns = {
                key: timestamp
                for key, timestamp in self._alert_cooldowns.items()
                if now - timestamp < 30
            }
        return generated

    # ─── Task routing ───

    async def route_task(self, message: AgentMessage) -> AgentResult:
        if message.target not in self.workers:
            return AgentResult(
                success=False,
                correlation_id=message.correlation_id,
                error=f"Agent '{message.target}' inconnu",
            )
        try:
            alerts = await self.process(message.target, message.payload)
        except Exception as exc:
            return AgentResult(
                success=False,
                correlation_id=message.correlation_id,
                error=str(exc),
            )
        return AgentResult(
            success=True,
            correlation_id=message.correlation_id,
            data={
                "status": "processed",
                "agent": message.target,
                "alerts_generated": len(alerts),
            },
        )
