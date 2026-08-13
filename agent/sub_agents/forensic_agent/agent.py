from __future__ import annotations

from collections import defaultdict
from typing import Any

from agent.sub_agents.base import BaseSubAgent


class ForensicAgent(BaseSubAgent):
    """Corrélation multi-source et construction de timeline forensique.

    Agrège les événements de toutes les sources (monitor, network, security)
    et construit une timeline cohérente avec corrélation croisée.
    """

    def __init__(self) -> None:
        super().__init__("forensic")
        self.timeline: list[dict[str, Any]] = []

    def build_llm_context(self, data: dict[str, Any]) -> str:
        return (
            "Tu construis une timeline forensique à partir d'événements de sécurité. "
            "Corrèle les événements entre sources pour identifier des patterns d'attaque :\n"
            "- Une alerte réseau + un nouveau processus = possible infection\n"
            "- Un pic CPU + une connexion sortante = possible minage/exfiltration\n"
            "- Plusieurs échecs auth + un shell = intrusion réussie\n"
            "Réponds en JSON : { threat_level, confidence, reasoning, suggested_action }"
        )

    def extract_insights(self, data: dict[str, Any]) -> list[dict[str, Any]]:
        insights = []
        events = data.get("events", [])

        # Ajouter à la timeline
        for ev in events:
            self.timeline.append(ev)
        if len(self.timeline) > 1000:
            self.timeline = self.timeline[-1000:]

        # Corrélation basique : grouper par source dans une fenêtre de 5s
        recent = self.timeline[-50:]
        sources = defaultdict(list)
        for ev in recent:
            sources[ev.get("source", "unknown")].append(ev)

        # Détection : alerte réseau + alerte sécurité proches
        network_events = sources.get("network", [])
        security_events = sources.get("security", [])
        if network_events and security_events:
            insights.append(
                {
                    "type": "cross_correlation",
                    "severity": "high",
                    "detail": (
                        f"Activité réseau ({len(network_events)}) + alerte sécurité "
                        f"({len(security_events)}) simultanées"
                    ),
                    "source_count": {
                        "network": len(network_events),
                        "security": len(security_events),
                    },
                }
            )

        return insights

    async def analyze(self, data: dict[str, Any]) -> dict[str, Any]:
        insights = self.extract_insights(data)
        return {
            "agent": self.name,
            "insights": insights,
            "insight_count": len(insights),
            "timeline_size": len(self.timeline),
            "status": "alert" if insights else "normal",
        }
