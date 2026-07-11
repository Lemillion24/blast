from __future__ import annotations

from pydantic import BaseModel

from agent.shared.models.events import EnrichedAlert


class AlertManager(BaseModel):
    """Gère les alertes enrichies par l'agent."""

    alerts: list[EnrichedAlert] = []


class AlertReport(BaseModel):
    """Rapport d'analyse complet."""

    summary: str
    alerts: list[EnrichedAlert]
    recommendations: list[str]
    threat_level: str
