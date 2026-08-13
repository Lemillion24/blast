from __future__ import annotations

import re
from typing import Any

from agent.sub_agents.base import BaseSubAgent


class LogAnalyzerAgent(BaseSubAgent):
    """Analyse les logs structurés et détecte les patterns anormaux.

    Patterns recherchés :
    - Erreurs répétées (bruteforce, crash)
    - Connexions inhabituelles
    - Changements de configuration
    - Processus inconnus
    """

    SUSPICIOUS_PATTERNS: list[tuple[re.Pattern, str, str]] = [
        (re.compile(r"failed|error|denied", re.I), "error", "Erreur système"),
        (
            re.compile(r"unauthorized|invalid.*login|auth.*fail", re.I),
            "auth_failure",
            "Échec d'authentification",
        ),
        (
            re.compile(r"root.*login|su.*failed", re.I),
            "privilege_escalation",
            "Tentative élévation privilèges",
        ),
        (re.compile(r"cron|systemd.*fail", re.I), "service_failure", "Échec service système"),
        (re.compile(r"segfault|oom|out of memory", re.I), "crash", "Crash mémoire/segfault"),
    ]

    def __init__(self) -> None:
        super().__init__("log_analyzer")

    def build_llm_context(self, data: dict[str, Any]) -> str:
        return (
            "Tu analyses des logs de sécurité système en temps réel. "
            "Détecte les patterns anormaux, les tentatives d'intrusion, "
            "les escalades de privilèges, les connexions suspectes. "
            "Réponds en JSON : { threat_level, confidence, reasoning, suggested_action }"
        )

    def extract_insights(self, data: dict[str, Any]) -> list[dict[str, Any]]:
        insights = []
        logs = data.get("logs", [])

        for log in logs:
            line = log if isinstance(log, str) else log.get("message", str(log))
            for pattern, ptype, desc in self.SUSPICIOUS_PATTERNS:
                if pattern.search(line):
                    insights.append(
                        {
                            "type": ptype,
                            "severity": "high",
                            "detail": f"{desc} : {line[:200]}",
                        }
                    )
                    break

        return insights

    async def analyze(self, data: dict[str, Any]) -> dict[str, Any]:
        insights = self.extract_insights(data)
        return {
            "agent": self.name,
            "insights": insights,
            "insight_count": len(insights),
            "status": "alert" if insights else "normal",
        }
