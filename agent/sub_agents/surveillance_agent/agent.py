from __future__ import annotations

from typing import Any

from agent.sub_agents.base import BaseSubAgent


class SurveillanceAgent(BaseSubAgent):
    """Analyse les métriques système (CPU, RAM, Disk, processus).

    Détecte les anomalies : pics CPU, mémoire saturée, processus anormaux.
    """

    def __init__(self) -> None:
        super().__init__("surveillance")

    def build_llm_context(self, data: dict[str, Any]) -> str:
        return (
            "Tu surveilles les métriques système d'une machine Linux en temps réel. "
            "Détecte les anomalies : pics CPU subits, mémoire proche de 100%, "
            "processus inconnus consommant anormalement. "
            "Un pic CPU > 90% ou RAM > 90% est critique. "
            "Réponds en JSON : { threat_level, confidence, reasoning, suggested_action }"
        )

    def extract_insights(self, data: dict[str, Any]) -> list[dict[str, Any]]:
        insights = []
        cpu = data.get("cpu_percent", 0)
        mem = data.get("mem_percent", 0)
        disk = data.get("disk_percent", 0)

        if cpu > 90:
            insights.append(
                {
                    "type": "cpu_spike",
                    "severity": "critical" if cpu > 95 else "high",
                    "value": cpu,
                    "detail": f"CPU à {cpu:.1f}%",
                }
            )
        if mem > 90:
            insights.append(
                {
                    "type": "memory_pressure",
                    "severity": "critical" if mem > 95 else "high",
                    "value": mem,
                    "detail": f"Mémoire à {mem:.1f}%",
                }
            )
        if disk > 95:
            insights.append(
                {
                    "type": "disk_full",
                    "severity": "high",
                    "value": disk,
                    "detail": f"Disque à {disk:.1f}%",
                }
            )

        top = data.get("top_processes", [])
        for proc in top[:5]:
            if proc.get("cpu_percent", 0) > 50:
                insights.append(
                    {
                        "type": "high_cpu_process",
                        "severity": "warning",
                        "pid": proc.get("pid"),
                        "name": proc.get("name"),
                        "detail": (
                            f"{proc.get('name')} PID {proc.get('pid')} CPU à "
                            f"{proc.get('cpu_percent'):.1f}%"
                        ),
                    }
                )

        return insights

    async def analyze(self, data: dict[str, Any]) -> dict[str, Any]:
        insights = self.extract_insights(data)
        return {
            "agent": self.name,
            "insights": insights,
            "insight_count": len(insights),
            "status": "alert" if insights else "normal",
        }
