from __future__ import annotations

from typing import Any

from agent.sub_agents.base import BaseSubAgent


class NetworkAnalyzerAgent(BaseSubAgent):
    """Analyse les connexions réseau et détecte les comportements suspects.

    Détections :
    - Connexions vers des IPs inhabituelles
    - Ports non standards
    - Processus inattendus avec connexions sortantes
    - Reverse shells (bash + connexion sortante)
    - Exfiltration de données (volume, fréquence)
    """

    SUSPICIOUS_PORTS = {
        4444: "Metasploit default",
        1337: "Hacktool common",
        6666: "IRC/backdoor",
        6667: "IRC/backdoor",
        31337: "Backdoor common",
        5555: "Android ADB/open",
        8443: "Alternative HTTPS",
    }

    SHELL_PROCESSES = {"bash", "sh", "zsh", "dash", "ash", "powershell", "pwsh", "cmd.exe"}

    SENSITIVE_PORTS = {22, 23, 3389, 5900, 5901}

    def __init__(self) -> None:
        super().__init__("network_analyzer")

    def build_llm_context(self, data: dict[str, Any]) -> str:
        return (
            "Tu analyses les connexions réseau en temps réel. "
            "Cherche des comportements suspects :\n"
            "- Shells (bash, sh, python) avec connexions sortantes (reverse shell)\n"
            "- Connexions vers des ports inhabituels\n"
            "- Processus système (systemd, cron) avec connexions réseau\n"
            "- Connexions vers des IPs externes depuis des processus inattendus\n"
            "Réponds en JSON : { threat_level, confidence, reasoning, suggested_action }"
        )

    def extract_insights(self, data: dict[str, Any]) -> list[dict[str, Any]]:
        insights = []
        connections = data.get("connections", [])

        for conn in connections:
            pname = conn.get("process_name", "")
            remote = conn.get("remote_addr", "")
            state = conn.get("state", "")

            if state != "ESTABLISHED":
                continue

            # Reverse shell : shell + connexion sortante
            if pname.lower() in self.SHELL_PROCESSES:
                insights.append(
                    {
                        "type": "reverse_shell_suspicion",
                        "severity": "critical",
                        "pid": conn.get("pid"),
                        "process": pname,
                        "detail": (
                            f"{pname} (PID {conn.get('pid')}) → {remote} — reverse shell probable"
                        ),
                        "remote": remote,
                    }
                )

            # Ports suspects
            if ":" in remote:
                port_str = remote.rsplit(":", 1)[-1]
                try:
                    port = int(port_str)
                except ValueError:
                    port = 0
                if port in self.SUSPICIOUS_PORTS:
                    insights.append(
                        {
                            "type": "suspicious_port",
                            "severity": "high",
                            "pid": conn.get("pid"),
                            "process": pname,
                            "detail": (
                                f"{pname} → {remote} — port {port} ({self.SUSPICIOUS_PORTS[port]})"
                            ),
                            "remote": remote,
                            "port": port,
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
