from __future__ import annotations

import logging
from datetime import datetime, timezone

from agent.orchestrator.agent_manager import AgentManager
from agent.orchestrator.config import AppConfig
from agent.orchestrator.context_manager import ContextManager
from agent.orchestrator.task_router import TaskRouter

logger = logging.getLogger("blast.orchestrator")


class Orchestrator:
    def __init__(self, config: AppConfig) -> None:
        self.config = config
        self.agent_manager = AgentManager()
        self.task_router = TaskRouter(config)
        self.context = ContextManager()
        self._running = False

    async def start(self) -> None:
        self._running = True
        logger.info(
            "Orchestrator started",
            extra={
                "llm_providers": self.task_router.available_providers,
                "agents": list(self.agent_manager.agents.keys()),
            },
        )

    async def stop(self) -> None:
        self._running = False
        logger.info("Orchestrator stopped")

    @property
    def status(self) -> dict:
        return {
            "running": self._running,
            "agents": list(self.agent_manager.agents.keys()),
            "uptime_seconds": self.agent_manager.uptime,
            "events_processed": self.agent_manager.events_processed,
            "llm_available": self.task_router.available_providers,
        }


def create_app() -> Orchestrator:
    config = AppConfig.from_env()
    orch = Orchestrator(config)
    from agent.api import routes
    routes.orchestrator_state["orchestrator"] = orch
    routes.orchestrator_state["started_at"] = datetime.now(timezone.utc)
    return orch
