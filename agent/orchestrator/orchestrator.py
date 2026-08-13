from __future__ import annotations

import asyncio
import logging
from contextlib import suppress
from typing import Any

from agent.orchestrator.agent_manager import AgentManager
from agent.orchestrator.config import AppConfig
from agent.orchestrator.context_manager import ContextManager
from agent.orchestrator.task_router import TaskRouter
from agent.shared.models.events import ForensicEvent, NetworkEvent, SecurityEvent, SystemEvent

logger = logging.getLogger("blast.orchestrator")


class Orchestrator:
    def __init__(self, config: AppConfig) -> None:
        self.config = config
        self.agent_manager = AgentManager()
        self.task_router = TaskRouter(config)
        self.context = ContextManager()
        self._running = False
        self._work_queue: asyncio.Queue[tuple[str, dict[str, Any]]] = asyncio.Queue(maxsize=1000)
        self._worker_task: asyncio.Task[None] | None = None

    async def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._worker_task = asyncio.create_task(self._worker(), name="blast-agent-enrichment")
        logger.info(
            "Orchestrator started",
            extra={
                "llm_providers": self.task_router.available_providers,
                "agents": list(self.agent_manager.agents.keys()),
            },
        )

    async def stop(self) -> None:
        if not self._running and self._worker_task is None:
            return
        self._running = False
        try:
            await asyncio.wait_for(self._work_queue.join(), timeout=5)
        except TimeoutError:
            logger.warning("Timed out while draining enrichment queue")
        if self._worker_task is not None:
            self._worker_task.cancel()
            with suppress(asyncio.CancelledError):
                await self._worker_task
            self._worker_task = None
        logger.info("Orchestrator stopped")

    async def _worker(self) -> None:
        while True:
            agent_name, payload = await self._work_queue.get()
            try:
                await self.agent_manager.process(agent_name, payload)
            except Exception:
                logger.exception("Sub-agent enrichment failed", extra={"agent": agent_name})
            finally:
                self._work_queue.task_done()

    def _enqueue(self, agent_name: str, payload: dict[str, Any]) -> None:
        if not self._running:
            raise RuntimeError("orchestrator is not running")
        try:
            self._work_queue.put_nowait((agent_name, payload))
        except asyncio.QueueFull as exc:
            raise RuntimeError("enrichment queue is full") from exc

    async def drain(self) -> None:
        await self._work_queue.join()

    @property
    def is_running(self) -> bool:
        return self._running

    async def ingest_system(self, event: SystemEvent) -> None:
        self.agent_manager.buffer_system(event)
        payload = event.model_dump(mode="json")
        self.context.push({"source": "system", **payload})
        self._enqueue("surveillance", payload)

    async def ingest_network(self, event: NetworkEvent) -> None:
        self.agent_manager.buffer_network(event)
        payload = event.model_dump(mode="json")
        self.context.push({"source": "network", **payload})
        self._enqueue("network_analyzer", payload)

    async def ingest_security(self, event: SecurityEvent) -> None:
        self.agent_manager.buffer_security(event)
        payload = event.model_dump(mode="json")
        self.context.push({"source": "security", **payload})
        self.agent_manager.record_security_alerts(event)

    async def ingest_forensic(self, event: ForensicEvent) -> None:
        self.agent_manager.buffer_forensic(event)
        payload = event.model_dump(mode="json")
        self.context.push({"source": "forensic", **payload})
        self._enqueue("forensic", {"events": [payload]})

    @property
    def status(self) -> dict:
        return {
            "running": self._running,
            "agents": list(self.agent_manager.agents.keys()),
            "uptime_seconds": self.agent_manager.uptime,
            "events_processed": self.agent_manager.events_processed,
            "alerts_generated": self.agent_manager.alerts_generated,
            "llm_available": self.task_router.available_providers,
        }


def create_orchestrator() -> Orchestrator:
    config = AppConfig.from_env()
    return Orchestrator(config)


# Compatibilité avec l'ancien point d'entrée.
create_app = create_orchestrator
