from __future__ import annotations

import asyncio

from agent.orchestrator.orchestrator import create_app

if __name__ == "__main__":
    import uvicorn
    from agent.api.server import app
    orch = create_app()
    asyncio.create_task(orch.start())
    uvicorn.run(app, host=orch.config.agent.host, port=orch.config.agent.port)
