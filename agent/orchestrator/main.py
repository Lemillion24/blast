from __future__ import annotations

from agent.orchestrator.config import AppConfig

if __name__ == "__main__":
    import uvicorn

    config = AppConfig.from_env()
    uvicorn.run(
        "agent.api.server:app",
        host=config.agent.host,
        port=config.agent.port,
        log_level=config.agent.log_level,
        ssl_certfile=config.agent.tls_cert or None,
        ssl_keyfile=config.agent.tls_key or None,
    )
