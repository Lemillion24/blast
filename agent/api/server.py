from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from agent.api import routes
from agent.api.security import (
    AuditMiddleware,
    RequestSizeLimitMiddleware,
    SecurityHeadersMiddleware,
    configure_audit_logging,
)
from agent.orchestrator.orchestrator import create_orchestrator


@asynccontextmanager
async def lifespan(_: FastAPI):
    orchestrator = create_orchestrator()
    configure_audit_logging(orchestrator.config.audit_log)
    _.state.trust_proxy_headers = orchestrator.config.agent.trust_proxy_headers
    routes.orchestrator_state["orchestrator"] = orchestrator
    await orchestrator.start()
    try:
        yield
    finally:
        await orchestrator.stop()
        routes.orchestrator_state.pop("orchestrator", None)


app = FastAPI(
    title="BLAST Agent API",
    version="0.1.0",
    description="AI Agent backend pour BLAST — analyse sécurité, détection malwares, LLM",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://127.0.0.1:8080", "http://localhost:8080"],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization", "Content-Type"],
)

app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(RequestSizeLimitMiddleware, max_bytes=1_048_576)
app.add_middleware(AuditMiddleware)

app.include_router(routes.router)
