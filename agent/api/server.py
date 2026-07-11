from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from agent.api.routes import router
from agent.api.security import SecurityHeadersMiddleware, AuditMiddleware

app = FastAPI(
    title="BLAST Agent API",
    version="0.1.0",
    description="AI Agent backend pour BLAST — analyse sécurité, détection malwares, LLM",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://127.0.0.1:8080", "http://localhost:8080"],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization", "Content-Type"],
)

app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(AuditMiddleware)

app.include_router(router)
