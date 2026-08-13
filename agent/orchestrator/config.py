from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv


@dataclass
class AgentConfig:
    name: str = "orchestrator"
    host: str = "127.0.0.1"
    port: int = 8080
    log_level: str = "info"
    api_key: str = ""
    tls_cert: str = ""
    tls_key: str = ""
    trust_proxy_headers: bool = False


@dataclass
class LLMProvidersConfig:
    openai_api_key: str = ""
    openai_model: str = "gpt-4o"
    claude_api_key: str = ""
    claude_model: str = "claude-sonnet-4-20250514"
    ollama_url: str = "http://localhost:11434"
    ollama_model: str = "llama3.2:latest"
    openrouter_api_key: str = ""
    openrouter_model: str = "qwen/qwen-2.5-72b-instruct"
    openrouter_url: str = "https://openrouter.ai/api/v1"
    default_provider: str = "ollama"


@dataclass
class RedisConfig:
    url: str = "redis://localhost:6379/0"
    enabled: bool = False


@dataclass
class AppConfig:
    agent: AgentConfig = field(default_factory=AgentConfig)
    llm: LLMProvidersConfig = field(default_factory=LLMProvidersConfig)
    redis: RedisConfig = field(default_factory=RedisConfig)
    rules_dir: str = "rules"
    export_dir: str = "exports"
    audit_log: str = ""

    @classmethod
    def from_env(cls) -> AppConfig:
        """Charge .env puis les variables d'environnement, sans écraser le shell."""
        import os

        repository_root = Path(__file__).resolve().parents[2]
        load_dotenv(repository_root / ".env", override=False)

        def env(key: str, default: str = "") -> str:
            return os.environ.get(key, default)

        host = env("BLAST_HOST", "127.0.0.1")
        api_key = env("BLAST_API_KEY")
        tls_cert = env("BLAST_TLS_CERT")
        tls_key = env("BLAST_TLS_KEY")
        try:
            loopback = ipaddress.ip_address(host.strip("[]")).is_loopback
        except ValueError:
            loopback = host.rstrip(".").lower() == "localhost"
        if not loopback and not api_key:
            raise ValueError("BLAST_API_KEY is required when BLAST_HOST is not loopback")
        if not loopback and (not tls_cert or not tls_key):
            raise ValueError(
                "BLAST_TLS_CERT and BLAST_TLS_KEY are required when BLAST_HOST is not loopback"
            )
        if bool(tls_cert) != bool(tls_key):
            raise ValueError("BLAST_TLS_CERT and BLAST_TLS_KEY must be set together")

        return cls(
            agent=AgentConfig(
                host=host,
                port=int(env("BLAST_PORT", "8080")),
                log_level=env("BLAST_LOG_LEVEL", "info"),
                api_key=api_key,
                tls_cert=tls_cert,
                tls_key=tls_key,
                trust_proxy_headers=env("BLAST_TRUST_PROXY_HEADERS", "false").lower()
                in ("1", "true", "yes", "on"),
            ),
            llm=LLMProvidersConfig(
                openai_api_key=env("OPENAI_API_KEY"),
                openai_model=env("OPENAI_MODEL", "gpt-4o"),
                claude_api_key=env("ANTHROPIC_API_KEY"),
                claude_model=env("CLAUDE_MODEL", "claude-sonnet-4-20250514"),
                ollama_url=env("OLLAMA_URL", "http://localhost:11434"),
                ollama_model=env("OLLAMA_MODEL", "llama3.2:latest"),
                openrouter_api_key=env("OPENROUTER_API_KEY"),
                openrouter_model=env("OPENROUTER_MODEL", "qwen/qwen-2.5-72b-instruct"),
                openrouter_url=env("OPENROUTER_URL", "https://openrouter.ai/api/v1"),
                default_provider=env("BLAST_LLM_DEFAULT", "ollama"),
            ),
            redis=RedisConfig(
                url=env("REDIS_URL", "redis://localhost:6379/0"),
                enabled=env("REDIS_ENABLED", "false").lower() == "true",
            ),
            audit_log=env("BLAST_AUDIT_LOG"),
        )
