from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class AgentConfig:
    name: str = "orchestrator"
    host: str = "127.0.0.1"
    port: int = 8080
    log_level: str = "info"
    api_key: str = ""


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
    enabled: bool = True


@dataclass
class AppConfig:
    agent: AgentConfig = field(default_factory=AgentConfig)
    llm: LLMProvidersConfig = field(default_factory=LLMProvidersConfig)
    redis: RedisConfig = field(default_factory=RedisConfig)
    rules_dir: str = "rules"
    export_dir: str = "exports"

    @classmethod
    def from_env(cls) -> AppConfig:
        """Charge la config depuis les variables d'environnement (dotenv support)."""
        import os

        def env(key: str, default: str = "") -> str:
            return os.environ.get(key, default)

        return cls(
            agent=AgentConfig(
                host=env("BLAST_HOST", "127.0.0.1"),
                port=int(env("BLAST_PORT", "8080")),
                log_level=env("BLAST_LOG_LEVEL", "info"),
                api_key=env("BLAST_API_KEY"),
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
                enabled=env("REDIS_ENABLED", "true").lower() == "true",
            ),
        )
