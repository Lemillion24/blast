from __future__ import annotations

from typing import Any

from agent.llm.base import LLMClient
from agent.llm.claude_client import ClaudeClient
from agent.llm.ollama_client import OllamaClient
from agent.llm.openai_client import OpenAIClient
from agent.llm.openrouter_client import OpenRouterClient
from agent.orchestrator.config import AppConfig


class TaskRouter:
    """Route les tâches vers le bon LLM en fonction de la config et de la disponibilité."""

    def __init__(self, config: AppConfig) -> None:
        self.config = config
        self._providers: dict[str, LLMClient] = {}
        self._init_providers()

    def _init_providers(self) -> None:
        cfg = self.config.llm
        providers: list[LLMClient] = [
            OpenAIClient(),
            ClaudeClient(),
            OllamaClient(),
            OpenRouterClient(),
        ]
        for p in providers:
            self._providers[p.name] = p

    @property
    def available_providers(self) -> list[str]:
        return [name for name, p in self._providers.items() if p.is_available]

    def get_default(self) -> LLMClient:
        """Retourne le fournisseur par défaut, ou le premier disponible."""
        preferred = self.config.llm.default_provider
        if preferred in self._providers and self._providers[preferred].is_available:
            return self._providers[preferred]
        for p in self._providers.values():
            if p.is_available:
                return p
        # Fallback : Ollama (local, toujours "disponible" même si le service est down)
        return self._providers.get("ollama", OllamaClient())

    async def analyze(
        self,
        context: str,
        data: dict[str, Any],
        instruction: str = "",
        provider: str = "",
    ) -> dict[str, Any]:
        """Analyse les données avec le meilleur LLM disponible."""
        client = self._providers.get(provider) if provider else None
        if client is None:
            client = self.get_default()
        response = await client.analyze(context, data, instruction)
        return {
            "content": response.content,
            "model": response.model,
            "provider": client.name,
        }
