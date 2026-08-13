from __future__ import annotations

import json
from typing import Any

from agent.llm.base import LLMClient, LLMConfig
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
            OpenAIClient(LLMConfig(api_key=cfg.openai_api_key, model=cfg.openai_model)),
            ClaudeClient(LLMConfig(api_key=cfg.claude_api_key, model=cfg.claude_model)),
            OllamaClient(LLMConfig(base_url=cfg.ollama_url, model=cfg.ollama_model)),
            OpenRouterClient(
                LLMConfig(
                    api_key=cfg.openrouter_api_key,
                    base_url=cfg.openrouter_url,
                    model=cfg.openrouter_model,
                )
            ),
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
        raise LookupError("aucun fournisseur LLM disponible")

    async def analyze(
        self,
        context: str,
        data: dict[str, Any],
        instruction: str = "",
        provider: str = "",
    ) -> dict[str, Any]:
        """Analyse les données avec le meilleur LLM disponible."""
        if provider:
            client = self._providers.get(provider)
            if client is None or not client.is_available:
                raise LookupError(f"fournisseur LLM indisponible: {provider}")
        else:
            client = self.get_default()
        response = await client.analyze(context, data, instruction)
        structured = self._parse_analysis(response.content)
        return {
            "content": response.content,
            "model": response.model,
            "provider": client.name,
            "analysis": structured,
        }

    # Allowlist des clés acceptées dans la réponse LLM (défense anti-injection).
    _ALLOWED_KEYS = {"threat_level", "confidence", "reasoning", "suggested_action"}

    @staticmethod
    def _parse_analysis(content: str) -> dict[str, Any]:
        """Extrait une réponse JSON sans faire confiance au format du fournisseur.

        Seules les clés de l'allowlist sont conservées : tout champ ajouté par
        un contenu injecté est écarté.
        """
        candidate = content.strip()
        if candidate.startswith("```"):
            lines = candidate.splitlines()
            if lines:
                lines = lines[1:]
            if lines and lines[-1].strip() == "```":
                lines = lines[:-1]
            candidate = "\n".join(lines).strip()

        try:
            parsed = json.loads(candidate)
        except (json.JSONDecodeError, TypeError):
            return {}
        if not isinstance(parsed, dict):
            return {}
        return {k: v for k, v in parsed.items() if k in TaskRouter._ALLOWED_KEYS}
