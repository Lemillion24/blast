from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class BaseSubAgent(ABC):
    """Interface commune pour tous les sub-agents."""

    def __init__(self, name: str) -> None:
        self.name = name

    @abstractmethod
    async def analyze(self, data: dict[str, Any]) -> dict[str, Any]:
        """Analyse les données et retourne un résultat structuré."""
        ...

    @abstractmethod
    def build_llm_context(self, data: dict[str, Any]) -> str:
        """Construit le contexte à envoyer au LLM pour l'analyse."""
        ...

    @abstractmethod
    def extract_insights(self, data: dict[str, Any]) -> list[dict[str, Any]]:
        """Extrait des indicateurs sans LLM (règles heuristiques locales)."""
        ...
