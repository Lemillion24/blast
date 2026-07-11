from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


@dataclass
class LLMConfig:
    api_key: str = ""
    base_url: str = ""
    model: str = ""
    temperature: float = 0.3
    max_tokens: int = 4096
    timeout: int = 60


@dataclass
class LLMResponse:
    content: str
    model: str
    usage: dict[str, int] = field(default_factory=dict)
    raw: Any = None


class LLMClient(ABC):
    """Interface commune pour tous les fournisseurs LLM."""

    def __init__(self, config: LLMConfig) -> None:
        self.config = config

    @abstractmethod
    async def chat(self, system_prompt: str, user_prompt: str) -> LLMResponse:
        """Envoie un chat complet (system + user) et retourne la réponse."""
        ...

    @abstractmethod
    async def analyze(
        self, context: str, data: dict[str, Any], instruction: str = ""
    ) -> LLMResponse:
        """Analyse des données de sécurité avec contexte."""
        ...

    @property
    @abstractmethod
    def name(self) -> str:
        """Nom lisible du fournisseur (openai, claude, ollama, openrouter)."""
        ...

    @property
    @abstractmethod
    def is_available(self) -> bool:
        """Vérifie si le client est configuré et joignable."""
        ...
