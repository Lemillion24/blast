from __future__ import annotations

from collections import deque
from typing import Any


class ContextManager:
    """Gère l'historique du contexte pour les appels LLM.

    Maintient un buffer FIFO des événements récents pour fournir
    un contexte pertinent sans exploser le window de tokens.
    """

    def __init__(self, max_events: int = 50) -> None:
        self.events: deque[dict[str, Any]] = deque(maxlen=max_events)

    def push(self, event: dict[str, Any]) -> None:
        self.events.append(event)

    def get_recent(self, n: int = 10) -> list[dict[str, Any]]:
        """Retourne les n événements les plus récents."""
        return list(self.events)[-n:]

    def build_prompt_context(self, max_chars: int = 100_000) -> str:
        """Construit un texte de contexte pour le LLM à partir des événements récents."""
        import json

        selected: list[dict[str, Any]] = []
        used = 2
        for event in reversed(self.get_recent(20)):
            encoded = json.dumps(event, ensure_ascii=False, default=str)
            if len(encoded) > max_chars:
                summary = {
                    "source": event.get("source", "unknown"),
                    "truncated": True,
                }
                encoded = json.dumps(summary)
                event = summary
            if used + len(encoded) + 1 > max_chars:
                break
            selected.append(event)
            used += len(encoded) + 1
        selected.reverse()
        return json.dumps(selected, ensure_ascii=False, default=str)

    def clear(self) -> None:
        self.events.clear()
