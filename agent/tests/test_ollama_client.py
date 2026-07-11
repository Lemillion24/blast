from __future__ import annotations

import pytest

from agent.llm.ollama_client import OllamaClient
from agent.llm.base import LLMConfig


class TestOllamaClientAvailability:
    def test_is_available_initially_none(self):
        """is_available fait une requête HTTP au premier appel."""
        # On utilise un port qui n'écoute pas pour tester le cas "indisponible"
        config = LLMConfig(
            base_url="http://127.0.0.1:1",
            model="llama3.2:latest",
        )
        client = OllamaClient(config)
        # Le premier appel devrait faire une requête et retourner False
        assert client.is_available is False

    def test_is_available_cached(self):
        """Le résultat est mis en cache après la première requête."""
        config = LLMConfig(
            base_url="http://127.0.0.1:1",
            model="llama3.2:latest",
        )
        client = OllamaClient(config)
        first = client.is_available
        second = client.is_available
        assert first == second

    def test_custom_config(self):
        """Vérifie qu'un config personnalisé est utilisé."""
        config = LLMConfig(
            base_url="http://10.0.0.1:11434",
            model="custom-model",
        )
        client = OllamaClient(config)
        assert client.config.base_url == "http://10.0.0.1:11434"
        assert client.config.model == "custom-model"


class TestOllamaClientName:
    def test_name(self):
        config = LLMConfig(base_url="http://127.0.0.1:11434")
        client = OllamaClient(config)
        assert client.name == "ollama"
