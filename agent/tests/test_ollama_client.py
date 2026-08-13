from __future__ import annotations

from agent.llm.base import LLMConfig
from agent.llm.ollama_client import OllamaClient


class TestOllamaClientAvailability:
    def test_is_available_when_configured(self):
        """La disponibilité synchrone reflète la configuration, sans I/O."""
        config = LLMConfig(
            base_url="http://127.0.0.1:1",
            model="llama3.2:latest",
        )
        client = OllamaClient(config)
        assert client.is_available is True

    def test_is_unavailable_without_endpoint(self):
        config = LLMConfig(base_url="", model="llama3.2:latest")
        client = OllamaClient(config)
        assert client.is_available is False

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
