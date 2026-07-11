from typing import Any

import httpx
from ollama import AsyncClient

from agent.llm.base import LLMClient, LLMConfig, LLMResponse


class OllamaClient(LLMClient):
    def __init__(self, config: LLMConfig | None = None) -> None:
        if config is None:
            config = LLMConfig(
                model="llama3.2:latest",
                base_url="http://localhost:11434",
            )
        super().__init__(config)
        self._client: AsyncClient | None = None
        self._available: bool | None = None

    @property
    def name(self) -> str:
        return "ollama"

    @property
    def is_available(self) -> bool:
        if self._available is not None:
            return self._available
        try:
            resp = httpx.get(f"{self.config.base_url}/api/tags", timeout=2)
            self._available = resp.status_code == 200
        except Exception:
            self._available = False
        return self._available

    def _ensure_client(self) -> AsyncClient:
        if self._client is None:
            self._client = AsyncClient(host=self.config.base_url)
        return self._client

    async def chat(self, system_prompt: str, user_prompt: str) -> LLMResponse:
        client = self._ensure_client()
        resp = await client.chat(
            model=self.config.model,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        )
        return LLMResponse(
            content=resp["message"]["content"],
            model=self.config.model,
            usage={},
            raw=resp,
        )

    async def analyze(
        self, context: str, data: dict[str, Any], instruction: str = ""
    ) -> LLMResponse:
        system = (
            f"Tu es un expert en sécurité systèmes et détection de malwares. {context}\n"
            f"Analyse les données fournies et détecte les anomalies, comportements suspects "
            f"et menaces potentielles. Réponds en JSON structuré avec les champs : "
            f"threat_level, confidence, reasoning, suggested_action."
        )
        user = f"Instruction: {instruction}\n\nDonnées:\n{data}"
        return await self.chat(system, user)
