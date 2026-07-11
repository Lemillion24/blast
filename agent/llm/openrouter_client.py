from typing import Any

import httpx

from agent.llm.base import LLMClient, LLMConfig, LLMResponse


class OpenRouterClient(LLMClient):
    """Client OpenRouter — routeur unifié vers 200+ modèles open-source."""

    def __init__(self, config: LLMConfig | None = None) -> None:
        if config is None:
            config = LLMConfig(
                model="qwen/qwen-2.5-72b-instruct",
                base_url="https://openrouter.ai/api/v1",
            )
        super().__init__(config)

    @property
    def name(self) -> str:
        return "openrouter"

    @property
    def is_available(self) -> bool:
        return bool(self.config.api_key)

    async def chat(self, system_prompt: str, user_prompt: str) -> LLMResponse:
        async with httpx.AsyncClient(timeout=httpx.Timeout(self.config.timeout)) as client:
            resp = await client.post(
                f"{self.config.base_url}/chat/completions",
                headers={
                    "Authorization": f"Bearer {self.config.api_key}",
                    "Content-Type": "application/json",
                },
                json={
                    "model": self.config.model,
                    "temperature": self.config.temperature,
                    "max_tokens": self.config.max_tokens,
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_prompt},
                    ],
                },
            )
            resp.raise_for_status()
            data = resp.json()
            choice = data["choices"][0]
            return LLMResponse(
                content=choice["message"]["content"],
                model=data.get("model", self.config.model),
                usage=data.get("usage", {}),
                raw=data,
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
