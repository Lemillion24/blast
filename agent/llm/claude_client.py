from typing import Any

from anthropic import AsyncAnthropic

from agent.llm.base import LLMClient, LLMConfig, LLMResponse


class ClaudeClient(LLMClient):
    def __init__(self, config: LLMConfig | None = None) -> None:
        if config is None:
            config = LLMConfig(model="claude-sonnet-4-20250514")
        super().__init__(config)
        self._client: AsyncAnthropic | None = None

    @property
    def name(self) -> str:
        return "claude"

    @property
    def is_available(self) -> bool:
        return bool(self.config.api_key)

    def _ensure_client(self) -> AsyncAnthropic:
        if self._client is None:
            self._client = AsyncAnthropic(api_key=self.config.api_key)
        return self._client

    async def chat(self, system_prompt: str, user_prompt: str) -> LLMResponse:
        client = self._ensure_client()
        resp = await client.messages.create(
            model=self.config.model,
            temperature=self.config.temperature,
            max_tokens=self.config.max_tokens,
            system=system_prompt,
            messages=[{"role": "user", "content": user_prompt}],
        )
        return LLMResponse(
            content=resp.content[0].text if resp.content else "",
            model=self.config.model,
            usage={"input_tokens": resp.usage.input_tokens, "output_tokens": resp.usage.output_tokens},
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
