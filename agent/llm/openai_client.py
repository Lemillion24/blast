from typing import Any

from openai import AsyncOpenAI

from agent.llm.base import LLMClient, LLMConfig, LLMResponse, build_security_prompts


class OpenAIClient(LLMClient):
    def __init__(self, config: LLMConfig | None = None) -> None:
        if config is None:
            config = LLMConfig(model="gpt-4o")
        super().__init__(config)
        self._client: AsyncOpenAI | None = None

    @property
    def name(self) -> str:
        return "openai"

    @property
    def is_available(self) -> bool:
        return bool(self.config.api_key)

    def _ensure_client(self) -> AsyncOpenAI:
        if self._client is None:
            self._client = AsyncOpenAI(
                api_key=self.config.api_key,
                base_url=self.config.base_url or None,
                timeout=self.config.timeout,
            )
        return self._client

    async def chat(self, system_prompt: str, user_prompt: str) -> LLMResponse:
        client = self._ensure_client()
        if self.config.json_mode:
            resp = await client.chat.completions.create(
                model=self.config.model,
                temperature=self.config.temperature,
                max_tokens=self.config.max_tokens,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                response_format={"type": "json_object"},  # type: ignore[arg-type]
            )
        else:
            resp = await client.chat.completions.create(
                model=self.config.model,
                temperature=self.config.temperature,
                max_tokens=self.config.max_tokens,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            )
        choice = resp.choices[0]
        return LLMResponse(
            content=choice.message.content or "",
            model=self.config.model,
            usage=dict(resp.usage) if resp.usage else {},
            raw=resp,
        )

    async def analyze(
        self, context: str, data: dict[str, Any], instruction: str = ""
    ) -> LLMResponse:
        system, user = build_security_prompts(context, data, instruction)
        return await self.chat(system, user)
