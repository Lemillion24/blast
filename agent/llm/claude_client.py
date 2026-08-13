from typing import Any

from anthropic import AsyncAnthropic
from anthropic.types import TextBlock

from agent.llm.base import LLMClient, LLMConfig, LLMResponse, build_security_prompts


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
            self._client = AsyncAnthropic(
                api_key=self.config.api_key,
                timeout=self.config.timeout,
            )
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
        content = "\n".join(block.text for block in resp.content if isinstance(block, TextBlock))
        return LLMResponse(
            content=content,
            model=self.config.model,
            usage={
                "input_tokens": resp.usage.input_tokens,
                "output_tokens": resp.usage.output_tokens,
            },
            raw=resp,
        )

    async def analyze(
        self, context: str, data: dict[str, Any], instruction: str = ""
    ) -> LLMResponse:
        system, user = build_security_prompts(context, data, instruction)
        return await self.chat(system, user)
