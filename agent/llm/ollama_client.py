from typing import Any

from ollama import AsyncClient

from agent.llm.base import LLMClient, LLMConfig, LLMResponse, build_security_prompts


class OllamaClient(LLMClient):
    def __init__(self, config: LLMConfig | None = None) -> None:
        if config is None:
            config = LLMConfig(
                model="llama3.2:latest",
                base_url="http://localhost:11434",
            )
        super().__init__(config)
        self._client: AsyncClient | None = None

    @property
    def name(self) -> str:
        return "ollama"

    @property
    def is_available(self) -> bool:
        # Une propriété synchrone ne doit jamais effectuer d'I/O dans la boucle
        # FastAPI. La joignabilité réelle est vérifiée lors de l'appel async.
        return bool(self.config.base_url and self.config.model)

    def _ensure_client(self) -> AsyncClient:
        if self._client is None:
            self._client = AsyncClient(
                host=self.config.base_url,
                timeout=self.config.timeout,
            )
        return self._client

    async def chat(self, system_prompt: str, user_prompt: str) -> LLMResponse:
        client = self._ensure_client()
        format_arg: str | None = "json" if self.config.json_mode else None
        resp = await client.chat(
            model=self.config.model,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            format=format_arg,  # type: ignore[arg-type]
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
        system, user = build_security_prompts(context, data, instruction)
        return await self.chat(system, user)
