from abc import ABC, abstractmethod
import httpx
from openai import AsyncOpenAI
from app.core.config import Settings

class ProviderError(RuntimeError):
    pass

class ModelProvider(ABC):
    @abstractmethod
    async def generate(self, messages: list[dict[str, str]]) -> str:
        raise NotImplementedError

class OpenAIProvider(ModelProvider):
    def __init__(self, settings: Settings):
        if not settings.openai_api_key:
            raise ProviderError("Cloud provider is not configured: OPENAI_API_KEY is missing.")
        self.client = AsyncOpenAI(api_key=settings.openai_api_key, timeout=settings.request_timeout_seconds)
        self.model = settings.openai_model

    async def generate(self, messages: list[dict[str, str]]) -> str:
        try:
            response = await self.client.chat.completions.create(model=self.model, messages=messages)
            return response.choices[0].message.content or ""
        except Exception as exc:
            raise ProviderError(f"Cloud model request failed: {exc.__class__.__name__}") from exc

class OllamaProvider(ModelProvider):
    def __init__(self, settings: Settings):
        self.base_url = settings.ollama_base_url.rstrip("/")
        self.model = settings.ollama_model
        self.timeout = settings.request_timeout_seconds

    async def generate(self, messages: list[dict[str, str]]) -> str:
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                response = await client.post(
                    f"{self.base_url}/api/chat",
                    json={"model": self.model, "messages": messages, "stream": False},
                )
                response.raise_for_status()
                payload = response.json()
                return payload.get("message", {}).get("content", "")
        except (httpx.HTTPError, ValueError) as exc:
            raise ProviderError(
                f"Local model unavailable. Check Ollama is running and model '{self.model}' is installed."
            ) from exc

class ModelRouter:
    def __init__(self, settings: Settings):
        self.settings = settings

    async def generate(self, messages: list[dict[str, str]], provider: str | None = None) -> tuple[str, str]:
        selected = (provider or self.settings.ghost_default_provider).lower()
        if selected == "local":
            return await OllamaProvider(self.settings).generate(messages), "local"
        if selected == "cloud":
            return await OpenAIProvider(self.settings).generate(messages), "cloud"
        raise ProviderError("Provider must be either 'local' or 'cloud'.")
