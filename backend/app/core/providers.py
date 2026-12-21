from abc import ABC, abstractmethod
import asyncio
from collections.abc import AsyncIterator
import inspect
import json

import httpx
from openai import AsyncOpenAI

from app.core.config import Settings


class ProviderError(RuntimeError):
    pass


async def _close_async_resource(resource: object | None) -> None:
    """Safely close a sync or async client/stream resource if it defines ``close()``."""
    if resource is None:
        return
    close = getattr(resource, "close", None)
    if callable(close):
        result = close()
        if inspect.isawaitable(result):
            await result


class ModelProvider(ABC):
    @abstractmethod
    async def generate(self, messages: list[dict[str, str]]) -> str:
        raise NotImplementedError

    @abstractmethod
    def stream(self, messages: list[dict[str, str]]) -> AsyncIterator[str]:
        raise NotImplementedError


class OpenAIProvider(ModelProvider):
    def __init__(self, settings: Settings):
        if not settings.openai_api_key:
            raise ProviderError("Cloud provider is not configured: OPENAI_API_KEY is missing.")
        self.client = AsyncOpenAI(
            api_key=settings.openai_api_key,
            timeout=settings.request_timeout_seconds,
        )
        self.model = settings.openai_model
        self._client_closed = False

    async def aclose(self) -> None:
        if self._client_closed:
            return
        self._client_closed = True
        await _close_async_resource(self.client)

    async def generate(self, messages: list[dict[str, str]]) -> str:
        try:
            response = await self.client.chat.completions.create(
                model=self.model,
                messages=messages,
            )
            return response.choices[0].message.content or ""
        except asyncio.CancelledError:
            raise
        except ProviderError:
            raise
        except Exception as exc:
            raise ProviderError(f"Cloud model request failed: {exc.__class__.__name__}") from exc
        finally:
            await self.aclose()

    async def stream(self, messages: list[dict[str, str]]) -> AsyncIterator[str]:
        response_stream = None
        stream_closed = False
        try:
            response_stream = await self.client.chat.completions.create(
                model=self.model,
                messages=messages,
                stream=True,
            )
            async for chunk in response_stream:
                choices = getattr(chunk, "choices", None) or []
                for choice in choices:
                    delta = getattr(choice, "delta", None)
                    content = getattr(delta, "content", None)
                    if isinstance(content, str) and content:
                        yield content
        except asyncio.CancelledError:
            raise
        except ProviderError:
            raise
        except Exception as exc:
            raise ProviderError(f"Cloud model request failed: {exc.__class__.__name__}") from exc
        finally:
            if response_stream is not None and not stream_closed:
                stream_closed = True
                await _close_async_resource(response_stream)
            await self.aclose()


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
        except asyncio.CancelledError:
            raise
        except (httpx.HTTPError, ValueError) as exc:
            raise ProviderError(
                f"Local model unavailable. Check Ollama is running and model '{self.model}' is installed."
            ) from exc

    async def stream(self, messages: list[dict[str, str]]) -> AsyncIterator[str]:
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                async with client.stream(
                    "POST",
                    f"{self.base_url}/api/chat",
                    json={"model": self.model, "messages": messages, "stream": True},
                ) as response:
                    response.raise_for_status()
                    async for line in response.aiter_lines():
                        stripped = line.strip()
                        if not stripped:
                            continue
                        try:
                            payload = json.loads(stripped)
                        except ValueError as exc:
                            raise ProviderError(
                                "Local model returned malformed streaming data."
                            ) from exc
                        if not isinstance(payload, dict):
                            raise ProviderError(
                                "Local model returned malformed streaming data."
                            )
                        if payload.get("error"):
                            raise ProviderError(
                                "Local model reported an error during generation."
                            )
                        message = payload.get("message")
                        if isinstance(message, dict):
                            content = message.get("content")
                            if isinstance(content, str) and content:
                                yield content
                        if payload.get("done") is True:
                            break
        except asyncio.CancelledError:
            raise
        except ProviderError:
            raise
        except (httpx.HTTPError, ValueError) as exc:
            raise ProviderError(
                f"Local model unavailable. Check Ollama is running and model '{self.model}' is installed."
            ) from exc


class ModelRouter:
    def __init__(self, settings: Settings):
        self.settings = settings

    def resolve(self, provider: str | None = None) -> tuple[str, ModelProvider]:
        selected = (provider or self.settings.ghost_default_provider).lower()
        if selected == "local":
            return "local", OllamaProvider(self.settings)
        if selected == "cloud":
            return "cloud", OpenAIProvider(self.settings)
        raise ProviderError("Provider must be either 'local' or 'cloud'.")

    async def generate(
        self,
        messages: list[dict[str, str]],
        provider: str | None = None,
    ) -> tuple[str, str]:
        selected, instance = self.resolve(provider)
        return await instance.generate(messages), selected

    def stream(
        self,
        messages: list[dict[str, str]],
        provider: str | None = None,
    ) -> tuple[str, AsyncIterator[str]]:
        selected, instance = self.resolve(provider)
        return selected, instance.stream(messages)
