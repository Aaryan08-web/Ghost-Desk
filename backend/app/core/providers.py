from abc import ABC, abstractmethod
import asyncio
from collections.abc import AsyncIterator
import inspect
import json

import httpx
import openai
from openai import AsyncOpenAI

from app.core.config import Settings


class ProviderError(RuntimeError):
    """Sanitized provider error carrying a safe category for UI diagnostics."""

    def __init__(
        self,
        message: str,
        *,
        category: str = "provider_error",
        status_code: int | None = None,
    ) -> None:
        super().__init__(message)
        self.category = category
        self.status_code = status_code


def build_httpx_timeout(connect_timeout_s: float, read_timeout_s: float) -> httpx.Timeout:
    """Separate connection-establishment timeout from model-generation read timeout."""
    return httpx.Timeout(
        connect=connect_timeout_s,
        read=read_timeout_s,
        write=connect_timeout_s,
        pool=connect_timeout_s,
    )


async def _close_async_resource(resource: object | None) -> None:
    """Safely close a sync or async client/stream resource if it defines ``close()``."""
    if resource is None:
        return
    close = getattr(resource, "close", None)
    if callable(close):
        result = close()
        if inspect.isawaitable(result):
            await result


def classify_openai_error(exc: Exception) -> ProviderError:
    """Map installed OpenAI SDK exceptions to safe, actionable ``ProviderError`` values."""
    if isinstance(exc, openai.AuthenticationError):
        return ProviderError(
            "Cloud API key was rejected. Update or remove it in Settings.",
            category="invalid_key",
            status_code=401,
        )
    if isinstance(exc, openai.PermissionDeniedError):
        return ProviderError(
            "Cloud API key lacks permission for this endpoint or model.",
            category="permission_denied",
            status_code=403,
        )
    if isinstance(exc, openai.NotFoundError):
        return ProviderError(
            "Requested cloud model or endpoint was not found.",
            category="model_not_found",
            status_code=404,
        )
    if isinstance(exc, openai.RateLimitError):
        return ProviderError(
            "Cloud provider rate limit reached. Wait briefly and try again.",
            category="rate_limited",
            status_code=429,
        )
    if isinstance(exc, openai.APITimeoutError):
        return ProviderError(
            "Timed out waiting for the cloud model response.",
            category="timeout",
        )
    if isinstance(exc, openai.APIConnectionError):
        return ProviderError(
            "Could not reach the configured cloud API endpoint.",
            category="connection_error",
        )
    if isinstance(exc, openai.InternalServerError):
        return ProviderError(
            "Cloud provider returned a server error. Try again shortly.",
            category="server_error",
            status_code=getattr(exc, "status_code", 500),
        )
    if isinstance(exc, openai.BadRequestError):
        return ProviderError(
            "Cloud provider rejected the request parameters.",
            category="bad_request",
            status_code=400,
        )
    if isinstance(exc, openai.APIStatusError):
        code = getattr(exc, "status_code", None)
        return ProviderError(
            f"Cloud provider returned HTTP {code}.",
            category="http_error",
            status_code=code,
        )
    return ProviderError(
        f"Cloud model request failed: {exc.__class__.__name__}",
        category="cloud_error",
    )


def classify_ollama_http_status(status_code: int, model: str) -> ProviderError:
    """Map non-2xx Ollama HTTP status codes to safe, actionable errors."""
    if status_code == 400:
        return ProviderError(
            "Local model endpoint rejected the request parameters.",
            category="bad_request",
            status_code=400,
        )
    if status_code in (401, 403):
        return ProviderError(
            "Local model endpoint denied access (authentication required).",
            category="authentication_error",
            status_code=status_code,
        )
    if status_code == 404:
        return ProviderError(
            f"Local model '{model}' is not installed or Ollama endpoint was not found.",
            category="model_not_found",
            status_code=404,
        )
    if status_code == 429:
        return ProviderError(
            "Local model endpoint rate limit reached. Try again shortly.",
            category="rate_limited",
            status_code=429,
        )
    if status_code >= 500:
        return ProviderError(
            f"Ollama returned a server error (HTTP {status_code}).",
            category="server_error",
            status_code=status_code,
        )
    return ProviderError(
        f"Ollama returned an unexpected HTTP status ({status_code}).",
        category="http_error",
        status_code=status_code,
    )


def classify_ollama_exception(exc: Exception, model: str) -> ProviderError:
    if isinstance(exc, ProviderError):
        return exc
    if isinstance(exc, httpx.ConnectTimeout):
        return ProviderError(
            "Timed out connecting to Ollama. Ensure Ollama is running.",
            category="connect_timeout",
        )
    if isinstance(exc, httpx.TimeoutException):
        return ProviderError(
            "Timed out waiting for a response from Ollama.",
            category="timeout",
        )
    if isinstance(exc, httpx.ConnectError):
        return ProviderError(
            f"Could not reach Ollama. Check it is running and model '{model}' is installed.",
            category="unreachable",
        )
    if isinstance(exc, httpx.HTTPStatusError):
        return classify_ollama_http_status(exc.response.status_code, model)
    if isinstance(exc, ValueError):
        return ProviderError(
            "Local model returned malformed JSON data.",
            category="malformed_response",
        )
    return ProviderError(
        f"Local model unavailable. Check Ollama is running and model '{model}' is installed.",
        category="local_error",
    )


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
            raise ProviderError(
                "Cloud provider is not configured: OPENAI_API_KEY is missing.",
                category="not_configured",
            )
        self.base_url = settings.openai_base_url.rstrip("/")
        self.timeout = build_httpx_timeout(
            settings.connect_timeout_seconds,
            settings.request_timeout_seconds,
        )
        self.client = AsyncOpenAI(
            api_key=settings.openai_api_key,
            base_url=self.base_url,
            timeout=self.timeout,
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
            choices = getattr(response, "choices", None)
            if not choices:
                raise ProviderError(
                    "Cloud provider returned an empty or malformed response.",
                    category="malformed_response",
                )
            message = getattr(choices[0], "message", None)
            content = getattr(message, "content", None)
            return content if isinstance(content, str) else ""
        except asyncio.CancelledError:
            raise
        except ProviderError:
            raise
        except Exception as exc:
            raise classify_openai_error(exc) from exc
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
            raise classify_openai_error(exc) from exc
        finally:
            if response_stream is not None and not stream_closed:
                stream_closed = True
                await _close_async_resource(response_stream)
            await self.aclose()


class OllamaProvider(ModelProvider):
    def __init__(self, settings: Settings):
        self.base_url = settings.ollama_base_url.rstrip("/")
        self.model = settings.ollama_model
        self.num_ctx = settings.ollama_num_ctx
        self.keep_alive = settings.ollama_keep_alive
        self.timeout = build_httpx_timeout(
            settings.connect_timeout_seconds,
            settings.request_timeout_seconds,
        )

    def _build_chat_payload(
        self,
        messages: list[dict[str, str]],
        *,
        stream: bool,
    ) -> dict[str, object]:
        return {
            "model": self.model,
            "messages": messages,
            "stream": stream,
            "options": {"num_ctx": self.num_ctx},
            "keep_alive": self.keep_alive,
        }

    async def generate(self, messages: list[dict[str, str]]) -> str:
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                response = await client.post(
                    f"{self.base_url}/api/chat",
                    json=self._build_chat_payload(messages, stream=False),
                )
                response.raise_for_status()
                payload = response.json()
                if not isinstance(payload, dict):
                    raise ProviderError(
                        "Local model returned an unexpected response structure.",
                        category="malformed_response",
                    )
                if payload.get("error"):
                    raise ProviderError(
                        "Local model reported an error during generation.",
                        category="provider_error",
                    )
                message = payload.get("message")
                if not isinstance(message, dict):
                    raise ProviderError(
                        "Local model response is missing message content.",
                        category="malformed_response",
                    )
                content = message.get("content")
                if not isinstance(content, str):
                    raise ProviderError(
                        "Local model response is missing valid text content.",
                        category="malformed_response",
                    )
                return content
        except asyncio.CancelledError:
            raise
        except (ProviderError, httpx.HTTPError, ValueError) as exc:
            raise classify_ollama_exception(exc, self.model) from exc

    async def stream(self, messages: list[dict[str, str]]) -> AsyncIterator[str]:
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                async with client.stream(
                    "POST",
                    f"{self.base_url}/api/chat",
                    json=self._build_chat_payload(messages, stream=True),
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
                                "Local model returned malformed streaming data.",
                                category="malformed_response",
                            ) from exc
                        if not isinstance(payload, dict):
                            raise ProviderError(
                                "Local model returned malformed streaming data.",
                                category="malformed_response",
                            )
                        if payload.get("error"):
                            raise ProviderError(
                                "Local model reported an error during generation.",
                                category="provider_error",
                            )
                        is_done = payload.get("done") is True
                        if "message" not in payload:
                            if is_done:
                                break
                            raise ProviderError(
                                "Local model returned an unexpected streaming payload.",
                                category="malformed_response",
                            )
                        message = payload.get("message")
                        if not isinstance(message, dict):
                            raise ProviderError(
                                "Local model returned an invalid message structure.",
                                category="malformed_response",
                            )
                        content = message.get("content")
                        if not isinstance(content, str):
                            raise ProviderError(
                                "Local model returned invalid message content.",
                                category="malformed_response",
                            )
                        if content:
                            yield content
                        if is_done:
                            break
        except asyncio.CancelledError:
            raise
        except (ProviderError, httpx.HTTPError, ValueError) as exc:
            raise classify_ollama_exception(exc, self.model) from exc


class ModelRouter:
    """Explicit provider router. Never silently falls back between local and cloud."""

    def __init__(self, settings: Settings):
        self.settings = settings

    def resolve(self, provider: str | None = None) -> tuple[str, ModelProvider]:
        selected = (provider or self.settings.ghost_default_provider).lower()
        if selected == "local":
            return "local", OllamaProvider(self.settings)
        if selected == "cloud":
            return "cloud", OpenAIProvider(self.settings)
        raise ProviderError(
            "Provider must be either 'local' or 'cloud'.",
            category="invalid_provider",
        )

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
