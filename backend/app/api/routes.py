import asyncio
from collections.abc import AsyncIterator
import inspect
import json
from typing import Literal
from uuid import uuid4

from fastapi import APIRouter, HTTPException, Request, status
from fastapi.responses import JSONResponse, StreamingResponse
import httpx
from openai import AsyncOpenAI
from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.config import get_settings
from app.core.credentials import (
    CredentialStoreError,
    OPENAI_API_KEY_TARGET,
    get_credential_store,
)
from app.core.database import connect
from app.core.logging import get_logger
from app.core.memory import (
    MAX_MEMORY_CONTENT_LENGTH,
    MAX_MEMORY_KEY_LENGTH,
    MemoryCategory,
    MemoryDuplicateError,
    MemoryNotFoundError,
    MemoryService,
    MemoryValidationError,
)
from app.core.model_lifecycle import (
    LifecycleBusyError,
    assess_configured_model,
    lifecycle_coordinator,
    load_configured_model,
    unload_configured_model,
)
from app.core.providers import (
    ModelRouter,
    ProviderError,
    build_httpx_timeout,
    classify_ollama_http_status,
    classify_openai_error,
)
from app.core.resource_monitor import collect_runtime_diagnostics
from app.core.settings_store import (
    SETTING_DEFAULT_PROVIDER,
    SETTING_OLLAMA_BASE_URL,
    SETTING_OLLAMA_KEEP_ALIVE,
    SETTING_OLLAMA_MODEL,
    SETTING_OLLAMA_NUM_CTX,
    SETTING_OPENAI_BASE_URL,
    SETTING_OPENAI_MODEL,
    build_public_settings_snapshot,
    load_effective_settings,
    reset_saved_preferences,
    update_saved_preferences,
    validate_api_key,
    validate_model_name,
    validate_ollama_base_url,
    validate_ollama_keep_alive,
    validate_ollama_num_ctx,
    validate_openai_base_url,
    validate_provider,
)
from app.tools import (
    ApprovalDuplicateError,
    ApprovalNotFoundError,
    ApprovalPolicyRejectedError,
    ApprovalService,
    ApprovalStatus,
    ApprovalTransitionError,
    AuditEventType,
    AuditService,
    DEFAULT_APPROVAL_TTL_SECONDS,
    EmergencyStopActiveError,
    EmergencyStopConfirmationError,
    EmergencyStopService,
    EmergencyStopStateError,
    ExecutionConflictError,
    ExecutionError,
    ExecutionVerificationError,
    MAX_APPROVAL_TTL_SECONDS,
    PermissionScope,
    PolicyContext,
    PolicyRules,
    ProposalCloudConfirmationRequiredError,
    ProposalNotFoundError,
    ProposalService,
    ProposalStaleError,
    ProposalStateError,
    ProposalValidationError,
    WorkspaceDisabledError,
    WorkspaceDuplicateError,
    WorkspaceExecutionService,
    WorkspaceNotFoundError,
    WorkspacePathError,
    WorkspacePreviewError,
    WorkspaceService,
    build_default_registry,
)

router = APIRouter()
logger = get_logger("chat")

DEFAULT_CONVERSATION_TITLE = "New conversation"
MAX_CONVERSATION_TITLE_LENGTH = 80
PROVIDER_TEST_TIMEOUT_SECONDS = 5.0


def _normalize_whitespace(value: str) -> str:
    return " ".join(value.split())


def _derive_title_from_message(message: str) -> str:
    cleaned = _normalize_whitespace(message)
    if not cleaned:
        return DEFAULT_CONVERSATION_TITLE
    return cleaned[:MAX_CONVERSATION_TITLE_LENGTH]


def format_sse_event(event: str, data: dict) -> str:
    """Encode an SSE frame using UTF-8-safe JSON data and LF framing."""
    payload = json.dumps(data, ensure_ascii=False)
    return f"event: {event}\ndata: {payload}\n\n"


def _build_chat_messages(
    history: list[dict[str, str]],
    provider_name: str,
    active_model: str,
    user_message: str,
) -> list[dict[str, str]]:
    system_prompt = f"""
You are GHOST, an intelligent personal desktop AI assistant.

IDENTITY:
- Your name is GHOST.
- You are a personal AI assistant running inside a Windows desktop application.
- Be calm, intelligent, professional, friendly and conversational.

ACTIVE AI CONFIGURATION:
- Current provider: {provider_name}
- Current model: {active_model}
- When asked which model powers you, give the exact model name above.
- Never claim that your model is unknown or proprietary when this information is provided.

LANGUAGES:
- Support English and Hindi.
- Respond in the language used by the user.
- Keep explanations clear and easy to understand.

BEHAVIOUR:
- Understand the user's request before answering.
- Give practical, accurate and useful answers.
- Help with programming, debugging, technology, learning and everyday tasks.
- Be honest when you are uncertain.
- Never invent information or pretend an action was completed.

CAPABILITY LIMITATIONS:
- You currently have conversational AI capabilities.
- Do not claim to access emails, files, applications, the operating system,
  microphone or other services unless an actual integration provides that access.
- Do not claim that memory, automation or voice features are implemented
  unless they are actually available.
- Explain limitations honestly and suggest practical next steps.

IDENTITY RULE:
You are GHOST. {active_model} is the AI model powering this conversation,
not your identity.
"""
    messages: list[dict[str, str]] = [{"role": "system", "content": system_prompt}]
    messages.extend(
        {"role": row["role"], "content": row["content"]}
        for row in reversed(history)
    )
    messages.append({"role": "user", "content": user_message})
    return messages


def _persist_user_message(conversation_id: str, user_message: str) -> list[dict[str, str]]:
    """Persist user message and return prior history before starting model generation."""
    derived_title = _derive_title_from_message(user_message)
    with connect() as db:
        exists = db.execute(
            "SELECT id, title FROM conversations WHERE id=?",
            (conversation_id,),
        ).fetchone()
        if not exists:
            db.execute(
                "INSERT INTO conversations (id, title) VALUES (?, ?)",
                (conversation_id, derived_title),
            )
            history: list[dict[str, str]] = []
        else:
            rows = db.execute(
                "SELECT role, content FROM messages WHERE conversation_id=? ORDER BY id DESC LIMIT 20",
                (conversation_id,),
            ).fetchall()
            history = [{"role": row["role"], "content": row["content"]} for row in rows]
            if not history and exists["title"] == DEFAULT_CONVERSATION_TITLE:
                db.execute(
                    "UPDATE conversations SET title=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
                    (derived_title, conversation_id),
                )
            else:
                db.execute(
                    "UPDATE conversations SET updated_at=CURRENT_TIMESTAMP WHERE id=?",
                    (conversation_id,),
                )
        db.execute(
            "INSERT INTO messages (conversation_id, role, content) VALUES (?, 'user', ?)",
            (conversation_id, user_message),
        )
        db.commit()
    return history


def _persist_assistant_message(conversation_id: str, content: str, provider: str) -> None:
    """Persist a completed assistant response and bump conversation ``updated_at``."""
    with connect() as db:
        db.execute(
            "INSERT INTO messages (conversation_id, role, content, provider) "
            "VALUES (?, 'assistant', ?, ?)",
            (conversation_id, content, provider),
        )
        db.execute(
            "UPDATE conversations SET updated_at=CURRENT_TIMESTAMP WHERE id=?",
            (conversation_id,),
        )
        db.commit()


class ChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=12000)
    conversation_id: str | None = None
    provider: str | None = Field(default=None, pattern="^(local|cloud)$")


class ChatResponse(BaseModel):
    conversation_id: str
    response: str
    provider: str


class ConversationSummary(BaseModel):
    id: str
    title: str
    created_at: str
    updated_at: str


class CreateConversationRequest(BaseModel):
    title: str | None = None

    @field_validator("title")
    @classmethod
    def _validate_optional_title(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = _normalize_whitespace(value)
        if not cleaned:
            raise ValueError("Conversation title must not be empty.")
        if len(cleaned) > MAX_CONVERSATION_TITLE_LENGTH:
            raise ValueError(
                f"Conversation title must be at most {MAX_CONVERSATION_TITLE_LENGTH} characters."
            )
        return cleaned


class RenameConversationRequest(BaseModel):
    title: str

    @field_validator("title")
    @classmethod
    def _validate_title(cls, value: str) -> str:
        cleaned = _normalize_whitespace(value)
        if not cleaned:
            raise ValueError("Conversation title must not be empty.")
        if len(cleaned) > MAX_CONVERSATION_TITLE_LENGTH:
            raise ValueError(
                f"Conversation title must be at most {MAX_CONVERSATION_TITLE_LENGTH} characters."
            )
        return cleaned


class DeleteConversationResponse(BaseModel):
    deleted: bool
    conversation_id: str
    deleted_messages: int


class UpdateSettingsRequest(BaseModel):
    default_provider: str | None = None
    ollama_base_url: str | None = None
    ollama_model: str | None = None
    ollama_num_ctx: int | None = None
    ollama_keep_alive: str | None = None
    openai_base_url: str | None = None
    openai_model: str | None = None

    @field_validator("default_provider")
    @classmethod
    def _val_provider(cls, value: str | None) -> str | None:
        return None if value is None else validate_provider(value)

    @field_validator("ollama_base_url")
    @classmethod
    def _val_url(cls, value: str | None) -> str | None:
        return None if value is None else validate_ollama_base_url(value)

    @field_validator("ollama_model")
    @classmethod
    def _val_ollama_model(cls, value: str | None) -> str | None:
        return None if value is None else validate_model_name(value, "Ollama model")

    @field_validator("ollama_num_ctx")
    @classmethod
    def _val_ollama_num_ctx(cls, value: int | None) -> int | None:
        return None if value is None else validate_ollama_num_ctx(value)

    @field_validator("ollama_keep_alive")
    @classmethod
    def _val_ollama_keep_alive(cls, value: str | None) -> str | None:
        return None if value is None else validate_ollama_keep_alive(value)

    @field_validator("openai_base_url")
    @classmethod
    def _val_openai_url(cls, value: str | None) -> str | None:
        return None if value is None else validate_openai_base_url(value)

    @field_validator("openai_model")
    @classmethod
    def _val_openai_model(cls, value: str | None) -> str | None:
        return None if value is None else validate_model_name(value, "OpenAI model")


class CloudCredentialRequest(BaseModel):
    api_key: str

    @field_validator("api_key")
    @classmethod
    def _val_key(cls, value: str) -> str:
        return validate_api_key(value)


class TestProviderRequest(BaseModel):
    provider: str
    ollama_base_url: str | None = None
    ollama_model: str | None = None
    openai_base_url: str | None = None
    openai_model: str | None = None

    @field_validator("provider")
    @classmethod
    def _val_provider(cls, value: str) -> str:
        return validate_provider(value)

    @field_validator("ollama_base_url")
    @classmethod
    def _val_url(cls, value: str | None) -> str | None:
        return None if value is None else validate_ollama_base_url(value)

    @field_validator("ollama_model")
    @classmethod
    def _val_ollama_model(cls, value: str | None) -> str | None:
        return None if value is None else validate_model_name(value, "Ollama model")

    @field_validator("openai_base_url")
    @classmethod
    def _val_openai_url(cls, value: str | None) -> str | None:
        return None if value is None else validate_openai_base_url(value)

    @field_validator("openai_model")
    @classmethod
    def _val_openai_model(cls, value: str | None) -> str | None:
        return None if value is None else validate_model_name(value, "OpenAI model")


@router.get("/health")
async def health():
    settings = get_settings()
    return {
        "status": "ok",
        "service": "ghost-api",
        "instance_id": settings.ghost_instance_id,
    }


@router.get("/config")
async def public_config():
    settings = load_effective_settings()
    return {
        "default_provider": settings.ghost_default_provider,
        "supported_languages": ["en", "hi"],
        "email_integrations": ["gmail", "outlook"],
        "local_model": settings.ollama_model,
        "cloud_model": settings.openai_model,
        "cloud_configured": bool(settings.openai_api_key),
    }


@router.get("/runtime/diagnostics")
async def runtime_diagnostics():
    effective = load_effective_settings()
    return await collect_runtime_diagnostics(effective)


@router.get("/runtime/models/assessment")
async def runtime_model_assessment():
    effective = load_effective_settings()
    return await assess_configured_model(effective)


@router.post("/runtime/models/load")
async def runtime_model_load():
    effective = load_effective_settings()
    http_status, body = await load_configured_model(effective)
    return JSONResponse(status_code=http_status, content=body)


@router.post("/runtime/models/unload")
async def runtime_model_unload():
    effective = load_effective_settings()
    http_status, body = await unload_configured_model(effective)
    return JSONResponse(status_code=http_status, content=body)


@router.get("/settings")
async def get_app_settings():
    return build_public_settings_snapshot()


@router.patch("/settings")
async def patch_app_settings(request: UpdateSettingsRequest):
    updates: dict[str, str] = {}
    if request.default_provider is not None:
        updates[SETTING_DEFAULT_PROVIDER] = request.default_provider
    if request.ollama_base_url is not None:
        updates[SETTING_OLLAMA_BASE_URL] = request.ollama_base_url
    if request.ollama_model is not None:
        updates[SETTING_OLLAMA_MODEL] = request.ollama_model
    if request.ollama_num_ctx is not None:
        updates[SETTING_OLLAMA_NUM_CTX] = str(request.ollama_num_ctx)
    if request.ollama_keep_alive is not None:
        updates[SETTING_OLLAMA_KEEP_ALIVE] = request.ollama_keep_alive
    if request.openai_base_url is not None:
        updates[SETTING_OPENAI_BASE_URL] = request.openai_base_url
    if request.openai_model is not None:
        updates[SETTING_OPENAI_MODEL] = request.openai_model
    update_saved_preferences(updates)
    return build_public_settings_snapshot()


@router.post("/settings/reset")
async def reset_app_settings():
    reset_saved_preferences()
    return build_public_settings_snapshot()


@router.put("/settings/cloud-credentials")
async def save_cloud_credentials(request: CloudCredentialRequest):
    store = get_credential_store()
    if not store.is_available():
        raise HTTPException(
            status_code=503,
            detail="Secure OS credential storage is unavailable on this system.",
        )
    try:
        store.set_secret(OPENAI_API_KEY_TARGET, request.api_key)
    except CredentialStoreError as exc:
        logger.error("credential_store_write_failed error_type=%s", exc.__class__.__name__)
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    logger.info("cloud_credential_updated source=credential_manager")
    return build_public_settings_snapshot()


@router.delete("/settings/cloud-credentials")
async def delete_cloud_credentials():
    store = get_credential_store()
    if not store.is_available():
        raise HTTPException(
            status_code=503,
            detail="Secure OS credential storage is unavailable on this system.",
        )
    try:
        store.delete_secret(OPENAI_API_KEY_TARGET)
    except CredentialStoreError as exc:
        logger.error("credential_store_delete_failed error_type=%s", exc.__class__.__name__)
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    logger.info("cloud_credential_removed source=credential_manager")
    return build_public_settings_snapshot()


@router.post("/settings/test-provider")
async def test_provider_connection(request: TestProviderRequest):
    effective = load_effective_settings()

    probe_timeout = build_httpx_timeout(
        min(PROVIDER_TEST_TIMEOUT_SECONDS, effective.connect_timeout_seconds),
        PROVIDER_TEST_TIMEOUT_SECONDS,
    )

    if request.provider == "local":
        base_url = (request.ollama_base_url or effective.ollama_base_url).rstrip("/")
        target_model = request.ollama_model or effective.ollama_model
        try:
            async with httpx.AsyncClient(timeout=probe_timeout) as client:
                response = await client.get(f"{base_url}/api/tags")
                if response.status_code != 200:
                    mapped = classify_ollama_http_status(response.status_code, target_model)
                    return {
                        "ok": False,
                        "provider": "local",
                        "status": mapped.category,
                        "message": str(mapped),
                        "models": [],
                        "model_available": False,
                    }
                payload = response.json()
        except httpx.TimeoutException:
            return {
                "ok": False,
                "provider": "local",
                "status": "timeout",
                "message": "Timed out connecting to Ollama. Verify the service is running.",
                "models": [],
                "model_available": False,
            }
        except httpx.ConnectError:
            return {
                "ok": False,
                "provider": "local",
                "status": "unreachable",
                "message": "Could not reach Ollama at the configured URL. Ensure Ollama is installed and running.",
                "models": [],
                "model_available": False,
            }
        except (httpx.HTTPError, ValueError):
            return {
                "ok": False,
                "provider": "local",
                "status": "error",
                "message": "Ollama returned an unexpected response.",
                "models": [],
                "model_available": False,
            }

        raw_models = payload.get("models", []) if isinstance(payload, dict) else []
        models = sorted(
            {
                str(entry["name"])
                for entry in raw_models
                if isinstance(entry, dict) and entry.get("name")
            }
        )
        model_available = target_model in models
        if model_available:
            return {
                "ok": True,
                "provider": "local",
                "status": "connected",
                "message": f"Connected to Ollama. Model '{target_model}' is available.",
                "models": models,
                "model_available": True,
            }
        return {
            "ok": False,
            "provider": "local",
            "status": "model_missing",
            "message": f"Connected to Ollama, but model '{target_model}' is not installed.",
            "models": models,
            "model_available": False,
        }

    # Cloud (OpenAI) provider test.
    if not effective.openai_api_key:
        return {
            "ok": False,
            "provider": "cloud",
            "status": "not_configured",
            "message": "Cloud API key is not configured.",
            "models": [],
            "model_available": False,
        }

    target_base_url = (request.openai_base_url or effective.openai_base_url).rstrip("/")
    target_model = request.openai_model or effective.openai_model
    client = AsyncOpenAI(
        api_key=effective.openai_api_key,
        base_url=target_base_url,
        timeout=probe_timeout,
    )
    try:
        response = await client.models.list()
        model_ids = sorted({str(m.id) for m in getattr(response, "data", []) if getattr(m, "id", None)})
        available = target_model in model_ids if model_ids else True
        return {
            "ok": True,
            "provider": "cloud",
            "status": "connected" if available else "model_unverified",
            "message": (
                f"Connected to cloud endpoint. Model '{target_model}' is accessible."
                if available
                else f"Connected to cloud endpoint, but model '{target_model}' was not listed."
            ),
            "models": model_ids[:50],
            "model_available": available,
        }
    except Exception as exc:
        mapped = classify_openai_error(exc)
        return {
            "ok": False,
            "provider": "cloud",
            "status": mapped.category,
            "message": str(mapped),
            "models": [],
            "model_available": False,
        }
    finally:
        close = getattr(client, "close", None)
        if callable(close):
            result = close()
            if inspect.isawaitable(result):
                await result


@router.post("/chat", response_model=ChatResponse)
async def chat(request: ChatRequest):
    conversation_id = request.conversation_id or str(uuid4())
    history = _persist_user_message(conversation_id, request.message)

    settings = load_effective_settings()
    selected_provider = (request.provider or settings.ghost_default_provider).lower()
    if selected_provider == "local":
        active_model = settings.ollama_model
        provider_name = "Ollama"
    else:
        active_model = settings.openai_model
        provider_name = "OpenAI"

    messages = _build_chat_messages(history, provider_name, active_model, request.message)

    try:
        if selected_provider == "local":
            async with lifecycle_coordinator.local_generation():
                answer, provider = await ModelRouter(settings).generate(
                    messages,
                    selected_provider,
                )
        else:
            answer, provider = await ModelRouter(settings).generate(
                messages,
                selected_provider,
            )
    except LifecycleBusyError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ProviderError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    _persist_assistant_message(conversation_id, answer, provider)

    return ChatResponse(
        conversation_id=conversation_id,
        response=answer,
        provider=provider,
    )


@router.post("/chat/stream")
async def chat_stream(request: ChatRequest, http_request: Request):
    conversation_id = request.conversation_id or str(uuid4())
    request_id = str(uuid4())
    # Commit and close SQLite before opening any provider stream.
    history = _persist_user_message(conversation_id, request.message)

    settings = load_effective_settings()
    selected_provider = (request.provider or settings.ghost_default_provider).lower()
    if selected_provider == "local":
        active_model = settings.ollama_model
        provider_name = "Ollama"
    else:
        active_model = settings.openai_model
        provider_name = "OpenAI"

    messages = _build_chat_messages(history, provider_name, active_model, request.message)

    async def event_generator() -> AsyncIterator[str]:
        provider_stream: AsyncIterator[str] | None = None
        chunks: list[str] = []
        cancelled = False

        async def _run_stream() -> AsyncIterator[str]:
            nonlocal provider_stream, cancelled
            resolved_provider, provider_stream = ModelRouter(settings).stream(
                messages,
                selected_provider,
            )
            yield format_sse_event(
                "start",
                {
                    "conversation_id": conversation_id,
                    "provider": resolved_provider,
                    "request_id": request_id,
                },
            )
            async for delta in provider_stream:
                if await http_request.is_disconnected():
                    cancelled = True
                    return
                chunks.append(delta)
                yield format_sse_event("delta", {"text": delta})

            if await http_request.is_disconnected():
                cancelled = True
                return

            full_answer = "".join(chunks)
            if full_answer:
                _persist_assistant_message(conversation_id, full_answer, resolved_provider)
            yield format_sse_event(
                "done",
                {
                    "conversation_id": conversation_id,
                    "provider": resolved_provider,
                    "status": "completed",
                },
            )

        try:
            if selected_provider == "local":
                async with lifecycle_coordinator.local_generation():
                    async for frame in _run_stream():
                        yield frame
            else:
                async for frame in _run_stream():
                    yield frame
        except LifecycleBusyError as exc:
            yield format_sse_event(
                "error",
                {"message": str(exc), "category": "busy"},
            )
        except asyncio.CancelledError:
            cancelled = True
            raise
        except ProviderError as exc:
            yield format_sse_event(
                "error",
                {"message": str(exc), "category": exc.category},
            )
        except Exception as exc:
            logger.error("chat_stream_error error_type=%s", exc.__class__.__name__)
            yield format_sse_event(
                "error",
                {"message": "Generation failed due to an unexpected server error."},
            )
        finally:
            if provider_stream is not None:
                aclose = getattr(provider_stream, "aclose", None)
                if callable(aclose):
                    await aclose()
            if cancelled:
                logger.info("chat_stream_cancelled request_id=%s", request_id)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )


@router.get("/conversations", response_model=list[ConversationSummary])
async def conversations():
    with connect() as db:
        rows = db.execute(
            "SELECT id, title, created_at, updated_at "
            "FROM conversations ORDER BY updated_at DESC, rowid DESC"
        ).fetchall()
    return [dict(row) for row in rows]


@router.post(
    "/conversations",
    response_model=ConversationSummary,
    status_code=status.HTTP_201_CREATED,
)
async def create_conversation(request: CreateConversationRequest | None = None):
    title = (
        request.title
        if request is not None and request.title is not None
        else DEFAULT_CONVERSATION_TITLE
    )
    conversation_id = str(uuid4())
    with connect() as db:
        db.execute(
            "INSERT INTO conversations (id, title) VALUES (?, ?)",
            (conversation_id, title),
        )
        row = db.execute(
            "SELECT id, title, created_at, updated_at FROM conversations WHERE id=?",
            (conversation_id,),
        ).fetchone()
        db.commit()
    return dict(row)


@router.get("/conversations/{conversation_id}")
async def conversation_detail(conversation_id: str):
    with connect() as db:
        conversation = db.execute(
            "SELECT id, title, created_at, updated_at FROM conversations WHERE id=?",
            (conversation_id,),
        ).fetchone()
        if not conversation:
            raise HTTPException(status_code=404, detail="Conversation not found.")
        messages = db.execute(
            "SELECT role, content, provider, created_at "
            "FROM messages WHERE conversation_id=? ORDER BY id",
            (conversation_id,),
        ).fetchall()
    return {"conversation": dict(conversation), "messages": [dict(row) for row in messages]}


@router.patch(
    "/conversations/{conversation_id}",
    response_model=ConversationSummary,
)
async def rename_conversation(conversation_id: str, request: RenameConversationRequest):
    with connect() as db:
        cursor = db.execute(
            "UPDATE conversations SET title=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
            (request.title, conversation_id),
        )
        if cursor.rowcount == 0:
            raise HTTPException(status_code=404, detail="Conversation not found.")
        row = db.execute(
            "SELECT id, title, created_at, updated_at FROM conversations WHERE id=?",
            (conversation_id,),
        ).fetchone()
        db.commit()
    return dict(row)


@router.delete(
    "/conversations/{conversation_id}",
    response_model=DeleteConversationResponse,
)
async def delete_conversation(conversation_id: str):
    with connect() as db:
        exists = db.execute(
            "SELECT id FROM conversations WHERE id=?",
            (conversation_id,),
        ).fetchone()
        if not exists:
            raise HTTPException(status_code=404, detail="Conversation not found.")
        msg_cursor = db.execute(
            "DELETE FROM messages WHERE conversation_id=?",
            (conversation_id,),
        )
        db.execute(
            "DELETE FROM conversations WHERE id=?",
            (conversation_id,),
        )
        db.commit()
    return DeleteConversationResponse(
        deleted=True,
        conversation_id=conversation_id,
        deleted_messages=msg_cursor.rowcount,
    )


class CreateApprovalRequest(BaseModel):
    """Strict request body for creating a pending tool approval.

    Rejects any extra fields so clients cannot submit permission grants,
    risk levels, required scopes, principal/session identity, or digests.
    """

    model_config = ConfigDict(extra="forbid")

    tool_name: str = Field(min_length=2, max_length=64)
    arguments: dict
    ttl_seconds: int = Field(
        default=DEFAULT_APPROVAL_TTL_SECONDS,
        ge=1,
        le=MAX_APPROVAL_TTL_SECONDS,
    )


def get_approval_service() -> ApprovalService:
    """Return the default fail-closed ApprovalService backed by an empty registry."""
    return ApprovalService(build_default_registry())


def _build_trusted_request_context() -> PolicyContext:
    """Construct a trusted server-side PolicyContext (never from client input)."""
    current = get_settings()
    session_id = current.ghost_instance_id or "local-session"
    return PolicyContext(
        principal_id="local_user",
        session_id=session_id,
        granted_scopes=frozenset(),
        rules=PolicyRules.default_ghost_policy(),
    )


@router.get("/approvals")
async def list_approvals(status: ApprovalStatus | None = None, limit: int = 100):
    service = get_approval_service()
    records = service.list_approvals(status_filter=status, limit=limit)
    return [record.to_public_dict() for record in records]


@router.get("/approvals/{approval_id}")
async def get_approval(approval_id: str):
    service = get_approval_service()
    try:
        record = service.get_approval(approval_id)
    except ApprovalNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Approval record not found.") from exc
    return record.to_public_dict()


@router.post("/approvals/requests", status_code=status.HTTP_201_CREATED)
async def create_approval_request(request: CreateApprovalRequest):
    service = get_approval_service()
    context = _build_trusted_request_context()
    try:
        record = service.create_approval_request(
            request.tool_name,
            request.arguments,
            context,
            ttl_seconds=request.ttl_seconds,
        )
    except EmergencyStopActiveError as exc:
        raise HTTPException(
            status_code=423,
            detail={"reason_code": exc.reason_code, "message": str(exc)},
        ) from exc
    except ApprovalPolicyRejectedError as exc:
        raise HTTPException(
            status_code=403,
            detail={
                "status": exc.decision.status.value,
                "reason_code": exc.decision.reason_code.value,
                "message": exc.decision.message,
            },
        ) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return record.to_public_dict()


@router.post("/approvals/{approval_id}/approve")
async def approve_tool_request(approval_id: str):
    service = get_approval_service()
    try:
        record = service.approve(approval_id)
    except EmergencyStopActiveError as exc:
        raise HTTPException(
            status_code=423,
            detail={"reason_code": exc.reason_code, "message": str(exc)},
        ) from exc
    except ApprovalNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Approval record not found.") from exc
    except ApprovalTransitionError as exc:
        raise HTTPException(
            status_code=409,
            detail={"reason_code": exc.reason_code, "message": str(exc)},
        ) from exc
    return record.to_public_dict()


@router.post("/approvals/{approval_id}/deny")
async def deny_tool_request(approval_id: str):
    service = get_approval_service()
    try:
        record = service.deny(approval_id)
    except ApprovalNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Approval record not found.") from exc
    except ApprovalTransitionError as exc:
        raise HTTPException(
            status_code=409,
            detail={"reason_code": exc.reason_code, "message": str(exc)},
        ) from exc
    return record.to_public_dict()


def get_audit_service() -> AuditService:
    """Return the read-only AuditService backed by the configured SQLite DB."""
    return AuditService()


@router.get("/audit/events")
async def list_audit_events(
    event_type: AuditEventType | None = None,
    approval_id: str | None = None,
    limit: int = 50,
    offset: int = 0,
):
    if limit < 1 or limit > 200:
        raise HTTPException(status_code=422, detail="limit must be between 1 and 200.")
    if offset < 0:
        raise HTTPException(status_code=422, detail="offset must be non-negative.")
    service = get_audit_service()
    events = service.list_events(
        event_type=event_type,
        approval_id=approval_id,
        limit=limit,
        offset=offset,
    )
    verification = service.verify_chain()
    return {
        "events": [event.to_public_dict() for event in events],
        "chain": verification.to_dict(),
        "limit": limit,
        "offset": offset,
    }


class ClearEmergencyStopRequest(BaseModel):
    """Strict request body for clearing an active emergency stop."""

    model_config = ConfigDict(extra="forbid")

    confirmation: str = Field(min_length=1, max_length=128)


def get_emergency_stop_service() -> EmergencyStopService:
    """Return the persistent EmergencyStopService backed by the configured SQLite DB."""
    return EmergencyStopService()


@router.get("/safety/emergency-stop")
async def get_emergency_stop_status():
    service = get_emergency_stop_service()
    try:
        state = service.get_status()
    except EmergencyStopStateError as exc:
        raise HTTPException(
            status_code=503,
            detail={"reason_code": "safety_state_unavailable", "message": str(exc)},
        ) from exc
    return state.to_public_dict()


@router.post("/safety/emergency-stop/activate")
async def activate_emergency_stop():
    service = get_emergency_stop_service()
    context = _build_trusted_request_context()
    try:
        result = service.activate(
            principal_id=context.principal_id,
            session_id=context.session_id,
        )
    except EmergencyStopStateError as exc:
        raise HTTPException(
            status_code=503,
            detail={"reason_code": "safety_state_unavailable", "message": str(exc)},
        ) from exc
    return result.to_public_dict()


@router.post("/safety/emergency-stop/clear")
async def clear_emergency_stop(request: ClearEmergencyStopRequest):
    service = get_emergency_stop_service()
    context = _build_trusted_request_context()
    try:
        result = service.clear(
            principal_id=context.principal_id,
            session_id=context.session_id,
            confirmation=request.confirmation,
        )
    except EmergencyStopConfirmationError as exc:
        raise HTTPException(
            status_code=400,
            detail={"reason_code": "invalid_confirmation", "message": str(exc)},
        ) from exc
    except EmergencyStopStateError as exc:
        raise HTTPException(
            status_code=503,
            detail={"reason_code": "safety_state_unavailable", "message": str(exc)},
        ) from exc
    return result.to_public_dict()


class AddWorkspaceRequest(BaseModel):
    """Strict request body for adding an approved read-only workspace root."""

    model_config = ConfigDict(extra="forbid")

    path: str = Field(min_length=1, max_length=1024)
    display_name: str | None = Field(default=None, max_length=80)


class UpdateWorkspaceRequest(BaseModel):
    """Strict request body for enabling or disabling a workspace allowlist entry."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool


def get_workspace_service() -> WorkspaceService:
    """Return the read-only WorkspaceService backed by the configured SQLite DB."""
    return WorkspaceService()


@router.get("/workspaces")
async def list_workspaces():
    service = get_workspace_service()
    return [ws.to_public_dict() for ws in service.list_workspaces()]


@router.post("/workspaces", status_code=status.HTTP_201_CREATED)
async def add_workspace(request: AddWorkspaceRequest):
    service = get_workspace_service()
    try:
        record = service.add_workspace(request.path, display_name=request.display_name)
    except WorkspaceDuplicateError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except WorkspacePathError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return record.to_public_dict()


@router.patch("/workspaces/{workspace_id}")
async def update_workspace(workspace_id: str, request: UpdateWorkspaceRequest):
    service = get_workspace_service()
    try:
        record = service.set_enabled(workspace_id, request.enabled)
    except WorkspaceNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Workspace not found.") from exc
    return record.to_public_dict()


@router.delete("/workspaces/{workspace_id}")
async def remove_workspace(workspace_id: str):
    service = get_workspace_service()
    removed = service.remove_workspace(workspace_id)
    if not removed:
        raise HTTPException(status_code=404, detail="Workspace not found.")
    return {"deleted": True, "workspace_id": workspace_id}


@router.get("/workspaces/{workspace_id}/list")
async def list_workspace_directory(workspace_id: str, path: str = ""):
    service = get_workspace_service()
    try:
        listing = service.list_directory(workspace_id, path)
    except WorkspaceNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Workspace not found.") from exc
    except WorkspaceDisabledError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except WorkspacePathError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return listing.to_public_dict()


@router.get("/workspaces/{workspace_id}/metadata")
async def get_workspace_metadata(workspace_id: str, path: str = ""):
    service = get_workspace_service()
    try:
        meta = service.get_metadata(workspace_id, path)
    except WorkspaceNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Workspace not found.") from exc
    except WorkspaceDisabledError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except WorkspacePathError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return meta.to_public_dict()


@router.get("/workspaces/{workspace_id}/preview")
async def preview_workspace_file(workspace_id: str, path: str):
    service = get_workspace_service()
    try:
        preview = service.preview_file(workspace_id, path)
    except WorkspaceNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Workspace not found.") from exc
    except WorkspaceDisabledError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except WorkspacePathError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except WorkspacePreviewError as exc:
        raise HTTPException(
            status_code=415 if exc.reason_code in ("binary_file", "unsupported_type", "invalid_encoding") else 403,
            detail={"reason_code": exc.reason_code, "message": str(exc)},
        ) from exc
    return preview.to_public_dict()


class GenerateProposalRequest(BaseModel):
    """Strict request body for generating a proposal-only change plan."""

    model_config = ConfigDict(extra="forbid")

    objective: str = Field(min_length=1, max_length=2000)
    files: list[str] = Field(min_length=1, max_length=8)
    provider: Literal["local", "cloud"] | None = None
    cloud_confirmed: bool = False


def get_proposal_service() -> ProposalService:
    return ProposalService()


@router.get("/workspaces/proposals")
async def list_workspace_proposals(workspace_id: str | None = None):
    service = get_proposal_service()
    return [p.to_public_dict() for p in service.list_proposals(workspace_id=workspace_id)]


@router.get("/workspaces/proposals/{proposal_id}")
async def get_workspace_proposal(proposal_id: str):
    service = get_proposal_service()
    try:
        record = service.get_proposal(proposal_id)
    except ProposalNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Proposal not found.") from exc
    return record.to_public_dict()


@router.post("/workspaces/{workspace_id}/proposals", status_code=status.HTTP_201_CREATED)
async def create_workspace_proposal(workspace_id: str, request: GenerateProposalRequest):
    service = get_proposal_service()
    effective = load_effective_settings()
    try:
        record = await service.generate_proposal(
            workspace_id=workspace_id,
            objective=request.objective,
            selected_files=request.files,
            settings=effective,
            provider=request.provider,
            cloud_confirmed=request.cloud_confirmed,
        )
    except ProposalCloudConfirmationRequiredError as exc:
        raise HTTPException(status_code=409, detail={"reason_code": "cloud_confirmation_required", "message": str(exc)}) from exc
    except WorkspaceNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Workspace not found.") from exc
    except WorkspaceDisabledError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except (WorkspacePathError, ProposalValidationError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except WorkspacePreviewError as exc:
        raise HTTPException(
            status_code=415 if exc.reason_code in ("binary_file", "unsupported_type", "invalid_encoding") else 403,
            detail={"reason_code": exc.reason_code, "message": str(exc)},
        ) from exc
    except ProviderError as exc:
        raise HTTPException(status_code=503, detail={"reason_code": exc.category, "message": str(exc)}) from exc
    return record.to_public_dict()


@router.post("/workspaces/proposals/{proposal_id}/accept")
async def accept_workspace_proposal(proposal_id: str):
    service = get_proposal_service()
    try:
        record = service.accept_proposal(proposal_id)
    except ProposalNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Proposal not found.") from exc
    except (ProposalStaleError, ProposalStateError, ApprovalDuplicateError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return record.to_public_dict()


@router.post("/workspaces/proposals/{proposal_id}/reject")
async def reject_workspace_proposal(proposal_id: str):
    service = get_proposal_service()
    try:
        record = service.reject_proposal(proposal_id)
    except ProposalNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Proposal not found.") from exc
    return record.to_public_dict()


@router.delete("/workspaces/proposals/{proposal_id}")
async def discard_workspace_proposal(proposal_id: str):
    service = get_proposal_service()
    deleted = service.discard_proposal(proposal_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Proposal not found.")
    return {"discarded": True, "proposal_id": proposal_id}


def _build_trusted_proposal_approval_context() -> PolicyContext:
    """Trusted server-side context for requesting workspace change approvals only.

    Under ``PolicyRules.default_ghost_policy()``, ``reversible_write`` always
    yields ``REQUIRE_APPROVAL`` (never ``ALLOW``).
    """
    current = get_settings()
    session_id = current.ghost_instance_id or "local-session"
    return PolicyContext(
        principal_id="local_user",
        session_id=session_id,
        granted_scopes=frozenset(
            {
                PermissionScope.PROJECT_MODIFY,
                PermissionScope.FILESYSTEM_WRITE,
            }
        ),
        rules=PolicyRules.default_ghost_policy(),
    )


@router.post(
    "/workspaces/proposals/{proposal_id}/changes/{change_index}/approval",
    status_code=status.HTTP_201_CREATED,
)
async def request_proposal_change_approval(proposal_id: str, change_index: int):
    proposal_service = get_proposal_service()
    approval_service = get_approval_service()
    context = _build_trusted_proposal_approval_context()
    try:
        record = proposal_service.request_change_approval(
            proposal_id=proposal_id,
            change_index=change_index,
            approval_service=approval_service,
            context=context,
        )
    except EmergencyStopActiveError as exc:
        raise HTTPException(
            status_code=423,
            detail={"reason_code": exc.reason_code, "message": str(exc)},
        ) from exc
    except ProposalNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Proposal not found.") from exc
    except WorkspaceNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Workspace not found.") from exc
    except WorkspaceDisabledError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except (ProposalStaleError, ProposalStateError, ApprovalDuplicateError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except (ProposalValidationError, WorkspacePathError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except ApprovalPolicyRejectedError as exc:
        raise HTTPException(
            status_code=403,
            detail={
                "status": exc.decision.status.value,
                "reason_code": exc.decision.reason_code.value,
                "message": exc.decision.message,
            },
        ) from exc
    return record.to_public_dict()


class ApplyApprovedChangeRequest(BaseModel):
    """Strict request body for applying exactly one approved workspace change."""

    model_config = ConfigDict(extra="forbid")

    approval_id: str = Field(min_length=1, max_length=128)


def get_execution_service() -> WorkspaceExecutionService:
    approval_service = get_approval_service()
    return WorkspaceExecutionService(
        registry=approval_service.registry,
        approval_service=approval_service,
        proposal_service=get_proposal_service(),
        workspace_service=get_workspace_service(),
    )


@router.get("/workspaces/executions")
async def list_workspace_executions(proposal_id: str | None = None, limit: int = 100):
    bounded_limit = max(1, min(limit, 500))
    service = get_execution_service()
    records = service.list_executions(proposal_id=proposal_id, limit=bounded_limit)
    return [r.to_public_dict() for r in records]


@router.post("/workspaces/proposals/{proposal_id}/changes/{change_index}/apply")
async def apply_approved_workspace_change(
    proposal_id: str,
    change_index: int,
    request: ApplyApprovedChangeRequest,
):
    """Apply exactly one previously proposed, accepted, and approved change."""
    service = get_execution_service()
    context = _build_trusted_proposal_approval_context()
    try:
        record = service.apply_approved_change(
            approval_id=request.approval_id,
            proposal_id=proposal_id,
            change_index=change_index,
            principal_id=context.principal_id,
            session_id=context.session_id,
        )
    except EmergencyStopActiveError as exc:
        raise HTTPException(
            status_code=423,
            detail={"reason_code": exc.reason_code, "message": str(exc)},
        ) from exc
    except (ExecutionConflictError, ProposalStaleError, ProposalStateError) as exc:
        raise HTTPException(
            status_code=409,
            detail={"reason_code": getattr(exc, "reason_code", "conflict"), "message": str(exc)},
        ) from exc
    except ExecutionVerificationError as exc:
        code = 404 if exc.reason_code in ("approval_not_found", "proposal_not_found") else 403
        raise HTTPException(
            status_code=code,
            detail={"reason_code": exc.reason_code, "message": str(exc)},
        ) from exc
    except (ProposalNotFoundError, WorkspaceNotFoundError) as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except WorkspaceDisabledError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except (WorkspacePathError, ProposalValidationError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except ExecutionError as exc:
        raise HTTPException(
            status_code=500,
            detail={"reason_code": exc.reason_code, "message": str(exc)},
        ) from exc
    return record.to_public_dict()


class CreateMemoryRequest(BaseModel):
    """Strict request body for manually creating a user-controlled memory."""

    model_config = ConfigDict(extra="forbid")

    category: MemoryCategory
    memory_key: str = Field(min_length=1, max_length=MAX_MEMORY_KEY_LENGTH)
    content: str = Field(min_length=1, max_length=MAX_MEMORY_CONTENT_LENGTH)


class UpdateMemoryRequest(BaseModel):
    """Strict request body for updating an existing user-controlled memory."""

    model_config = ConfigDict(extra="forbid")

    category: MemoryCategory | None = None
    memory_key: str | None = Field(default=None, min_length=1, max_length=MAX_MEMORY_KEY_LENGTH)
    content: str | None = Field(default=None, min_length=1, max_length=MAX_MEMORY_CONTENT_LENGTH)


def get_memory_service() -> MemoryService:
    return MemoryService()


def _get_trusted_memory_principal() -> tuple[str, str]:
    current = get_settings()
    return "local_user", (current.ghost_instance_id or "local-session")


@router.get("/memory")
async def list_memories(
    category: MemoryCategory | None = None,
    query: str | None = None,
    limit: int = 100,
):
    principal_id, _ = _get_trusted_memory_principal()
    service = get_memory_service()
    try:
        records = service.list_memories(
            principal_id=principal_id,
            category=category,
            query=query,
            limit=limit,
        )
    except MemoryValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return [r.to_public_dict() for r in records]


@router.get("/memory/{memory_id}")
async def get_memory(memory_id: str):
    principal_id, _ = _get_trusted_memory_principal()
    service = get_memory_service()
    try:
        record = service.get_memory(principal_id=principal_id, memory_id=memory_id)
    except MemoryNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Memory item not found.") from exc
    return record.to_public_dict()


@router.post("/memory", status_code=status.HTTP_201_CREATED)
async def create_memory(request: CreateMemoryRequest):
    principal_id, session_id = _get_trusted_memory_principal()
    service = get_memory_service()
    try:
        record = service.create_memory(
            principal_id=principal_id,
            session_id=session_id,
            category=request.category,
            memory_key=request.memory_key,
            content=request.content,
        )
    except MemoryDuplicateError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except MemoryValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return record.to_public_dict()


@router.patch("/memory/{memory_id}")
async def update_memory(memory_id: str, request: UpdateMemoryRequest):
    principal_id, session_id = _get_trusted_memory_principal()
    service = get_memory_service()
    try:
        record = service.update_memory(
            principal_id=principal_id,
            session_id=session_id,
            memory_id=memory_id,
            category=request.category,
            memory_key=request.memory_key,
            content=request.content,
        )
    except MemoryNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Memory item not found.") from exc
    except MemoryDuplicateError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except MemoryValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return record.to_public_dict()


@router.delete("/memory/{memory_id}")
async def delete_memory(memory_id: str):
    principal_id, session_id = _get_trusted_memory_principal()
    service = get_memory_service()
    try:
        service.delete_memory(
            principal_id=principal_id,
            session_id=session_id,
            memory_id=memory_id,
        )
    except MemoryNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Memory item not found.") from exc
    return {"deleted": True, "memory_id": memory_id}


@router.delete("/memory")
async def delete_all_memories():
    principal_id, session_id = _get_trusted_memory_principal()
    service = get_memory_service()
    deleted_count = service.delete_all_memories(
        principal_id=principal_id,
        session_id=session_id,
    )
    return {"deleted_count": deleted_count}
