import asyncio
from collections.abc import AsyncIterator
import json
from uuid import uuid4

from fastapi import APIRouter, HTTPException, Request, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field, field_validator

from app.core.config import get_settings
from app.core.database import connect
from app.core.logging import get_logger
from app.core.providers import ModelRouter, ProviderError

router = APIRouter()
logger = get_logger("chat")

DEFAULT_CONVERSATION_TITLE = "New conversation"
MAX_CONVERSATION_TITLE_LENGTH = 80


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
    settings = get_settings()
    return {
        "default_provider": settings.ghost_default_provider,
        "supported_languages": ["en", "hi"],
        "email_integrations": ["gmail", "outlook"],
        "local_model": settings.ollama_model,
        "cloud_model": settings.openai_model,
        "cloud_configured": bool(settings.openai_api_key),
    }


@router.post("/chat", response_model=ChatResponse)
async def chat(request: ChatRequest):
    conversation_id = request.conversation_id or str(uuid4())
    history = _persist_user_message(conversation_id, request.message)

    settings = get_settings()
    selected_provider = (request.provider or settings.ghost_default_provider).lower()
    if selected_provider == "local":
        active_model = settings.ollama_model
        provider_name = "Ollama"
    else:
        active_model = settings.openai_model
        provider_name = "OpenAI"

    messages = _build_chat_messages(history, provider_name, active_model, request.message)

    try:
        answer, provider = await ModelRouter(settings).generate(
            messages,
            selected_provider,
        )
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

    settings = get_settings()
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
        try:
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
        except asyncio.CancelledError:
            cancelled = True
            raise
        except ProviderError as exc:
            yield format_sse_event("error", {"message": str(exc)})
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
