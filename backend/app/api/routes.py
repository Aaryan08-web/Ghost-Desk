from uuid import uuid4
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field
from app.core.config import get_settings
from app.core.database import connect
from app.core.providers import ModelRouter, ProviderError

router = APIRouter()

class ChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=12000)
    conversation_id: str | None = None
    provider: str | None = Field(default=None, pattern="^(local|cloud)$")

class ChatResponse(BaseModel):
    conversation_id: str
    response: str
    provider: str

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
    with connect() as db:
        exists = db.execute("SELECT id FROM conversations WHERE id=?", (conversation_id,)).fetchone()
        if not exists:
            db.execute("INSERT INTO conversations (id, title) VALUES (?, ?)",
                       (conversation_id, request.message[:60]))
        history = db.execute(
            "SELECT role, content FROM messages WHERE conversation_id=? ORDER BY id DESC LIMIT 20",
            (conversation_id,),
        ).fetchall()
        db.execute("INSERT INTO messages (conversation_id, role, content) VALUES (?, 'user', ?)",
                   (conversation_id, request.message))
        db.commit()

    settings = get_settings()
    selected_provider = (
        request.provider or settings.ghost_default_provider
    ).lower()

    if selected_provider == "local":
        active_model = settings.ollama_model
        provider_name = "Ollama"
    else:
        active_model = settings.openai_model
        provider_name = "OpenAI"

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

    messages = [
        {"role": "system", "content": system_prompt}
    ]

    messages.extend(
        {"role": row["role"], "content": row["content"]}
        for row in reversed(history)
    )

    messages.append({
        "role": "user",
        "content": request.message
    })

    try:
        answer, provider = await ModelRouter(settings).generate(
            messages,
            selected_provider
        )

    except ProviderError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


    with connect() as db:
        db.execute("INSERT INTO messages (conversation_id, role, content, provider) VALUES (?, 'assistant', ?, ?)",
                   (conversation_id, answer, provider))
        db.execute("UPDATE conversations SET updated_at=CURRENT_TIMESTAMP WHERE id=?", (conversation_id,))
        db.commit()

    return ChatResponse(
        conversation_id=conversation_id,
        response=answer,
        provider=provider
    )

@router.get("/conversations")
async def conversations():
    with connect() as db:
        rows = db.execute("SELECT id, title, created_at, updated_at FROM conversations ORDER BY updated_at DESC").fetchall()
    return [dict(row) for row in rows]

@router.get("/conversations/{conversation_id}")
async def conversation_detail(conversation_id: str):
    with connect() as db:
        conversation = db.execute("SELECT * FROM conversations WHERE id=?", (conversation_id,)).fetchone()
        if not conversation:
            raise HTTPException(status_code=404, detail="Conversation not found.")
        messages = db.execute(
            "SELECT role, content, provider, created_at FROM messages WHERE conversation_id=? ORDER BY id",
            (conversation_id,),
        ).fetchall()
    return {"conversation": dict(conversation), "messages": [dict(row) for row in messages]}
