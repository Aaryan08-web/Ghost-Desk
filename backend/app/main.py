from contextlib import asynccontextmanager
import os
import sys
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware
from app.api.routes import router
from app.core.config import get_settings
from app.core.database import initialize_database
from app.core.logging import configure_logging, get_logger
from app.core.security import LocalApiAuthMiddleware

settings = get_settings()
logger = get_logger("main")


@asynccontextmanager
async def lifespan(app: FastAPI):
    current_settings = get_settings()
    configure_logging(current_settings.log_dir, current_settings.log_level)
    logger.info(
        "backend_starting pid=%s host=%s port=%s frozen=%s env=%s",
        os.getpid(),
        current_settings.host,
        current_settings.port,
        bool(getattr(sys, "frozen", False)),
        current_settings.app_env,
    )
    try:
        initialize_database()
    except Exception as exc:
        logger.error(
            "database_init_failed error_type=%s",
            exc.__class__.__name__,
        )
        raise

    try:
        from app.tools import ApprovalService, WorkspaceExecutionService, build_default_registry

        registry = build_default_registry()
        recovered = WorkspaceExecutionService(
            registry=registry,
            approval_service=ApprovalService(registry),
        ).recover_incomplete_executions()
        if recovered:
            logger.info("workspace_execution_recovery_completed count=%s", len(recovered))
    except Exception as exc:
        logger.error(
            "workspace_execution_recovery_failed error_type=%s",
            exc.__class__.__name__,
        )
        raise

    logger.info(
        "backend_ready instance_id_set=%s auth_configured=%s",
        bool(current_settings.ghost_instance_id),
        bool(current_settings.ghost_api_token),
    )
    try:
        yield
    finally:
        logger.info("backend_shutdown_complete pid=%s", os.getpid())


app = FastAPI(title=settings.app_name, version="0.1.0", lifespan=lifespan)


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(
    request: Request,
    exc: RequestValidationError,
) -> JSONResponse:
    """Return 422 validation errors without echoing submitted request-body values."""
    sanitized_errors = [
        {
            "type": str(err.get("type", "validation_error")),
            "loc": list(err.get("loc", ())),
            "msg": str(err.get("msg", "Invalid input.")),
        }
        for err in exc.errors()
    ]
    return JSONResponse(status_code=422, content={"detail": sanitized_errors})


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    logger.error(
        "unhandled_request_error method=%s path=%s error_type=%s",
        request.method,
        request.url.path,
        exc.__class__.__name__,
    )
    return JSONResponse(status_code=500, content={"detail": "Internal server error."})


# Starlette applies middleware outside-in (last added runs first):
#   1. TrustedHostMiddleware rejects unexpected Host headers before CORS/auth.
#   2. CORSMiddleware handles OPTIONS preflight and enforces allowed origins.
#   3. LocalApiAuthMiddleware requires Bearer auth (+ allowed Origin if sent) for /api/*.
app.add_middleware(LocalApiAuthMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
    allow_headers=["Content-Type", "Authorization"],
)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.allowed_hosts)
app.include_router(router, prefix="/api")
