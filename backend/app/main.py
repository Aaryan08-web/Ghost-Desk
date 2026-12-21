from contextlib import asynccontextmanager
import os
import sys
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from app.api.routes import router
from app.core.config import get_settings
from app.core.database import initialize_database
from app.core.logging import configure_logging, get_logger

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

    logger.info(
        "backend_ready instance_id_set=%s",
        bool(current_settings.ghost_instance_id),
    )
    try:
        yield
    finally:
        logger.info("backend_shutdown_complete pid=%s", os.getpid())


app = FastAPI(title=settings.app_name, version="0.1.0", lifespan=lifespan)


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    logger.error(
        "unhandled_request_error method=%s path=%s error_type=%s",
        request.method,
        request.url.path,
        exc.__class__.__name__,
    )
    return JSONResponse(status_code=500, content={"detail": "Internal server error."})


app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)
app.include_router(router, prefix="/api")
