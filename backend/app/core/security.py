"""Centralized local API authentication and origin enforcement middleware."""

import secrets
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from app.core.config import get_settings


def extract_bearer_token(auth_header: str | None) -> str | None:
    """Strictly parse an HTTP ``Authorization: Bearer <token>`` header value."""
    if not auth_header:
        return None
    parts = auth_header.strip().split()
    if len(parts) != 2:
        return None
    scheme, token = parts
    if scheme.lower() != "bearer" or not token:
        return None
    return token


def verify_bearer_token(auth_header: str | None, expected_token: str | None) -> bool:
    """Constant-time bearer token check; fails closed if expected token is unset."""
    if not expected_token:
        return False
    provided = extract_bearer_token(auth_header)
    if provided is None:
        return False
    return secrets.compare_digest(
        provided.encode("utf-8"),
        expected_token.encode("utf-8"),
    )


def _header_values(scope: Scope, target: bytes) -> list[str]:
    values: list[str] = []
    for key, value in scope.get("headers", ()):
        if key.lower() == target:
            values.append(value.decode("latin-1"))
    return values


class LocalApiAuthMiddleware:
    """Require valid Bearer token (and allowed Origin if present) for all ``/api`` routes.

    Valid CORS preflight ``OPTIONS`` requests containing ``Access-Control-Request-Method``
    pass through so ``CORSMiddleware`` enforces the configured origin/method/header policy.
    All other ``/api`` requests — including ``/api/health`` — fail closed with HTTP 401
    when authentication is missing, malformed, or invalid.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path: str = scope.get("path", "")
        if path != "/api" and not path.startswith("/api/"):
            await self.app(scope, receive, send)
            return

        method: str = scope.get("method", "").upper()
        if method == "OPTIONS" and _header_values(scope, b"access-control-request-method"):
            await self.app(scope, receive, send)
            return

        settings = get_settings()

        # Defense in depth: reject non-preflight browser requests from disallowed origins.
        origins = _header_values(scope, b"origin")
        if origins:
            if len(origins) != 1 or origins[0] not in settings.allowed_origins:
                response = JSONResponse(
                    status_code=403,
                    content={"detail": "Origin not allowed."},
                )
                await response(scope, receive, send)
                return

        auth_headers = _header_values(scope, b"authorization")
        auth_header = auth_headers[0] if len(auth_headers) == 1 else None
        if not verify_bearer_token(auth_header, settings.ghost_api_token):
            response = JSONResponse(
                status_code=401,
                content={"detail": "Authentication required."},
                headers={"WWW-Authenticate": "Bearer"},
            )
            await response(scope, receive, send)
            return

        await self.app(scope, receive, send)
