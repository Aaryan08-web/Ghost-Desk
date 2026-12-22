"""Resource-aware, user-triggered Ollama model lifecycle management.

Tracks active GHOST local inference requests and serializes explicit load/unload
operations against them. Does NOT automatically load, unload, download, or
switch models, and never invokes subprocess/shell commands.

Note: The coordinator protects GHOST's own local inference requests; it cannot
observe requests issued by other applications sharing the Ollama service.
"""

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
import threading
from typing import Any

import httpx

from app.core.config import Settings
from app.core.providers import (
    build_httpx_timeout,
    classify_ollama_exception,
    classify_ollama_http_status,
)
from app.core.resource_monitor import collect_runtime_diagnostics, discover_ollama_runtime

LOW_MEMORY_THRESHOLD_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB advisory threshold
LARGE_CONTEXT_WARNING_TOKENS = 16384


class LifecycleBusyError(RuntimeError):
    """Raised when a local inference request conflicts with a lifecycle operation."""


class ModelLifecycleCoordinator:
    """Thread- and event-loop-safe coordinator for local generation and lifecycle ops."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._active_local_generations = 0
        self._lifecycle_operation: str | None = None

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "active_local_generations": self._active_local_generations,
                "lifecycle_operation": self._lifecycle_operation,
            }

    def reset(self) -> None:
        """Reset counters (for isolated unit tests only)."""
        with self._lock:
            self._active_local_generations = 0
            self._lifecycle_operation = None

    @asynccontextmanager
    async def local_generation(self) -> AsyncIterator[None]:
        with self._lock:
            if self._lifecycle_operation is not None:
                raise LifecycleBusyError(
                    f"A model {self._lifecycle_operation} operation is currently in progress. "
                    "Please wait and try again."
                )
            self._active_local_generations += 1
        try:
            yield
        finally:
            with self._lock:
                self._active_local_generations = max(0, self._active_local_generations - 1)

    @asynccontextmanager
    async def lifecycle_action(self, operation: str) -> AsyncIterator[None]:
        with self._lock:
            if self._lifecycle_operation is not None:
                raise LifecycleBusyError(
                    f"Another model {self._lifecycle_operation} operation is already in progress."
                )
            if self._active_local_generations > 0:
                raise LifecycleBusyError(
                    "Cannot modify model lifecycle while a local GHOST response is actively generating."
                )
            self._lifecycle_operation = operation
        try:
            yield
        finally:
            with self._lock:
                if self._lifecycle_operation == operation:
                    self._lifecycle_operation = None


lifecycle_coordinator = ModelLifecycleCoordinator()


def _model_is_installed(ollama: dict[str, Any], model_name: str) -> bool:
    return any(item.get("name") == model_name for item in ollama.get("installed_models", []))


def _model_is_loaded(ollama: dict[str, Any], model_name: str) -> bool:
    return any(item.get("name") == model_name for item in ollama.get("running_models", []))


async def assess_configured_model(
    settings: Settings,
    coordinator: ModelLifecycleCoordinator | None = None,
) -> dict[str, Any]:
    """Build an advisory resource and lifecycle assessment for the configured Ollama model."""
    coord = lifecycle_coordinator if coordinator is None else coordinator
    diagnostics = await collect_runtime_diagnostics(settings)
    coord_state = coord.snapshot()

    host = diagnostics["host"]
    memory = host["memory"]
    gpu = diagnostics["gpu"]
    ollama = diagnostics["ollama"]

    configured_model = settings.ollama_model
    configured_num_ctx = settings.ollama_num_ctx
    configured_keep_alive = settings.ollama_keep_alive

    total_ram = memory.get("total_bytes")
    available_ram = memory.get("available_bytes")
    ram_percent = memory.get("percent")

    gpu_name: str | None = None
    total_vram: int | None = None
    available_vram: int | None = None
    if gpu.get("available") and gpu.get("devices"):
        primary_gpu = gpu["devices"][0]
        gpu_name = primary_gpu.get("name")
        total_vram = primary_gpu.get("vram_total_bytes")
        available_vram = primary_gpu.get("vram_free_bytes")

    ollama_available = bool(ollama.get("available"))
    tags_status = ollama.get("tags_status")
    ps_status = ollama.get("ps_status")

    installed: bool | None = (
        _model_is_installed(ollama, configured_model)
        if (ollama_available and tags_status == "ok")
        else None
    )
    loaded: bool | None = (
        _model_is_loaded(ollama, configured_model)
        if (ollama_available and ps_status == "ok")
        else None
    )

    warnings: list[str] = [
        "Resource assessments are advisory estimates; model disk size does not reliably predict inference RAM/VRAM usage."
    ]
    if ollama_available and tags_status != "ok":
        warnings.append(
            f"Installed model list could not be verified (/api/tags status: {tags_status or 'unknown'})."
        )
    if ollama_available and ps_status != "ok":
        warnings.append(
            f"Currently loaded models could not be verified (/api/ps status: {ps_status or 'unknown'})."
        )
    if not gpu.get("available"):
        warnings.append("NVIDIA GPU telemetry is unavailable; VRAM headroom cannot be assessed.")
    if configured_num_ctx >= LARGE_CONTEXT_WARNING_TOKENS:
        warnings.append(
            f"Configured context window ({configured_num_ctx} tokens) is large and may require substantial RAM/VRAM."
        )
    if configured_keep_alive == "0":
        warnings.append(
            "Keep-alive is set to '0'; Ollama unloads the model immediately after each request, so persistent loading is disabled."
        )

    is_busy = (
        coord_state["active_local_generations"] > 0
        or coord_state["lifecycle_operation"] is not None
    )
    if is_busy:
        warnings.append("A GHOST local request or lifecycle operation is currently active.")

    low_ram = available_ram is not None and available_ram < LOW_MEMORY_THRESHOLD_BYTES
    low_vram = available_vram is not None and available_vram < LOW_MEMORY_THRESHOLD_BYTES
    if low_ram:
        warnings.append("Available system RAM is below 2.00 GB.")
    if low_vram:
        warnings.append("Available GPU VRAM is below 2.00 GB.")

    if not ollama_available:
        status = "ollama_unavailable"
        recommendation = "Ollama is unavailable. Start Ollama before loading or unloading models."
    elif installed is None or loaded is None:
        status = "unknown"
        recommendation = (
            "Ollama runtime state could not be fully verified. Refresh the assessment before loading or unloading."
        )
    elif not installed:
        status = "model_not_installed"
        recommendation = (
            f"Model '{configured_model}' is not installed in Ollama. Install it separately before loading."
        )
    elif is_busy:
        status = "busy"
        recommendation = "Wait for the active GHOST local request or lifecycle operation to finish."
    elif loaded:
        status = "already_loaded"
        recommendation = f"Model '{configured_model}' is already loaded in Ollama."
    elif configured_keep_alive == "0":
        status = "keep_alive_disabled"
        recommendation = (
            "Select a positive keep-alive duration or '-1' in Settings → Local Model to keep the model loaded."
        )
    elif low_ram or low_vram:
        status = "low_memory"
        recommendation = (
            "Available memory is low. Loading may still succeed or may fall back to slower memory; proceed only if intended."
        )
    elif available_ram is None:
        status = "unknown"
        recommendation = (
            "System RAM availability could not be determined. You may still attempt an explicit load."
        )
    else:
        status = "ready"
        recommendation = f"Model '{configured_model}' is installed and ready to load."

    can_load = (
        ollama_available
        and installed is True
        and loaded is False
        and configured_keep_alive != "0"
        and not is_busy
    )
    can_unload = ollama_available and loaded is True and not is_busy

    return {
        "timestamp": diagnostics["timestamp"],
        "status": status,
        "configured_model": configured_model,
        "configured_num_ctx": configured_num_ctx,
        "configured_keep_alive": configured_keep_alive,
        "ollama_available": ollama_available,
        "ollama_status": ollama.get("status"),
        "tags_status": tags_status,
        "ps_status": ps_status,
        "installed": installed,
        "loaded": loaded,
        "total_ram_bytes": total_ram,
        "available_ram_bytes": available_ram,
        "ram_percent": ram_percent,
        "gpu_available": bool(gpu.get("available")),
        "gpu_name": gpu_name,
        "total_vram_bytes": total_vram,
        "available_vram_bytes": available_vram,
        "active_local_generations": coord_state["active_local_generations"],
        "lifecycle_operation": coord_state["lifecycle_operation"],
        "can_load": can_load,
        "can_unload": can_unload,
        "recommendation": recommendation,
        "warnings": warnings,
    }


async def load_configured_model(
    settings: Settings,
    coordinator: ModelLifecycleCoordinator | None = None,
) -> tuple[int, dict[str, Any]]:
    """Explicitly load the configured Ollama model and verify via ``/api/ps``."""
    coord = lifecycle_coordinator if coordinator is None else coordinator
    model_name = settings.ollama_model
    base_url = settings.ollama_base_url.rstrip("/")

    try:
        async with coord.lifecycle_action("loading"):
            assessment = await assess_configured_model(settings, coordinator=coord)
            # Inside lifecycle_action("loading"), ignore our own marker when reporting preflight.
            if not assessment["ollama_available"]:
                return 503, {
                    "ok": False,
                    "status": "ollama_unavailable",
                    "configured_model": model_name,
                    "loaded": False,
                    "message": "Ollama is unavailable. Start Ollama before loading models.",
                }
            if assessment["installed"] is None or assessment["loaded"] is None:
                return 502, {
                    "ok": False,
                    "status": "runtime_state_unknown",
                    "configured_model": model_name,
                    "loaded": assessment["loaded"],
                    "message": (
                        "Cannot load model because Ollama runtime state could not be verified "
                        f"(/api/tags: {assessment.get('tags_status') or 'unknown'}, "
                        f"/api/ps: {assessment.get('ps_status') or 'unknown'})."
                    ),
                }
            if not assessment["installed"]:
                return 404, {
                    "ok": False,
                    "status": "model_not_installed",
                    "configured_model": model_name,
                    "loaded": False,
                    "message": (
                        f"Model '{model_name}' is not installed in Ollama. "
                        "Install it separately before loading (GHOST will not download models automatically)."
                    ),
                }
            if assessment["loaded"]:
                return 200, {
                    "ok": True,
                    "status": "already_loaded",
                    "configured_model": model_name,
                    "loaded": True,
                    "message": f"Model '{model_name}' is already loaded in Ollama.",
                }
            if settings.ollama_keep_alive == "0":
                return 409, {
                    "ok": False,
                    "status": "keep_alive_disabled",
                    "configured_model": model_name,
                    "loaded": False,
                    "message": (
                        "Cannot keep model loaded while keep-alive is set to '0'. "
                        "Choose a positive duration or '-1' in Settings → Local Model."
                    ),
                }

            timeout = build_httpx_timeout(
                settings.connect_timeout_seconds,
                settings.request_timeout_seconds,
            )
            payload = {
                "model": model_name,
                "messages": [],
                "stream": False,
                "options": {"num_ctx": settings.ollama_num_ctx},
                "keep_alive": settings.ollama_keep_alive,
            }
            try:
                async with httpx.AsyncClient(timeout=timeout) as client:
                    response = await client.post(f"{base_url}/api/chat", json=payload)
                    if response.status_code != 200:
                        err = classify_ollama_http_status(response.status_code, model_name)
                        return 502, {
                            "ok": False,
                            "status": err.category,
                            "configured_model": model_name,
                            "loaded": False,
                            "message": str(err),
                        }
                    data = response.json()
                    if not isinstance(data, dict):
                        return 502, {
                            "ok": False,
                            "status": "malformed_response",
                            "configured_model": model_name,
                            "loaded": False,
                            "message": "Ollama returned an unexpected response while loading the model.",
                        }
                    if data.get("error"):
                        return 502, {
                            "ok": False,
                            "status": "provider_error",
                            "configured_model": model_name,
                            "loaded": False,
                            "message": "Ollama reported an error while loading the model.",
                        }
            except asyncio.CancelledError:
                raise
            except (httpx.HTTPError, ValueError) as exc:
                err = classify_ollama_exception(exc, model_name)
                http_status = 504 if err.category in ("timeout", "connect_timeout") else 502
                return http_status, {
                    "ok": False,
                    "status": err.category,
                    "configured_model": model_name,
                    "loaded": False,
                    "message": str(err),
                }

            # Verify through /api/ps — never claim success based solely on HTTP 200.
            verify = await discover_ollama_runtime(
                base_url,
                model_name,
                configured_num_ctx=settings.ollama_num_ctx,
                configured_keep_alive=settings.ollama_keep_alive,
            )
            verified_loaded = (
                verify.get("available")
                and verify.get("ps_status") == "ok"
                and _model_is_loaded(verify, model_name)
            )
            if not verified_loaded:
                return 502, {
                    "ok": False,
                    "status": "verification_failed",
                    "configured_model": model_name,
                    "loaded": None if verify.get("ps_status") != "ok" else False,
                    "message": (
                        f"Load request completed, but /api/ps did not confirm '{model_name}' is loaded."
                    ),
                }

            return 200, {
                "ok": True,
                "status": "loaded",
                "configured_model": model_name,
                "loaded": True,
                "message": f"Model '{model_name}' is loaded and verified via /api/ps.",
            }
    except LifecycleBusyError as exc:
        return 409, {
            "ok": False,
            "status": "busy",
            "configured_model": model_name,
            "loaded": False,
            "message": str(exc),
        }


async def unload_configured_model(
    settings: Settings,
    coordinator: ModelLifecycleCoordinator | None = None,
) -> tuple[int, dict[str, Any]]:
    """Explicitly unload the configured Ollama model and verify absence via ``/api/ps``."""
    coord = lifecycle_coordinator if coordinator is None else coordinator
    model_name = settings.ollama_model
    base_url = settings.ollama_base_url.rstrip("/")

    try:
        async with coord.lifecycle_action("unloading"):
            verify_before = await discover_ollama_runtime(
                base_url,
                model_name,
                configured_num_ctx=settings.ollama_num_ctx,
                configured_keep_alive=settings.ollama_keep_alive,
            )
            if not verify_before.get("available"):
                return 503, {
                    "ok": False,
                    "status": "ollama_unavailable",
                    "configured_model": model_name,
                    "loaded": None,
                    "message": "Ollama is unavailable.",
                }
            if verify_before.get("ps_status") != "ok":
                return 502, {
                    "ok": False,
                    "status": "runtime_state_unknown",
                    "configured_model": model_name,
                    "loaded": None,
                    "message": (
                        "Cannot determine whether the model is loaded because /api/ps failed "
                        f"(status: {verify_before.get('ps_status') or 'unknown'})."
                    ),
                }
            if not _model_is_loaded(verify_before, model_name):
                return 200, {
                    "ok": True,
                    "status": "already_unloaded",
                    "configured_model": model_name,
                    "loaded": False,
                    "message": f"Model '{model_name}' is not currently loaded.",
                }

            timeout = build_httpx_timeout(
                settings.connect_timeout_seconds,
                settings.request_timeout_seconds,
            )
            payload = {
                "model": model_name,
                "messages": [],
                "stream": False,
                "keep_alive": 0,
            }
            try:
                async with httpx.AsyncClient(timeout=timeout) as client:
                    response = await client.post(f"{base_url}/api/chat", json=payload)
                    if response.status_code != 200:
                        err = classify_ollama_http_status(response.status_code, model_name)
                        return 502, {
                            "ok": False,
                            "status": err.category,
                            "configured_model": model_name,
                            "loaded": True,
                            "message": str(err),
                        }
                    data = response.json()
                    if not isinstance(data, dict):
                        return 502, {
                            "ok": False,
                            "status": "malformed_response",
                            "configured_model": model_name,
                            "loaded": True,
                            "message": "Ollama returned an unexpected response while unloading the model.",
                        }
            except asyncio.CancelledError:
                raise
            except (httpx.HTTPError, ValueError) as exc:
                err = classify_ollama_exception(exc, model_name)
                http_status = 504 if err.category in ("timeout", "connect_timeout") else 502
                return http_status, {
                    "ok": False,
                    "status": err.category,
                    "configured_model": model_name,
                    "loaded": True,
                    "message": str(err),
                }

            verify_after = await discover_ollama_runtime(
                base_url,
                model_name,
                configured_num_ctx=settings.ollama_num_ctx,
                configured_keep_alive=settings.ollama_keep_alive,
            )
            if not verify_after.get("available") or verify_after.get("ps_status") != "ok":
                return 502, {
                    "ok": False,
                    "status": "verification_failed",
                    "configured_model": model_name,
                    "loaded": None,
                    "message": "Unload request completed, but /api/ps could not verify the result.",
                }
            if _model_is_loaded(verify_after, model_name):
                return 502, {
                    "ok": False,
                    "status": "verification_failed",
                    "configured_model": model_name,
                    "loaded": True,
                    "message": f"Unload request completed, but '{model_name}' still appears loaded in /api/ps.",
                }

            return 200, {
                "ok": True,
                "status": "unloaded",
                "configured_model": model_name,
                "loaded": False,
                "message": f"Model '{model_name}' was unloaded and verified absent via /api/ps.",
            }
    except LifecycleBusyError as exc:
        return 409, {
            "ok": False,
            "status": "busy",
            "configured_model": model_name,
            "loaded": True,
            "message": str(exc),
        }
