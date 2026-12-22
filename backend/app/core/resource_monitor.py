"""Read-only hardware resource discovery and Ollama runtime diagnostics.

All discovery functions return explicit ``None`` / unavailable states when a
metric cannot be obtained instead of inventing values. Never uses ``shell=True``
and never accepts executable paths or commands from external callers.
"""

import asyncio
import ctypes
from ctypes import wintypes
from datetime import datetime, timezone
import os
import platform
import shutil
import subprocess
from typing import Any

import httpx

from app.core.config import Settings

NVIDIA_SMI_TIMEOUT_SECONDS = 2.5
OLLAMA_DIAGNOSTICS_TIMEOUT_SECONDS = 2.5
CREATE_NO_WINDOW = 0x08000000


def _read_windows_cpu_name() -> str | None:
    if os.name != "nt":
        return None
    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
        ) as key:
            value, _ = winreg.QueryValueEx(key, "ProcessorNameString")
            cleaned = str(value).strip()
            return cleaned or None
    except OSError:
        return None


def _read_windows_physical_cores() -> int | None:
    """Count physical processor cores using ``GetLogicalProcessorInformation``."""
    if os.name != "nt":
        return None
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

        class _CacheDescriptor(ctypes.Structure):
            _fields_ = [
                ("Level", ctypes.c_ubyte),
                ("Associativity", ctypes.c_ubyte),
                ("LineSize", ctypes.c_ushort),
                ("Size", wintypes.DWORD),
                ("Type", ctypes.c_int),
            ]

        class _InfoUnion(ctypes.Union):
            _fields_ = [
                ("ProcessorCoreFlags", ctypes.c_ubyte),
                ("NodeNumber", wintypes.DWORD),
                ("Cache", _CacheDescriptor),
                ("Reserved", ctypes.c_ulonglong * 2),
            ]

        class _SYSTEM_LOGICAL_PROCESSOR_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("ProcessorMask", ctypes.c_size_t),
                ("Relationship", ctypes.c_int),
                ("Info", _InfoUnion),
            ]

        length = wintypes.DWORD(0)
        kernel32.GetLogicalProcessorInformation(None, ctypes.byref(length))
        if length.value == 0:
            return None

        entry_size = ctypes.sizeof(_SYSTEM_LOGICAL_PROCESSOR_INFORMATION)
        count = length.value // entry_size
        if count <= 0:
            return None

        buffer = (_SYSTEM_LOGICAL_PROCESSOR_INFORMATION * count)()
        ok = kernel32.GetLogicalProcessorInformation(buffer, ctypes.byref(length))
        if not ok:
            return None

        relation_processor_core = 0
        physical = sum(
            1 for entry in buffer if entry.Relationship == relation_processor_core
        )
        return physical if physical > 0 else None
    except (OSError, ValueError):
        return None


def discover_cpu_info() -> dict[str, Any]:
    name = _read_windows_cpu_name()
    if not name:
        proc = platform.processor().strip()
        name = proc if proc else None
    return {
        "name": name,
        "physical_cores": _read_windows_physical_cores(),
        "logical_cores": os.cpu_count(),
        "utilization_percent": None,
    }


def discover_memory_info() -> dict[str, Any]:
    if os.name == "nt":
        try:

            class _MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ("dwLength", wintypes.DWORD),
                    ("dwMemoryLoad", wintypes.DWORD),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            stat = _MEMORYSTATUSEX()
            stat.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            if kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
                total = int(stat.ullTotalPhys)
                available = int(stat.ullAvailPhys)
                used = max(0, total - available)
                percent = round((used / total) * 100.0, 1) if total > 0 else None
                return {
                    "total_bytes": total,
                    "available_bytes": available,
                    "used_bytes": used,
                    "percent": percent,
                }
        except OSError:
            pass
    return {
        "total_bytes": None,
        "available_bytes": None,
        "used_bytes": None,
        "percent": None,
    }


def discover_process_info(total_memory_bytes: int | None) -> dict[str, Any]:
    pid = os.getpid()
    rss_bytes: int | None = None
    if os.name == "nt":
        try:

            class _PROCESS_MEMORY_COUNTERS(ctypes.Structure):
                _fields_ = [
                    ("cb", wintypes.DWORD),
                    ("PageFaultCount", wintypes.DWORD),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                ]

            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.GetCurrentProcess.restype = wintypes.HANDLE
            kernel32.K32GetProcessMemoryInfo.argtypes = [
                wintypes.HANDLE,
                ctypes.POINTER(_PROCESS_MEMORY_COUNTERS),
                wintypes.DWORD,
            ]
            kernel32.K32GetProcessMemoryInfo.restype = wintypes.BOOL
            counters = _PROCESS_MEMORY_COUNTERS()
            counters.cb = ctypes.sizeof(_PROCESS_MEMORY_COUNTERS)
            ok = kernel32.K32GetProcessMemoryInfo(
                kernel32.GetCurrentProcess(),
                ctypes.byref(counters),
                counters.cb,
            )
            if ok:
                rss_bytes = int(counters.WorkingSetSize)
        except (AttributeError, OSError):
            rss_bytes = None

    memory_percent: float | None = None
    if rss_bytes is not None and total_memory_bytes and total_memory_bytes > 0:
        memory_percent = round((rss_bytes / total_memory_bytes) * 100.0, 2)

    return {
        "pid": pid,
        "memory_rss_bytes": rss_bytes,
        "memory_percent": memory_percent,
        "cpu_percent": None,
    }


def _parse_optional_float(raw: str) -> float | None:
    cleaned = raw.strip()
    if not cleaned or cleaned.upper() in ("N/A", "[N/A]", "[NOT SUPPORTED]"):
        return None
    try:
        return float(cleaned)
    except ValueError:
        return None


def _mib_to_bytes(raw: str) -> int | None:
    value = _parse_optional_float(raw)
    if value is None or value < 0:
        return None
    return int(round(value * 1024 * 1024))


def parse_nvidia_smi_output(raw_output: str) -> list[dict[str, Any]]:
    """Parse ``nvidia-smi --query-gpu=... --format=csv,noheader,nounits`` output."""
    devices: list[dict[str, Any]] = []
    for line in raw_output.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        parts = [part.strip() for part in stripped.split(",")]
        if len(parts) < 6:
            raise ValueError("Unexpected nvidia-smi column count.")
        name = parts[0] or "Unknown NVIDIA GPU"
        total_vram = _mib_to_bytes(parts[1])
        used_vram = _mib_to_bytes(parts[2])
        free_vram = _mib_to_bytes(parts[3])
        utilization = _parse_optional_float(parts[4])
        temperature = _parse_optional_float(parts[5])
        devices.append(
            {
                "name": name,
                "vram_total_bytes": total_vram,
                "vram_used_bytes": used_vram,
                "vram_free_bytes": free_vram,
                "utilization_percent": round(utilization, 1) if utilization is not None else None,
                "temperature_c": round(temperature, 1) if temperature is not None else None,
            }
        )
    return devices


def discover_gpu_info() -> dict[str, Any]:
    executable = shutil.which("nvidia-smi")
    if not executable:
        return {
            "available": False,
            "source": "nvidia-smi",
            "status": "unavailable",
            "message": "NVIDIA GPU telemetry unavailable.",
            "devices": [],
        }

    args = [
        executable,
        "--query-gpu=name,memory.total,memory.used,memory.free,utilization.gpu,temperature.gpu",
        "--format=csv,noheader,nounits",
    ]
    run_kwargs: dict[str, Any] = {
        "shell": False,
        "capture_output": True,
        "text": True,
        "timeout": NVIDIA_SMI_TIMEOUT_SECONDS,
        "check": False,
    }
    if os.name == "nt":
        run_kwargs["creationflags"] = CREATE_NO_WINDOW

    try:
        completed = subprocess.run(args, **run_kwargs)
    except subprocess.TimeoutExpired:
        return {
            "available": False,
            "source": "nvidia-smi",
            "status": "timeout",
            "message": "Timed out querying NVIDIA GPU telemetry.",
            "devices": [],
        }
    except OSError:
        return {
            "available": False,
            "source": "nvidia-smi",
            "status": "error",
            "message": "Failed to run NVIDIA GPU telemetry utility.",
            "devices": [],
        }

    if completed.returncode != 0:
        return {
            "available": False,
            "source": "nvidia-smi",
            "status": "error",
            "message": "NVIDIA GPU telemetry returned an error.",
            "devices": [],
        }

    try:
        devices = parse_nvidia_smi_output(completed.stdout or "")
    except ValueError:
        return {
            "available": False,
            "source": "nvidia-smi",
            "status": "parse_error",
            "message": "NVIDIA GPU telemetry returned an unexpected format.",
            "devices": [],
        }

    if not devices:
        return {
            "available": False,
            "source": "nvidia-smi",
            "status": "no_devices",
            "message": "No NVIDIA GPUs detected.",
            "devices": [],
        }

    return {
        "available": True,
        "source": "nvidia-smi",
        "status": "ok",
        "message": None,
        "devices": devices,
    }


def _validate_model_entry(entry: object) -> tuple[dict[str, Any], str]:
    """Validate a single entry from Ollama ``/api/tags`` or ``/api/ps``.

    Every entry must be a dict with a non-empty string ``name`` after trimming.
    Raises ``ValueError`` on malformed entries without exposing raw payload data.
    """
    if not isinstance(entry, dict):
        raise ValueError("Invalid model entry.")
    raw_name = entry.get("name")
    if not isinstance(raw_name, str):
        raise ValueError("Invalid model entry.")
    cleaned_name = raw_name.strip()
    if not cleaned_name:
        raise ValueError("Invalid model entry.")
    return entry, cleaned_name


def _extract_optional_size(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return int(value)


def _extract_installed_models(payload: object) -> list[dict[str, Any]]:
    raw_models = payload.get("models") if isinstance(payload, dict) else None
    if not isinstance(raw_models, list):
        raise ValueError("Invalid models list.")
    installed: list[dict[str, Any]] = []
    for raw_entry in raw_models:
        entry, name = _validate_model_entry(raw_entry)
        details = entry.get("details") if isinstance(entry.get("details"), dict) else {}
        installed.append(
            {
                "name": name,
                "size_bytes": _extract_optional_size(entry.get("size")),
                "family": str(details["family"]) if details.get("family") else None,
                "parameter_size": (
                    str(details["parameter_size"]) if details.get("parameter_size") else None
                ),
                "quantization_level": (
                    str(details["quantization_level"])
                    if details.get("quantization_level")
                    else None
                ),
            }
        )
    installed.sort(key=lambda item: item["name"])
    return installed


def _extract_running_models(payload: object) -> list[dict[str, Any]]:
    raw_models = payload.get("models") if isinstance(payload, dict) else None
    if not isinstance(raw_models, list):
        raise ValueError("Invalid models list.")
    running: list[dict[str, Any]] = []
    for raw_entry in raw_models:
        entry, name = _validate_model_entry(raw_entry)
        running.append(
            {
                "name": name,
                "size_bytes": _extract_optional_size(entry.get("size")),
                "size_vram_bytes": _extract_optional_size(entry.get("size_vram")),
                "expires_at": str(entry["expires_at"]) if entry.get("expires_at") else None,
            }
        )
    running.sort(key=lambda item: item["name"])
    return running


def _parse_models_endpoint(
    resp: Any,
    extractor: Any,
) -> tuple[str, list[dict[str, Any]]]:
    """Validate an Ollama ``/api/tags`` or ``/api/ps`` response strictly.

    Never turns a missing, failed, timed-out, or malformed response (including
    any malformed entry in ``models``) into an empty or partial model list.
    Returns ``(status, models)`` where ``status`` is one of ``'ok'``,
    ``'http_error'``, ``'timeout'``, ``'unavailable'``, or ``'parse_error'``.
    """
    if isinstance(resp, httpx.TimeoutException):
        return "timeout", []
    if isinstance(resp, BaseException):
        return "unavailable", []
    code = getattr(resp, "status_code", None)
    if code != 200:
        return "http_error", []
    try:
        payload = resp.json()
    except ValueError:
        return "parse_error", []
    if not isinstance(payload, dict) or not isinstance(payload.get("models"), list):
        return "parse_error", []
    try:
        models = extractor(payload)
    except ValueError:
        return "parse_error", []
    return "ok", models


async def discover_ollama_runtime(
    base_url: str,
    configured_model: str,
    *,
    configured_num_ctx: int | None = None,
    configured_keep_alive: str | None = None,
    timeout_s: float = OLLAMA_DIAGNOSTICS_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    clean_url = base_url.rstrip("/")
    config_fields = {
        "configured_num_ctx": configured_num_ctx,
        "configured_keep_alive": configured_keep_alive,
    }
    try:
        async with httpx.AsyncClient(timeout=timeout_s) as client:
            version_resp, tags_resp, ps_resp = await asyncio.gather(
                client.get(f"{clean_url}/api/version"),
                client.get(f"{clean_url}/api/tags"),
                client.get(f"{clean_url}/api/ps"),
                return_exceptions=True,
            )
    except httpx.TimeoutException:
        return {
            "available": False,
            "base_url": clean_url,
            "configured_model": configured_model,
            **config_fields,
            "status": "timeout",
            "tags_status": "timeout",
            "ps_status": "timeout",
            "message": "Timed out connecting to Ollama.",
            "version": None,
            "installed_models": [],
            "running_models": [],
        }
    except httpx.HTTPError:
        return {
            "available": False,
            "base_url": clean_url,
            "configured_model": configured_model,
            **config_fields,
            "status": "unreachable",
            "tags_status": "unavailable",
            "ps_status": "unavailable",
            "message": "Could not reach Ollama at the configured URL.",
            "version": None,
            "installed_models": [],
            "running_models": [],
        }

    version_code = (
        None if isinstance(version_resp, BaseException) else getattr(version_resp, "status_code", None)
    )
    tags_code = (
        None if isinstance(tags_resp, BaseException) else getattr(tags_resp, "status_code", None)
    )

    version_ok = version_code == 200
    tags_http_ok = tags_code == 200

    tags_status, installed_models = _parse_models_endpoint(tags_resp, _extract_installed_models)
    ps_status, running_models = _parse_models_endpoint(ps_resp, _extract_running_models)

    # Only HTTP 200 from /api/tags or /api/version proves Ollama is reachable and healthy.
    if not version_ok and not tags_http_ok:
        if isinstance(tags_resp, httpx.TimeoutException) and isinstance(
            version_resp, httpx.TimeoutException
        ):
            return {
                "available": False,
                "base_url": clean_url,
                "configured_model": configured_model,
                **config_fields,
                "status": "timeout",
                "tags_status": tags_status,
                "ps_status": ps_status,
                "message": "Timed out connecting to Ollama.",
                "version": None,
                "installed_models": [],
                "running_models": [],
            }
        http_code = tags_code if tags_code is not None else version_code
        if http_code is not None:
            return {
                "available": False,
                "base_url": clean_url,
                "configured_model": configured_model,
                **config_fields,
                "status": "http_error",
                "tags_status": tags_status,
                "ps_status": ps_status,
                "message": f"Ollama endpoint returned HTTP {http_code}.",
                "version": None,
                "installed_models": [],
                "running_models": [],
            }
        return {
            "available": False,
            "base_url": clean_url,
            "configured_model": configured_model,
            **config_fields,
            "status": "unreachable",
            "tags_status": tags_status,
            "ps_status": ps_status,
            "message": "Could not reach Ollama at the configured URL.",
            "version": None,
            "installed_models": [],
            "running_models": [],
        }

    version: str | None = None
    if version_ok:
        try:
            ver_payload = version_resp.json()
            if isinstance(ver_payload, dict) and ver_payload.get("version"):
                version = str(ver_payload["version"])
        except ValueError:
            version = None

    status_label = "connected" if tags_status == "ok" and ps_status == "ok" else "partial"
    return {
        "available": True,
        "base_url": clean_url,
        "configured_model": configured_model,
        **config_fields,
        "status": status_label,
        "tags_status": tags_status,
        "ps_status": ps_status,
        "message": None,
        "version": version,
        "installed_models": installed_models,
        "running_models": running_models,
    }


def _collect_host_and_gpu_sync() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    cpu = discover_cpu_info()
    memory = discover_memory_info()
    process = discover_process_info(memory["total_bytes"])
    gpu = discover_gpu_info()
    host = {
        "platform": platform.system() or os.name,
        "platform_release": platform.release() or None,
        "architecture": platform.machine() or None,
        "cpu": cpu,
        "memory": memory,
    }
    return host, process, gpu


async def collect_runtime_diagnostics(settings: Settings) -> dict[str, Any]:
    """Collect a read-only snapshot of host, process, GPU, and Ollama diagnostics."""
    (host, process, gpu), ollama = await asyncio.gather(
        asyncio.to_thread(_collect_host_and_gpu_sync),
        discover_ollama_runtime(
            settings.ollama_base_url,
            settings.ollama_model,
            configured_num_ctx=settings.ollama_num_ctx,
            configured_keep_alive=settings.ollama_keep_alive,
        ),
    )
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "host": host,
        "process": process,
        "gpu": gpu,
        "ollama": ollama,
    }
