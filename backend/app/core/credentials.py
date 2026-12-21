"""OS-backed secure credential storage for GHOST API keys.

On Windows, stores secrets in Windows Credential Manager (``CredWriteW`` /
``CredReadW`` / ``CredDeleteW``) via ``ctypes`` with ``CRED_TYPE_GENERIC``.
Never falls back to plaintext files, SQLite, or environment writes.
"""

from abc import ABC, abstractmethod
import ctypes
from ctypes import wintypes
import os

SERVICE_PREFIX = "GHOST_AI"
OPENAI_API_KEY_TARGET = f"{SERVICE_PREFIX}/openai_api_key"

CRED_TYPE_GENERIC = 1
CRED_PERSIST_LOCAL_MACHINE = 2
ERROR_NOT_FOUND = 1168


class CredentialStoreError(RuntimeError):
    """Raised when OS secure credential storage is unavailable or fails."""


class CredentialStore(ABC):
    @abstractmethod
    def is_available(self) -> bool:
        raise NotImplementedError

    @abstractmethod
    def get_secret(self, target: str) -> str | None:
        raise NotImplementedError

    @abstractmethod
    def set_secret(self, target: str, secret: str) -> None:
        raise NotImplementedError

    @abstractmethod
    def delete_secret(self, target: str) -> None:
        raise NotImplementedError


class InMemoryCredentialStore(CredentialStore):
    """Ephemeral in-memory store for isolated unit tests only."""

    def __init__(self, *, available: bool = True) -> None:
        self._available = available
        self._items: dict[str, str] = {}

    def is_available(self) -> bool:
        return self._available

    def get_secret(self, target: str) -> str | None:
        if not self._available:
            raise CredentialStoreError("Secure credential storage is unavailable.")
        return self._items.get(target)

    def set_secret(self, target: str, secret: str) -> None:
        if not self._available:
            raise CredentialStoreError("Secure credential storage is unavailable.")
        cleaned = secret.strip()
        if not cleaned:
            raise ValueError("API key must not be empty.")
        self._items[target] = cleaned

    def delete_secret(self, target: str) -> None:
        if not self._available:
            raise CredentialStoreError("Secure credential storage is unavailable.")
        self._items.pop(target, None)


class _CREDENTIALW(ctypes.Structure):
    _fields_ = [
        ("Flags", wintypes.DWORD),
        ("Type", wintypes.DWORD),
        ("TargetName", wintypes.LPWSTR),
        ("Comment", wintypes.LPWSTR),
        ("LastWritten", wintypes.FILETIME),
        ("CredentialBlobSize", wintypes.DWORD),
        ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
        ("Persist", wintypes.DWORD),
        ("AttributeCount", wintypes.DWORD),
        ("Attributes", ctypes.c_void_p),
        ("TargetAlias", wintypes.LPWSTR),
        ("UserName", wintypes.LPWSTR),
    ]


class WindowsCredentialStore(CredentialStore):
    """Windows Credential Manager backend using Advapi32 generic credentials."""

    def __init__(self) -> None:
        if os.name != "nt":
            self._advapi32 = None
            return
        try:
            advapi32 = ctypes.WinDLL("Advapi32.dll", use_last_error=True)
            advapi32.CredWriteW.argtypes = [ctypes.POINTER(_CREDENTIALW), wintypes.DWORD]
            advapi32.CredWriteW.restype = wintypes.BOOL
            advapi32.CredReadW.argtypes = [
                wintypes.LPCWSTR,
                wintypes.DWORD,
                wintypes.DWORD,
                ctypes.POINTER(ctypes.POINTER(_CREDENTIALW)),
            ]
            advapi32.CredReadW.restype = wintypes.BOOL
            advapi32.CredDeleteW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD]
            advapi32.CredDeleteW.restype = wintypes.BOOL
            advapi32.CredFree.argtypes = [ctypes.c_void_p]
            advapi32.CredFree.restype = None
            self._advapi32 = advapi32
        except OSError:
            self._advapi32 = None

    def is_available(self) -> bool:
        return self._advapi32 is not None

    def _require_api(self):
        if self._advapi32 is None:
            raise CredentialStoreError(
                "Windows Credential Manager is unavailable on this system."
            )
        return self._advapi32

    def get_secret(self, target: str) -> str | None:
        api = self._require_api()
        cred_ptr = ctypes.POINTER(_CREDENTIALW)()
        ok = api.CredReadW(target, CRED_TYPE_GENERIC, 0, ctypes.byref(cred_ptr))
        if not ok:
            err = ctypes.get_last_error()
            if err == ERROR_NOT_FOUND:
                return None
            raise CredentialStoreError(f"Failed to read credential (Windows error {err}).")
        try:
            cred = cred_ptr.contents
            size = int(cred.CredentialBlobSize)
            if size == 0 or not cred.CredentialBlob:
                return None
            raw = ctypes.string_at(cred.CredentialBlob, size)
            value = raw.decode("utf-16-le").strip()
            return value if value else None
        finally:
            api.CredFree(cred_ptr)

    def set_secret(self, target: str, secret: str) -> None:
        api = self._require_api()
        cleaned = secret.strip()
        if not cleaned:
            raise ValueError("API key must not be empty.")
        encoded = cleaned.encode("utf-16-le")
        blob = (ctypes.c_ubyte * len(encoded)).from_buffer_copy(encoded)

        cred = _CREDENTIALW()
        cred.Flags = 0
        cred.Type = CRED_TYPE_GENERIC
        cred.TargetName = target
        cred.Comment = "GHOST AI Desktop Assistant credential"
        cred.CredentialBlobSize = len(encoded)
        cred.CredentialBlob = ctypes.cast(blob, ctypes.POINTER(ctypes.c_ubyte))
        cred.Persist = CRED_PERSIST_LOCAL_MACHINE
        cred.UserName = "ghost-desktop"

        ok = api.CredWriteW(ctypes.byref(cred), 0)
        if not ok:
            err = ctypes.get_last_error()
            raise CredentialStoreError(f"Failed to store credential (Windows error {err}).")

    def delete_secret(self, target: str) -> None:
        api = self._require_api()
        ok = api.CredDeleteW(target, CRED_TYPE_GENERIC, 0)
        if not ok:
            err = ctypes.get_last_error()
            if err == ERROR_NOT_FOUND:
                return
            raise CredentialStoreError(f"Failed to remove credential (Windows error {err}).")


def get_credential_store() -> CredentialStore:
    """Return the active OS secure credential store."""
    return WindowsCredentialStore()
