"""Security and regression tests for GHOST M7.1 read-only workspace intelligence."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import subprocess
from unittest.mock import patch

from fastapi.testclient import TestClient
import pytest

from app.core.database import (
    MIGRATIONS,
    connect,
    get_schema_version,
    initialize_database,
    run_migrations,
)
from app.main import app
from app.tools import (
    MAX_DIRECTORY_ENTRIES,
    MAX_PREVIEW_BYTES,
    MAX_PREVIEW_FILE_SIZE_BYTES,
    WorkspaceDisabledError,
    WorkspaceDuplicateError,
    WorkspaceNotFoundError,
    WorkspacePathError,
    WorkspacePreviewError,
    WorkspaceService,
)


def _bearer() -> dict[str, str]:
    return {"Authorization": f"Bearer {os.environ['GHOST_API_TOKEN']}"}


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_migration_v6_preserves_existing_data(tmp_path: Path) -> None:
    db_path = tmp_path / "m71-mig.db"
    run_migrations(db_path, migrations=MIGRATIONS[:5])
    with connect(db_path) as db:
        assert get_schema_version(db) == 5
        db.execute("INSERT INTO conversations (id, title) VALUES ('c1', 'Keep chat')")
        db.execute("INSERT INTO messages (conversation_id, role, content) VALUES ('c1', 'user', 'hello')")

    initialize_database(db_path)
    with connect(db_path) as db:
        assert get_schema_version(db) == MIGRATIONS[-1].version
        assert db.execute("SELECT title FROM conversations WHERE id='c1'").fetchone()[0] == "Keep chat"
        assert db.execute("SELECT content FROM messages WHERE conversation_id='c1'").fetchone()[0] == "hello"
        tables = {
            r[0]
            for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        assert "workspaces" in tables


def test_workspace_allowlist_crud_duplicates_and_root_validation(tmp_path: Path) -> None:
    db_path = tmp_path / "m71-crud.db"
    initialize_database(db_path)
    ws_dir = tmp_path / "ProjectAlpha"
    ws_dir.mkdir()
    sample_file = ws_dir / "README.md"
    sample_file.write_text("# Alpha\n", encoding="utf-8")
    before_hash = _sha256(sample_file)

    svc = WorkspaceService(db_path=db_path)
    added = svc.add_workspace(str(ws_dir))
    assert added.enabled is True
    assert added.display_name == "ProjectAlpha"
    assert len(svc.list_workspaces()) == 1

    # Duplicate rejected (exact and Windows case-variant)
    with pytest.raises(WorkspaceDuplicateError):
        svc.add_workspace(str(ws_dir))
    if os.name == "nt":
        with pytest.raises(WorkspaceDuplicateError):
            svc.add_workspace(str(ws_dir).upper())

    # Reject UNC/device, drive root, relative path, non-existent, and file root
    for bad_root in (
        r"\\server\share\folder",
        r"\\?\C:\Windows",
        "C:\\",
        "relative/path",
        str(tmp_path / "does_not_exist"),
        str(sample_file),
    ):
        with pytest.raises(WorkspacePathError):
            svc.add_workspace(bad_root)

    # Disable blocks inspection
    disabled = svc.set_enabled(added.workspace_id, False)
    assert disabled.enabled is False
    with pytest.raises(WorkspaceDisabledError):
        svc.list_directory(added.workspace_id)

    # Remove deletes ONLY allowlist row; disk files remain untouched
    assert svc.remove_workspace(added.workspace_id) is True
    assert svc.list_workspaces() == ()
    assert sample_file.exists()
    assert _sha256(sample_file) == before_hash


def test_path_traversal_absolute_injection_and_unknown_workspace(tmp_path: Path) -> None:
    db_path = tmp_path / "m71-sec.db"
    initialize_database(db_path)
    root = tmp_path / "ws"
    root.mkdir()
    outside = tmp_path / "secret.txt"
    outside.write_text("TOP SECRET", encoding="utf-8")
    (root / "ok.txt").write_text("hello", encoding="utf-8")

    svc = WorkspaceService(db_path=db_path)
    ws = svc.add_workspace(str(root))

    with pytest.raises(WorkspaceNotFoundError):
        svc.list_directory("unknown-id")

    for attack in (
        "../secret.txt",
        r"..\secret.txt",
        "sub/../../secret.txt",
        str(outside),
        "/etc/passwd",
        r"\\server\share\file.txt",
        "C:secret.txt",
        "ok.txt\x00.png",
        "a/" * 15 + "file.txt",
    ):
        with pytest.raises(WorkspacePathError):
            svc.preview_file(ws.workspace_id, attack)
        with pytest.raises(WorkspacePathError):
            svc.get_metadata(ws.workspace_id, attack)


def test_reparse_point_and_junction_escape_blocked(tmp_path: Path) -> None:
    db_path = tmp_path / "m71-links.db"
    initialize_database(db_path)
    root = tmp_path / "ws"
    root.mkdir()
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    (outside_dir / "leak.txt").write_text("ESCAPED", encoding="utf-8")

    svc = WorkspaceService(db_path=db_path)
    ws = svc.add_workspace(str(root))

    junction_path = root / "junc_escape"
    created_junction = False
    if os.name == "nt":
        proc = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(junction_path), str(outside_dir)],
            capture_output=True,
            text=True,
        )
        created_junction = proc.returncode == 0 and junction_path.exists()

    if created_junction:
        listing = svc.list_directory(ws.workspace_id)
        entry = next(e for e in listing.entries if e.name == "junc_escape")
        assert entry.entry_type == "symlink_blocked"
        assert entry.exclusion_reason == "reparse_point"
        with pytest.raises(WorkspacePathError):
            svc.list_directory(ws.workspace_id, "junc_escape")
        with pytest.raises(WorkspacePathError):
            svc.preview_file(ws.workspace_id, "junc_escape/leak.txt")
        with pytest.raises(WorkspacePathError):
            svc.add_workspace(str(junction_path))
    else:
        # Also verify reparse-point guard directly via mocked lstat check.
        with patch("app.tools.workspace._is_reparse_point", return_value=True):
            with pytest.raises(WorkspacePathError):
                svc.list_directory(ws.workspace_id, "any_sub")


def test_file_preview_limits_binary_encoding_and_sensitive_exclusions(tmp_path: Path) -> None:
    db_path = tmp_path / "m71-preview.db"
    initialize_database(db_path)
    root = tmp_path / "ws"
    root.mkdir()

    # Supported UTF-8 file
    readme = root / "README.md"
    readme.write_text("# Hello GHOST\nLine 2\n", encoding="utf-8", newline="\n")
    readme_hash = _sha256(readme)

    # Sensitive files excluded (while .env.example stays allowed)
    (root / ".env").write_text("OPENAI_API_KEY=sk-secret", encoding="utf-8")
    (root / ".env.local").write_text("SECRET=1", encoding="utf-8")
    (root / "private.pem").write_text("-----BEGIN PRIVATE KEY-----", encoding="utf-8")
    (root / "ghost.db").write_bytes(b"SQLite format 3\x00")
    (root / ".env.example").write_text("OLLAMA_MODEL=qwen2.5:3b\n", encoding="utf-8")

    # Binary and invalid UTF-8
    (root / "blob.txt").write_bytes(b"abc\x00def")
    (root / "badutf8.txt").write_bytes(b"\xff\xfe\xfd")
    (root / "image.png").write_bytes(b"\x89PNG\r\n\x1a\n")

    # Truncated preview (> 32 KiB, <= 512 KiB)
    medium = root / "medium.txt"
    medium.write_text("A" * (MAX_PREVIEW_BYTES + 100), encoding="utf-8")

    # Oversized file (> 512 KiB)
    large = root / "large.txt"
    large.write_bytes(b"B" * (MAX_PREVIEW_FILE_SIZE_BYTES + 10))

    svc = WorkspaceService(db_path=db_path)
    ws = svc.add_workspace(str(root))

    prev = svc.preview_file(ws.workspace_id, "README.md")
    assert prev.content == "# Hello GHOST\nLine 2\n"
    assert prev.truncated is False

    assert "OLLAMA_MODEL" in svc.preview_file(ws.workspace_id, ".env.example").content

    for sens in (".env", ".env.local", "private.pem", "ghost.db"):
        with pytest.raises(WorkspacePreviewError) as exc_s:
            svc.preview_file(ws.workspace_id, sens)
        assert exc_s.value.reason_code == "sensitive_file"

    with pytest.raises(WorkspacePreviewError) as exc_bin:
        svc.preview_file(ws.workspace_id, "blob.txt")
    assert exc_bin.value.reason_code == "binary_file"

    with pytest.raises(WorkspacePreviewError) as exc_enc:
        svc.preview_file(ws.workspace_id, "badutf8.txt")
    assert exc_enc.value.reason_code == "invalid_encoding"

    with pytest.raises(WorkspacePreviewError) as exc_type:
        svc.preview_file(ws.workspace_id, "image.png")
    assert exc_type.value.reason_code == "unsupported_type"

    med_prev = svc.preview_file(ws.workspace_id, "medium.txt")
    assert med_prev.truncated is True
    assert len(med_prev.content.encode("utf-8")) == MAX_PREVIEW_BYTES

    with pytest.raises(WorkspacePreviewError) as exc_lg:
        svc.preview_file(ws.workspace_id, "large.txt")
    assert exc_lg.value.reason_code == "file_too_large"

    # Directory listing entry limit check
    many_dir = root / "many"
    many_dir.mkdir()
    for i in range(MAX_DIRECTORY_ENTRIES + 5):
        (many_dir / f"f{i:03d}.txt").write_text("x", encoding="utf-8")
    many_listing = svc.list_directory(ws.workspace_id, "many")
    assert len(many_listing.entries) == MAX_DIRECTORY_ENTRIES
    assert many_listing.truncated is True

    # Confirm inspected fixture file was never mutated
    assert _sha256(readme) == readme_hash


def test_workspace_api_auth_and_read_only_boundaries(tmp_path: Path) -> None:
    db_path = tmp_path / "m71-api.db"
    initialize_database(db_path)
    root = tmp_path / "apiws"
    root.mkdir()
    (root / "notes.md").write_text("Hello API", encoding="utf-8")
    svc = WorkspaceService(db_path=db_path)

    with patch("app.api.routes.get_workspace_service", return_value=svc):
        with TestClient(app, base_url="http://127.0.0.1:8000") as client:
            assert client.get("/api/workspaces").status_code == 401
            assert client.post("/api/workspaces", json={"path": str(root)}).status_code == 401

            # Extra fields rejected
            assert (
                client.post(
                    "/api/workspaces",
                    headers=_bearer(),
                    json={"path": str(root), "extra_field": True},
                ).status_code
                == 422
            )

            created = client.post(
                "/api/workspaces",
                headers=_bearer(),
                json={"path": str(root)},
            )
            assert created.status_code == 201
            ws_id = created.json()["workspace_id"]

            listed = client.get(f"/api/workspaces/{ws_id}/list", headers=_bearer())
            assert listed.status_code == 200
            assert listed.json()["entries"][0]["name"] == "notes.md"

            prev = client.get(f"/api/workspaces/{ws_id}/preview?path=notes.md", headers=_bearer())
            assert prev.status_code == 200
            assert prev.json()["content"] == "Hello API"

            # Traversal rejected over HTTP with sanitized error (no host path leak)
            trav = client.get(f"/api/workspaces/{ws_id}/preview?path=../secret.txt", headers=_bearer())
            assert trav.status_code == 400
            assert str(tmp_path) not in trav.text

            # Remove allowlist entry preserves disk file
            rem = client.delete(f"/api/workspaces/{ws_id}", headers=_bearer())
            assert rem.status_code == 200 and rem.json()["deleted"] is True
            assert (root / "notes.md").exists()


def test_windows_ads_and_trailing_alias_paths_blocked(tmp_path: Path) -> None:
    db_path = tmp_path / "m711-ads.db"
    initialize_database(db_path)
    root = tmp_path / "ws"
    root.mkdir()
    (root / "README.md").write_text("# Safe\n", encoding="utf-8", newline="\n")
    (root / ".env.example").write_text("OLLAMA_MODEL=qwen2.5:3b\n", encoding="utf-8", newline="\n")
    (root / ".env").write_text("OPENAI_API_KEY=sk-secret\n", encoding="utf-8", newline="\n")
    (root / "private.pem").write_text("KEY", encoding="utf-8", newline="\n")

    svc = WorkspaceService(db_path=db_path)
    ws = svc.add_workspace(str(root))

    # Ordinary files still work
    assert svc.preview_file(ws.workspace_id, "README.md").content == "# Safe\n"
    assert "OLLAMA_MODEL" in svc.preview_file(ws.workspace_id, ".env.example").content

    if os.name == "nt":
        # Create an actual NTFS alternate data stream when supported.
        ads_path = f"{root / '.env'}:alternate.txt"
        try:
            with open(ads_path, "w", encoding="utf-8") as fh:
                fh.write("HIDDEN STREAM")
        except OSError:
            pass

        for bad_rel in (
            ".env:alternate.txt",
            "private.pem:alternate.txt",
            "README.md:stream",
            "sub/file.txt::$DATA",
            ".env.",
            ".env ",
        ):
            with pytest.raises(WorkspacePathError):
                svc.preview_file(ws.workspace_id, bad_rel)
            with pytest.raises(WorkspacePathError):
                svc.get_metadata(ws.workspace_id, bad_rel)

        # HTTP API must reject ADS paths without leaking host paths
        with patch("app.api.routes.get_workspace_service", return_value=svc):
            with TestClient(app, base_url="http://127.0.0.1:8000") as client:
                resp = client.get(
                    f"/api/workspaces/{ws.workspace_id}/preview?path=.env:alternate.txt",
                    headers=_bearer(),
                )
                assert resp.status_code == 400
                assert str(tmp_path) not in resp.text


def test_reparse_point_inspection_fails_closed(tmp_path: Path) -> None:
    db_path = tmp_path / "m711-failclosed.db"
    initialize_database(db_path)
    root = tmp_path / "ws"
    root.mkdir()
    child = root / "README.md"
    child.write_text("# Safe\n", encoding="utf-8", newline="\n")

    svc = WorkspaceService(db_path=db_path)
    ws = svc.add_workspace(str(root))

    real_lstat = os.lstat

    def _deny_child(path, *args, **kwargs):
        if Path(path) == child:
            raise PermissionError("Access denied")
        return real_lstat(path, *args, **kwargs)

    # Uninspectable entry during directory listing must fail closed (never skip/allow).
    with patch("app.tools.workspace.os.lstat", side_effect=_deny_child):
        with pytest.raises(WorkspacePathError) as exc_list:
            svc.list_directory(ws.workspace_id)
        assert str(tmp_path) not in str(exc_list.value)

        with pytest.raises(WorkspacePathError) as exc_prev:
            svc.preview_file(ws.workspace_id, "README.md")
        assert str(tmp_path) not in str(exc_prev.value)

    # Uninspectable ancestor during root validation must fail closed.
    def _deny_root(path, *args, **kwargs):
        if Path(path) == root:
            raise PermissionError("Ancestor access denied")
        return real_lstat(path, *args, **kwargs)

    with patch("app.tools.workspace.os.lstat", side_effect=_deny_root):
        with pytest.raises(WorkspacePathError) as exc_root:
            svc.add_workspace(str(root))
        assert str(tmp_path) not in str(exc_root.value)
