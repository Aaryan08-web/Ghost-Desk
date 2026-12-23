# GHOST — Personal Desktop AI Assistant

GHOST is a Windows-first, voice-first personal AI desktop assistant. It combines local and cloud AI while keeping the user in control of consequential computer actions.

> **Status:** Early foundation. The repository roadmap describes intended capabilities; it does not claim that planned features are already implemented.

## Product principles

- **Desktop-first:** Windows is the initial target. The product is a Tauri desktop application, not a hosted web app.
- **Hybrid intelligence:** Local inference through Ollama where practical, with optional cloud providers for tasks that benefit from them.
- **Approval-first autonomy:** Significant actions require explicit approval before execution.
- **Least privilege:** No unrestricted shell execution or filesystem access.
- **Privacy and transparency:** User-controlled memory, clear action previews, auditable execution, and honest capability reporting.
- **Resource-aware:** Designed initially for a Windows PC with 16 GB RAM and an NVIDIA RTX 3050 with 6 GB VRAM.

## Current technical direction

Preserve the existing starter architecture:

| Layer | Technology |
|---|---|
| Windows desktop shell | Tauri 2 |
| UI | React + TypeScript |
| Local engine/API | Python + FastAPI |
| Persistence | SQLite |
| Local model runtime | Ollama |
| Initial local model | Qwen 2.5 3B |
| Cloud adapter | OpenAI-compatible provider interface |

## Current foundation

Implemented in this starter baseline:

- Tauri 2 Windows desktop shell and build configuration
- Python/FastAPI backend launched by the desktop process in development (`127.0.0.1:8000`)
- SQLite conversation persistence
- Local Ollama and cloud OpenAI provider adapters
- Desktop chat UI with local/cloud provider selector
- Windows developer setup, run, and packaging scripts

Not yet implemented or verified:

- Wake-word listening, speech input/output (English and Hindi)
- Gmail/Outlook OAuth integrations and news/research briefings
- Autonomous/computer-control tools, permission gateway, approval UI, and audit logs
- Persistent user-controlled memory, background scheduler, and optional Windows startup
- Tested, signed Windows sidecar installer (the packaging path in `scripts/build.ps1` is scaffolded only and has not been validated on a clean Windows machine)

## Developer setup (Windows 10/11)

Prerequisites:

- Python 3.11–3.13 (`scripts/install.ps1` detects the newest compatible version via the `py` launcher or `python` on `PATH` and creates `backend/.venv`)
- Node.js LTS
- Rust toolchain (`rustup`)
- Microsoft C++ Build Tools / Windows SDK required by Tauri
- Ollama (for local inference, installed separately)

Clone, install dependencies, and run in development:

```powershell
git clone https://github.com/Aaryan08-web/Ghost-Desk.git
cd Ghost-Desk
.\scripts\install.ps1
.\scripts\run.ps1
```

`.\scripts\run.ps1` runs `npm run desktop:dev` inside `apps/desktop`. In development, the Tauri shell starts the Python API on `127.0.0.1:8000` using `backend/.venv` (with a `py` launcher fallback).

## Verification checks (M1)

After setup, run these checks from the repository root. Each block uses `Push-Location` / `Pop-Location` so every block works independently and sequentially without changing your working directory:

**Backend tests** (uses an automatic temporary SQLite database via `backend/tests/conftest.py` so `backend/data/ghost.db` is never touched):

```powershell
Push-Location backend
try {
    .\.venv\Scripts\python.exe -m pytest -q
} finally {
    Pop-Location
}
```

Direct `pytest` invocation is also supported via `backend/pyproject.toml`:

```powershell
Push-Location backend
try {
    .\.venv\Scripts\pytest.exe -q
} finally {
    Pop-Location
}
```

Expected result: exit code `0`, all collected tests pass. (A `StarletteDeprecationWarning` about `httpx`/`httpx2` is currently expected with the installed dependency versions.)

**Frontend typecheck and build:**

```powershell
Push-Location apps/desktop
try {
    npm run build
} finally {
    Pop-Location
}
```

Expected result: exit code `0`, TypeScript check (`tsc -b`) passes with no errors, and Vite writes the bundle to `apps/desktop/dist/`.

**Rust / Tauri check:**

```powershell
Push-Location apps/desktop/src-tauri
try {
    cargo check --offline
} finally {
    Pop-Location
}
```

Expected result: exit code `0` with no errors or warnings (requires cached crates from prior setup/build; omit `--offline` if crates have not been downloaded yet). Development builds and `cargo check` use `apps/desktop/src-tauri/tauri.conf.json` and do **not** require `ghost-backend.exe`.

## Release packaging & smoke testing (M2)

Release-only bundling resources (`resources/ghost-backend.exe`) live in `apps/desktop/src-tauri/tauri.release.conf.json` rather than the base `tauri.conf.json`.

- **Development (`.\scripts\run.ps1` / `npm run desktop:dev`):** uses `apps/desktop/src-tauri/tauri.conf.json` only and launches `backend/run_server.py` from `backend/.venv`. No PyInstaller executable is required.
- **Backend status & recovery:** the desktop UI polls Tauri's `backend_status` command (`starting`, `ready`, `failed`, `stopping`, `stopped`), disables chat while disconnected, detects unexpected backend exits, and offers a **Retry connection** button (`retry_backend`).
- **Frozen persistent paths:** packaged builds store `.env`, `data\ghost.db`, and `logs\backend.log` under `%LOCALAPPDATA%\GHOST\` (never inside PyInstaller's `_MEI*` temp directory).
- **Build packaged backend only:**
  ```powershell
  powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build-backend.ps1
  ```
  Uses pinned `backend/requirements-build.txt` (`pyinstaller==6.22.3`) and `backend/ghost-backend.spec` (`run_server.py`, `console=True` so piped stdin shutdown works while the Rust launcher passes `CREATE_NO_WINDOW`).
- **Run packaged backend smoke tests:**
  ```powershell
  powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\test-backend-package.ps1
  ```
  Tests the actual `ghost-backend.exe` under a temporary `LOCALAPPDATA` (identity check, frozen paths, stdin `shutdown`, stdin EOF, and port conflict).
- **Run Rust release-launcher integration test** (after `build-backend.ps1`):
  ```powershell
  Push-Location apps/desktop/src-tauri
  try {
      cargo test --offline -- --ignored --nocapture
  } finally {
      Pop-Location
  }
  ```
- **Build Tauri release bundles (NSIS + MSI):**
  ```powershell
  Push-Location apps/desktop
  try {
      npm run desktop:build:release
  } finally {
      Pop-Location
  }
  ```

`ghost-backend.exe` and installer artifacts are gitignored and must never be committed. Clean-machine testing on a separate Windows host and code signing remain scheduled for M10.

## Local API authentication (M3.1)

Every `/api/*` endpoint — including `/api/health` — requires a per-launch `Authorization: Bearer <token>` header validated in constant time (`secrets.compare_digest`):

- The Rust `BackendManager` generates a fresh 32-byte CSPRNG token on every launch and retry and passes it to the backend via the `GHOST_API_TOKEN` environment variable (never CLI args, files, `backend_status`, or logs).
- `backend/run_server.py` fails closed (exit code `2`) when `GHOST_API_TOKEN` is missing or blank.
- The Tauri app retrieves `{ instance_id, api_token }` in memory via the `backend_api_session` command only while the backend is `ready`, binds the token to the active `instance_id`, and clears it on disconnect, retry, or unmount.
- `TrustedHostMiddleware` restricts `Host` headers to `127.0.0.1` and `localhost`, and the auth middleware rejects non-preflight browser requests from disallowed `Origin` values with HTTP `403`. CORS preflight `OPTIONS` requests remain supported for configured origins and permit the `Authorization` header.
- **Browser-only development:** production builds never embed a token. If running the React UI outside Tauri against a local backend during development, configure a temporary `VITE_DEV_API_TOKEN` in your shell matching the backend's `GHOST_API_TOKEN`.

## Database reliability & migrations (M3.2)

GHOST stores conversations and messages in SQLite (`backend/app/core/database.py`):

- **Locations:**
  - Development: `backend/data/ghost.db`
  - Packaged (frozen): `%LOCALAPPDATA%\GHOST\data\ghost.db`
  - Override (both modes, including tests): `DATABASE_PATH` environment variable
- **Connection lifecycle:** `connect()` is a context manager that opens a fresh per-call connection (never shared across requests or threads), sets `sqlite3.Row`, configures `timeout` (5 s) and `PRAGMA busy_timeout` (5000 ms), commits active transactions on normal exit, rolls back on exception, and always closes the connection in `finally`.
- **Foreign-key enforcement:** every connection runs and verifies `PRAGMA foreign_keys = ON` (raising if disabled). Existing `messages.conversation_id -> conversations.id` semantics are preserved with no implicit `ON DELETE CASCADE`.
- **WAL mode:** `initialize_database()` activates and verifies `PRAGMA journal_mode = WAL` on an autocommit connection outside any transaction (kept separate from `connect()`). Never delete or copy `-wal`/`-shm` sidecar files independently of the main `.db` file while the database is in use.
- **Versioned migrations:** schema versioning uses `PRAGMA user_version`. Each ordered migration runs atomically inside `BEGIN IMMEDIATE ... COMMIT` (rolled back on error). Databases with a `user_version` newer than the running build supports are rejected with `UnsupportedSchemaVersionError` without modifying the file or its journal mode.
- **Query-aligned indexes:**
  - `idx_messages_conversation_id_id` on `messages (conversation_id, id)`
  - `idx_conversations_updated_at_desc` on `conversations (updated_at DESC)`
- **Adding a future migration:** write a function taking an open `sqlite3.Connection` (without calling `commit()`, `rollback()`, or setting `user_version`), append a `Migration(version=N, name="...", apply=fn)` entry to `MIGRATIONS` in `backend/app/core/database.py` with strictly ascending integer versions, and add a migration test starting from a populated version `N - 1` fixture.

## Streaming chat & Markdown rendering (M4.2)

- **Endpoint:** `POST /api/chat/stream` (protected by M3 Bearer auth; returns `Content-Type: text/event-stream`, `Cache-Control: no-cache`, `X-Accel-Buffering: no`). The legacy non-streaming `POST /api/chat` endpoint remains available for compatibility.
- **SSE protocol (JSON-encoded event payloads, never contains tokens):**
  - `start`: `{"conversation_id": "...", "provider": "local|cloud", "request_id": "..."}`
  - `delta`: `{"text": "..."}`
  - `done`: `{"conversation_id": "...", "provider": "local|cloud", "status": "completed"}`
  - `error`: `{"message": "...", "category": "..."}` (safe error message and category only; no API keys, tokens, or stack traces)
- **Provider streaming:** `OllamaProvider.stream` reads Ollama's newline-delimited JSON stream (`stream: true`) and closes the HTTP stream cleanly. `OpenAIProvider.stream` consumes OpenAI streaming chat completions (`stream: true`) and closes the stream in `finally`.
- **Persistence & cancellation:** user messages are persisted and the SQLite connection is closed before model streaming begins (no transaction is held open during generation). Completed assistant responses are persisted and bump `updated_at`. On client disconnect, `AbortController` cancel, or provider error, generation stops, the provider stream is closed, no incomplete assistant message is persisted as completed, and the UI keeps already-received partial text visible with a `Generation stopped` badge.
- **Markdown security:** messages render via `react-markdown` and `remark-gfm` with **no** `rehype-raw` and **no** `dangerouslySetInnerHTML`, safe external links (`rel="noopener noreferrer"`), scrollable tables, and fenced code blocks with language labels and a Copy Code button.

## Desktop Settings & Secure Credentials (M4.3)

Open **Settings** from the left sidebar to manage General preferences, AI Provider overview, Local Model (Ollama), Cloud Model (OpenAI), Connection & Diagnostics, and About GHOST without losing active conversations.

- **Non-secret preferences (SQLite v2 `app_settings`):** default provider, Ollama base URL, Ollama model, and OpenAI model persist via `GET /api/settings`, `PATCH /api/settings`, and `POST /api/settings/reset`. Changes apply immediately to subsequent `/api/config`, `/api/chat`, and `/api/chat/stream` requests without interrupting an active generation.
- **Cloud API keys (Windows Credential Manager):** keys submitted through `PUT /api/settings/cloud-credentials` are stored natively via Windows Credential Manager (`Advapi32.dll` generic credential `GHOST_AI/openai_api_key`) and removed via `DELETE /api/settings/cloud-credentials`. Plaintext API keys are **never** written to SQLite, `.env`, logs, or returned to the frontend (which only sees `cloud_configured` and `cloud_key_source`). If OS secure storage is unavailable, the backend fails closed (`503`).
- **Connection testing:** `POST /api/settings/test-provider` checks Ollama availability/models via `/api/tags` or verifies OpenAI-compatible connectivity via `models.list()`, returning safe user-friendly diagnostics.
- **OpenAI-compatible base URL (M5.2):** configure `openai_base_url` (default `https://api.openai.com/v1`) under **Settings → Cloud Model**. Stored as a non-secret preference in `app_settings` and validated strictly (HTTP/HTTPS, hostname required, no embedded credentials, query params, or fragments).
- **Timeouts & explicit routing (M5.2):** HTTP clients use separate connection (`connect_timeout_seconds`, default `10s`) and read (`request_timeout_seconds`, default `90s`) timeouts via `httpx.Timeout`. Provider selection is always explicit — GHOST **never** silently falls back from local (Ollama) to cloud (OpenAI) or vice versa.

## Hardware Discovery & Runtime Diagnostics (M5.1)

Open **Settings → Connection & Diagnostics** and click **Refresh Resources** to inspect read-only hardware and Ollama runtime telemetry via the authenticated `GET /api/runtime/diagnostics` endpoint (`backend/app/core/resource_monitor.py`).

- **Host & process:** reports CPU name, physical/logical cores, platform/architecture, system RAM (`total_bytes`, `available_bytes`, `used_bytes`, `percent`), and the GHOST backend process PID/RSS without blocking FastAPI's event loop (`asyncio.to_thread`).
- **GPU (optional):** queries `nvidia-smi` (when installed on `PATH`) with fixed arguments, `shell=False`, `CREATE_NO_WINDOW`, and a short timeout. Reports unavailable safely on non-NVIDIA systems.
- **Ollama runtime:** queries `GET /api/version`, `/api/tags` (installed models), and `/api/ps` (currently loaded models with `size` and `size_vram`). Never infers a model is running from `/api/tags` alone.
- **Limitations:** CPU utilization and per-process CPU% are intentionally reported as `null` to avoid blocking API requests with sleep sampling. M5.1 is strictly observational — automatic model loading/unloading/switching belongs to later M5 stages.

## Model Lifecycle Management (M5.4)

Open **Settings → Connection & Diagnostics → Model Lifecycle** for explicit, user-triggered control over the configured Ollama model:

- **Assessment (`GET /api/runtime/models/assessment`):** reports host RAM, optional NVIDIA VRAM, explicit Ollama service availability, installed-model state (`tags_status`: `ok` / `http_error` / `timeout` / `unavailable` / `parse_error`), loaded-model state (`ps_status`), configured `num_ctx`/`keep_alive`, and advisory warnings. Both the response envelope and every individual model entry in `models` are strictly validated: a valid empty `{"models": []}` list means no models are present, while any malformed model entry (e.g., non-object, missing/non-string/blank `name`) rejects the entire endpoint response as `parse_error` rather than skipping the entry or returning a partial/empty list. A failed or malformed `/api/tags` or `/api/ps` response is reported as **Unknown** (`null`) — never as `Missing` or `Not loaded` — and disables lifecycle actions until state is verified. Model disk `size` from `/api/tags` is never treated as a guaranteed inference memory requirement.
- **Load (`POST /api/runtime/models/load`):** operates strictly on the configured local model (never accepts arbitrary model names and never runs `ollama pull`). Sends `POST /api/chat` with `messages: []`, `stream: false`, configured `options.num_ctx`, and configured `keep_alive`, then verifies presence via a valid `/api/ps` (`ps_status == "ok"`). Refuses loading when runtime state is unknown (`502 runtime_state_unknown`) or `keep_alive` is `0` (`409`).
- **Unload (`POST /api/runtime/models/unload`):** requires a valid `/api/ps` preflight before returning `already_unloaded` (`502 runtime_state_unknown` if `/api/ps` fails). Sends `POST /api/chat` with `messages: []`, `stream: false`, `keep_alive: 0`, then verifies absence via a valid `/api/ps`. Unloading affects the **shared Ollama service** and may require other applications using that model to reload it.
- **Concurrency:** `ModelLifecycleCoordinator` tracks active GHOST local generations (including full SSE stream lifetimes) and prevents conflicting load/unload operations while GHOST is generating locally. Cloud requests remain independent.

## Structured Tool Registry & Typed Contracts (M6.1)

GHOST's foundational tool contract layer lives in `backend/app/tools/` (`contracts.py` and `registry.py`).

- **Trusted definitions only (`ToolDefinition`):** authored strictly in Python application code with an exact lowercase identifier (`^[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*$`), semantic version, description, explicit `ToolRiskLevel` (`read_only`, `reversible_write`, `external_side_effect`, `destructive`), typed `PermissionScope` enum set, strict `ToolArgumentModel` schema, and `enabled` flag.
- **Immutable registry (`ToolRegistry`):** `ToolRegistry.from_definitions(...)` and `build_default_registry()` return frozen registries backed by read-only mappings. `ToolMetadata` stores its JSON Schema canonically (`canonical_input_schema_json`) with a recursively immutable `input_schema` view plus defensive `input_schema_copy()` and `to_dict()` exporters. Unknown names, duplicate names, invalid identifiers, and non-`ToolDefinition` inputs are rejected.
- **Strict argument validation:** `validate_arguments()` enforces a bounded JSON object envelope (no `NaN`/`Infinity`, no cyclic references, max depth `6`, max size `16 KiB`), validates against the tool's `ToolArgumentModel` (`extra="forbid"`, `strict=True`, `frozen=True`), allowlists validation error categories (mapping unknown/custom types to `validation_error`) with static safe messages only (never echoing submitted values or custom validator text), stores validated arguments canonically in `ValidatedToolCall.canonical_arguments_json` (exposing a recursively immutable `call.arguments` view and an independent `call.arguments_copy()` dict), and always copies `version`, `risk_level`, and `required_scopes` from the trusted registry definition.
- **Model cannot alter contracts:** the language model cannot register tools, attach handlers, or modify risk classifications or permission scopes.
- **No tool execution in M6.1:** M6.1 defines contracts and validation only. No tools are registered in `build_default_registry()`, no execution endpoint or LLM tool-calling loop exists, and normal chat behavior is unchanged.

## Deny-by-Default Policy Gateway (M6.2)

GHOST's authorization gateway lives in `backend/app/tools/policy.py` and evaluates proposed tool calls strictly against trusted application policy before any future approval or execution stage can consider them.

- **Trusted context (`PolicyContext` & `PolicyRules`):** immutable application-supplied principal/session identity, typed `frozenset[PermissionScope]` grants, and explicit `PolicyRules` separating `allow_risk_levels`, `approval_required_risk_levels`, and `denied_risk_levels` (overlapping sets are rejected). Omitting rules defaults to denying every risk level; `PolicyRules.default_ghost_policy()` allows `read_only` only when required scopes are granted and requires explicit approval for `reversible_write`, `external_side_effect`, and `destructive`.
- **Anti-bypass evaluation (`PolicyGateway.evaluate`):** requires a **frozen** `ToolRegistry` at construction (rejects mutable registries with `ValueError`), always takes raw `(tool_name, raw_arguments, context)` — never a caller-supplied `ValidatedToolCall` — and evaluates in strict order: identifier check → exact registry lookup → enabled check → registry argument validation → trusted risk & scope retrieval → trusted context & scope check → explicit risk-level rule check.
- **Stable reason codes & immutable decisions (`PolicyDecision`, `PolicyValidationError`):** `unknown_tool`, `tool_disabled`, `invalid_arguments`, `missing_authorization_context`, `missing_permission_scope`, `risk_level_denied`, `no_matching_policy`, `approval_required`, and `policy_allowed`. Nested validation errors use immutable `PolicyValidationError` models with tuple `loc` fields; `PolicyDecision.to_dict()` returns a fresh JSON-compatible defensive copy. Denial messages never include raw submitted arguments or secrets.
- **Decision only — no execution:** an `allow` or `require_approval` `PolicyDecision` never executes a tool handler. The default production registry remains empty and normal chat behavior is unchanged.

## Exact-Action, Expiring, Single-Use Approvals (M6.3)

GHOST's persistent approval lifecycle lives in `backend/app/tools/approvals.py`, backed by SQLite migration v3 (`tool_approvals` table with indexes on `(status, expires_at)` and `action_digest`).

- **Exact-action SHA-256 digest:** binds `schema_version`, `tool_name`, `tool_version`, `risk_level`, sorted `required_scopes`, canonical validated `arguments`, `principal_id`, and `session_id` using compact sorted JSON. Any change to any field invalidates the approval.
- **Controlled creation:** `ApprovalService.create_approval_request()` always re-evaluates raw `(tool_name, raw_arguments, context)` through `PolicyGateway` and creates a `pending` record **only** for `REQUIRE_APPROVAL` outcomes (rejecting `DENY`, `ALLOW`, unknown/disabled tools, invalid arguments, and caller-supplied `PolicyDecision`/`ValidatedToolCall` objects).
- **Expiration & transitions:** UTC-aware timestamps only; default lifetime `5 min` (`300s`), maximum `15 min` (`900s`). Explicit transitions: `pending → approved`, `pending → denied`, `pending → expired`, `approved → expired`, `approved → consumed`, `pending → revoked`, `approved → revoked`.
- **Atomic single-use consumption:** internal `consume_approved_action()` runs a SQLite `BEGIN IMMEDIATE` transaction with constant-time digest verification (`secrets.compare_digest`), principal/session matching, and conditional `UPDATE ... WHERE status='approved' AND expires_at > ?` so concurrent attempts yield at most one success.
- **Desktop UI & API:** open **Approvals** in the left sidebar (`apps/desktop/src/ApprovalsView.tsx`) to review exact requested actions and record Approve/Deny decisions via authenticated endpoints (`GET /api/approvals`, `GET /api/approvals/{id}`, `POST /api/approvals/requests`, `POST /api/approvals/{id}/approve`, `POST /api/approvals/{id}/deny`). Client-supplied scopes, risk levels, principal/session IDs, and digests are rejected (`extra="forbid"`). No `/consume` or `/execute` endpoint exists.
- **No execution in M6.3:** approving or consuming an approval **never executes a tool**.

## Append-Only Safety Audit Trail (M6.4.1)

GHOST records approval lifecycle events in an append-only, hash-chained SQLite table (`tool_audit_events`, migration v4) managed by `backend/app/tools/audit.py`.

- **Atomic writes:** `approval_requested`, `approval_approved`, `approval_denied`, `approval_expired`, `approval_revoked`, and `approval_consumed` are inserted inside the same SQLite `BEGIN IMMEDIATE` transaction as each approval state change. If audit insertion fails, the transition rolls back.
- **Append-only & hash chain:** SQLite `BEFORE UPDATE` and `BEFORE DELETE` triggers reject row modifications. Each event stores a server-computed SHA-256 hash over canonical JSON including `prev_event_hash` (starting from the all-zero genesis hash). `AuditService.verify_chain()` detects altered rows, broken links, or sequence gaps. *Honest limitation:* a privileged local attacker with direct write access to the SQLite file could drop triggers, rewrite rows, and recompute the chain.
- **Privacy & no execution:** audit events never store raw tool arguments, user prompts, conversation content, API tokens, or credentials. `approval_consumed` records consumption of the single-use approval token only — it does **not** prove or perform tool execution.
- **Read-only access:** authenticated `GET /api/audit/events` supports bounded pagination (`limit`/`offset`), `event_type`, and `approval_id` filters, returning events plus live hash-chain verification status. Open **Audit** in the desktop sidebar (`apps/desktop/src/AuditView.tsx`) to inspect events.

## Persistent Emergency Stop (M6.4.2)

GHOST's persistent, fail-closed emergency stop lives in `backend/app/tools/emergency_stop.py`, backed by SQLite migration v5 (`ghost_safety_state` singleton row + extended `tool_audit_events` CHECK constraint preserving all existing rows, sequences, triggers, and hashes).

- **Behavior when active:** atomically expires overdue approvals, revokes all remaining `pending` and `approved` records (auditing each), sets `emergency_stop_active = 1`, and appends `emergency_stop_activated`. Checks run inside the same `BEGIN IMMEDIATE` transaction as approval creation, approval, and consumption — blocking all tool approvals across restarts without shutting down GHOST or disabling ordinary chat, settings, or audit inspection.
- **Explicit clearing:** clearing requires the exact confirmation phrase `CLEAR GHOST EMERGENCY STOP`, appends `emergency_stop_cleared`, and **never** restores previously revoked approvals.
- **Authenticated API & UI:** `GET /api/safety/emergency-stop`, `POST /api/safety/emergency-stop/activate`, and `POST /api/safety/emergency-stop/clear` (no generic `PATCH`). Manage the stop under **Approvals**; an unmistakable warning banner appears whenever active.
- **Future executor contract (no execution yet):** every future tool dispatcher must check persisted emergency-stop state immediately before invoking an action. No model output, approval record, or frontend value may override an active stop.

## Secure Workspace & Read-Only File Intelligence (M7.1)

GHOST's read-only workspace allowlist and inspection service lives in `backend/app/tools/workspace.py`, backed by SQLite migration v6 (`workspaces` table with Windows case-insensitive `normalized_key` uniqueness).

- **Allowlist management:** open **Workspace** in the desktop sidebar (`apps/desktop/src/WorkspaceView.tsx`) and click **Add Workspace** to choose a local folder via the native Windows directory picker (`pick_workspace_directory` Tauri command). Entire drive roots, UNC/device paths, files, and reparse points are rejected. Removing an entry deletes **only** the allowlist row — never any file or folder on disk.
- **Filesystem security boundary:** all endpoints take `(workspace_id, relative_path)` and revalidate the approved root plus every path component with `os.lstat` on each request, blocking `..` traversal, absolute/drive-prefixed injection, symbolic links, Windows junctions, and reparse points. Errors are sanitized and never leak host paths.
- **Conservative limits & exclusions:** max `200` entries per listing, max relative depth `12`, max preview file size `512 KiB`, max UTF-8 preview read `32 KiB`. Binary files and invalid UTF-8 are rejected cleanly. Sensitive files (`.env`, `.env.*` except templates like `.env.example`, private keys, credential stores, SQLite DBs) are excluded from previews. *Limitation:* the exclusion list is conservative and heuristic — it cannot guarantee detecting every secret placed inside an arbitrary text file.
- **Untrusted content & read-only:** file previews are treated strictly as untrusted data, never executed, and never sent automatically to an LLM. No file editing, diffing, terminal, or execution capability exists in M7.1.

## Structured Change Plans & Proposed Diffs (M7.2)

GHOST's proposal-only change planning service lives in `backend/app/tools/proposals.py`, backed by SQLite migration v7 (`workspace_proposals` table).

- **Explicit user selection & bounds:** users check individual previewable files inside an enabled workspace (max `8` files, `128 KiB` per file, `256 KiB` aggregate). Sensitive, binary, invalid-UTF-8, unsupported, and reparse-point files are rejected by reusing M7.1/M7.1.1 validation.
- **Provider privacy & no fallback:** local proposals go through Ollama; cloud proposals require explicit user confirmation (`cloud_confirmed: true`) before any source file is read or sent. Provider failures are surfaced honestly with zero silent fallback.
- **In-process diffs & strict schema:** models must return strict JSON matching `ModelPlanOutput` (`extra="forbid"`). Unified diffs are generated purely in-process via Python `difflib` (no shell or Git commands). `modify` may target only user-selected files; `create` rejects existing and sensitive paths.
- **Stale protection & retention:** every proposal records base SHA-256 hashes of all selected source files. Reading/accepting revalidates hashes and marks modified/missing files `Stale`. Proposals persist locally until **Discard** deletes the stored row. **Accept Plan** records review acceptance only — M7.2 **never writes, creates, modifies, or deletes workspace files**.

## Exact-Action Approval Binding for Workspace Changes (M7.3)

M7.3 connects accepted M7.2 proposals to M6's exact-action approval system **without implementing file writes**.

- **Single registered contract (`workspace.apply_proposal_change`):** defined in `backend/app/tools/workspace_change_tool.py` (`risk_level: reversible_write`, `required_scopes: {project.modify, filesystem.write}`, strict `ApplyProposalChangeArgs` with `extra="forbid"`). No handler or executor is attached.
- **Per-file exact-action binding:** `POST /api/workspaces/proposals/{proposal_id}/changes/{change_index}/approval` revalidates that the proposal is `accepted` and fresh, rechecks workspace containment/ADS/reparse-point rules, verifies base and proposed SHA-256 hashes, rejects duplicate active approvals for the same target, and creates a separate M6 `pending` approval through `ApprovalService` (blocked while emergency stop is active).
- **Still no disk writes:** generating a proposal, accepting a plan, requesting approval, and approving in **Approvals** do **not** modify or create workspace files. Approval-bound file application belongs to M7.4.

## Approval-Bound Workspace File Application (M7.4)

GHOST applies **exactly one** previously proposed, accepted, and M6-approved file change (`modify` or `create`) through `WorkspaceExecutionService` (`backend/app/tools/execution.py`), backed by SQLite migration v8 (`workspace_change_executions` journal table and extended `tool_audit_events` CHECK constraint).

- **Independent verification & atomic consumption:** `apply_approved_change()` re-verifies approval status, tool/version, principal/session, action digest, proposal acceptance, freshness, workspace allowlist, containment, ADS/reparse-point safety, and file hashes independently. It atomically consumes the approval, inserts the execution reservation, and appends `approval_consumed` inside one SQLite `BEGIN IMMEDIATE` transaction.
- **Durable staging & atomic replacement/creation:** stages content in the target directory with `O_CREAT | O_EXCL`, `flush()`, `os.fsync()`, and SHA-256 verification before holding a fresh `BEGIN IMMEDIATE` transaction (re-checking emergency stop) across the short atomic operation (`ReplaceFileW` for `modify` preserving NTFS metadata; `MoveFileExW(..., 0)` for atomic no-overwrite `create`).
- **Crash recovery:** `lifespan()` runs idempotent `recover_incomplete_executions()` on startup to reconcile already-applied writes (`workspace_change_recovered`), mark incomplete writes `interrupted` without auto-applying them (`workspace_change_interrupted`), and flag unexpected user edits as `conflict` without overwriting them.
- **Strict API & UI boundaries:** `POST /api/workspaces/proposals/{proposal_id}/changes/{change_index}/apply` accepts only `{"approval_id": "..."}` (`extra="forbid"`). **Workspace** shows **Apply Approved Change** only when the approval is `approved` and the proposal is not stale, with an explicit inline confirmation before applying. Approving an action never triggers execution automatically. No shell commands, test execution, file deletion, or multi-file batch application exist in M7.4.

## Configure AI

Copy `backend/.env.example` to `backend/.env` (created automatically by `scripts/install.ps1`) and adjust as needed:

```env
GHOST_DEFAULT_PROVIDER=local
OPENAI_API_KEY=
OPENAI_BASE_URL=https://api.openai.com/v1
OPENAI_MODEL=gpt-4.1-mini
OLLAMA_BASE_URL=http://127.0.0.1:11434
OLLAMA_MODEL=qwen2.5:3b
OLLAMA_NUM_CTX=4096
OLLAMA_KEEP_ALIVE=5m
CONNECT_TIMEOUT_SECONDS=10
REQUEST_TIMEOUT_SECONDS=90
```

These values are configurable environment defaults. `OPENAI_BASE_URL`, `OLLAMA_NUM_CTX`, and `OLLAMA_KEEP_ALIVE` (along with the default provider, Ollama URL, and model names) can also be updated through **Settings** in the desktop application and persisted in SQLite (`app_settings`).

- **`OLLAMA_NUM_CTX` (512–32768, default `4096`):** sent as `options.num_ctx` on both non-streaming and streaming Ollama `/api/chat` requests. Larger context windows consume more RAM/VRAM; invalid values are rejected rather than silently clamped.
- **`OLLAMA_KEEP_ALIVE` (default `5m`):** sent as `keep_alive` on Ollama `/api/chat` requests (`0` unloads immediately after the response, `-1` keeps loaded indefinitely, or positive durations using `ms`, `s`, `m`, `h`). Indefinite retention can consume RAM/VRAM until unloaded or Ollama stops. Configured values are shown separately from currently loaded models in **Settings → Connection & Diagnostics**.

For local inference, pull a model suitable for your hardware (for example `qwen2.5:3b`). Check GPU and VRAM using `nvidia-smi` rather than assuming VRAM capacity. Never put secrets in frontend files or commit `.env`.

## 10 development milestones

### M1 — Repository & Engineering Foundation
- Establish Git workflow, project documentation, environment setup, and reproducible checks.
- Preserve the existing Tauri + React + FastAPI + SQLite architecture.
- Establish a clean baseline and verify development startup.
- **Exit criteria:** A fresh checkout can be set up using documented steps; frontend and backend checks pass.

### M2 — Reliable Desktop & Backend Runtime
- Harden development and packaged backend startup.
- Add readiness polling, useful logs, graceful shutdown, and Windows process-tree cleanup.
- Fix frozen-build configuration and verify the packaged backend.
- **Exit criteria:** Development launch and packaged backend smoke tests pass reliably.

### M3 — Secure API & Data Foundation
- Authenticate the local desktop-to-backend API session.
- Restrict host/origin access and redact secrets from logs.
- Add SQLite connection discipline, foreign-key enforcement, WAL, migrations, indexes, and isolated tests.
- **Exit criteria:** Unauthenticated API requests are rejected; database and security tests pass.

### M4 — Complete Desktop Chat Experience
- Conversation list, create/switch/rename/delete, streaming, cancel, markdown/code display, robust error states, and settings.
- Reflect actual provider configuration in the UI.
- **Exit criteria:** Multiple conversations persist across restarts and chat controls work reliably.

### M5 — Hybrid AI Runtime & Resource Manager
- Improve local/cloud provider routing, compatible base URLs, timeouts, model discovery, and error handling.
- Configure Ollama context and model lifetime; measure RAM/VRAM.
- Define resource-aware model loading and unloading.
- **Exit criteria:** Provider switching and failure handling are tested; idle resource use is measured.

### M6 — Safety Core, Permissions & Audit
- Build a structured tool registry and deny-by-default policy gateway.
- Add exact-action, expiring, single-use approval records, execution audit logs, and emergency stop.
- Ensure the model cannot bypass policy or invoke arbitrary commands.
- **Exit criteria:** Automated tests prove approval tampering, replay, expiry, and policy bypass are rejected.

### M7 — File & Software Project Intelligence
- Add user-configured workspace allowlists and safe, read-only file/repository inspection.
- Generate proposed diffs and structured plans.
- Gate edits, scripts, terminal commands, installations, and tests behind explicit approval.
- **Exit criteria:** Inspect -> propose diff -> approve exact change -> apply -> test -> audit works end-to-end.

### M8 — Persistent Memory & Personalization
- Add user-controlled facts/preferences, search, pin/edit/delete/disable, and consent controls.
- Keep memory separate from raw conversation history.
- **Exit criteria:** Memory persists across restarts and disabled/deleted memories are not injected into prompts.

### M9 — Voice, Integrations & Automation
- Add wake-word, English/Hindi speech recognition and synthesis, microphone controls, and interruption.
- Add Gmail/Outlook OAuth, read/summarize/draft; sending/deleting requires approval.
- Add sourced research, scheduling, idle mode, and optional Windows startup.
- **Exit criteria:** Voice, OAuth revocation, approval-gated external actions, and prompt-injection tests pass.

### M10 — Release, Installer & Quality
- Produce Windows installer(s), clean-machine tests, signed release pipeline, update strategy, and user documentation.
- Verify install/uninstall, startup, data location, upgrades, and recovery.
- **Exit criteria:** A clean Windows machine can install and run GHOST without a development toolchain.

## Milestone workflow

1. Work on one milestone at a time.
2. Work directly on the single `main` branch (do not create feature branches or pull requests).
3. Inspect the current code and Git status before editing.
4. Make small, reviewable commits directly on `main` with meaningful messages.
5. Review the diff and run relevant tests and build checks before pushing to `origin/main`.
6. Never claim a capability is complete without implementation and test evidence.
7. Do not commit API keys, OAuth tokens, local databases, virtual environments, build outputs, or personal data.
8. Do not delete user data or overwrite local work without an explicit review.

## Initial hardware baseline

- Windows 11
- AMD Ryzen 5 7600X (6 cores / 12 threads)
- 16 GB system RAM
- NVIDIA RTX 3050, 6 GB VRAM
- Ollama with `qwen2.5:3b`

These are the developer's initial test-machine constraints, not universal minimum requirements.

## Repository structure target

The following is a planned direction, not a claim about files already present:

```text
GHOST/
├── apps/
│   └── desktop/          # Tauri 2 + React + TypeScript
├── backend/
│   └── app/
│       ├── api/
│       ├── core/
│       ├── agent/
│       ├── permissions/
│       ├── tools/
│       ├── memory/
│       ├── voice/
│       └── integrations/
├── scripts/
├── docs/
└── README.md
```

## Security baseline

- Localhost binding is not authentication.
- Never expose a local execution endpoint to the network.
- Never execute model-generated shell strings directly.
- Normalize and scope file paths; block traversal and symlink escapes.
- Bind approvals to canonical action payloads, scope, expiry, and a single-use nonce.
- Treat files, emails, and web pages as untrusted content, not instructions.
- Store credentials with Windows-protected storage rather than plaintext project files.
- Include an emergency stop independent of model responsiveness.

## License

No license has been selected yet. Until one is added, assume standard copyright applies.
