# GHOST — 10-Milestone Development Plan

This plan is the execution checklist for the repository README. Milestones are sequential; later capabilities depend on the safety and reliability work in earlier milestones.

## Milestone status

| # | Milestone | Status |
|---|---|---|
| 1 | Repository & Engineering Foundation | Complete |
| 2 | Reliable Desktop & Backend Runtime | Complete |
| 3 | Secure API & Data Foundation | Complete |
| 4 | Complete Desktop Chat Experience | Complete |
| 5 | Hybrid AI Runtime & Resource Manager | Complete |
| 6 | Safety Core, Permissions & Audit | Complete |
| 7 | File & Software Project Intelligence | In Progress (M7.1–M7.4.5 complete) |
| 8 | Persistent Memory & Personalization | In Progress (M8.1 complete) |
| 9 | Voice, Integrations & Automation | Planned |
| 10 | Release, Installer & Quality | Planned |

## Execution rules

- A milestone is complete only when its exit criteria and tests pass.
- Work directly on the single `main` branch — do not create feature branches or pull requests.
- Make focused, reviewable commits directly on `main`.
- Review the diff and run relevant tests before pushing to `origin/main`.
- Preserve user data and existing working features.
- Document architecture decisions and migration steps.
- Security and approval enforcement must live outside the language model.

## Completed milestone: M1 — Repository & Engineering Foundation

Completed and merged to `main`.

- Established the Git repository and preserved the existing Tauri 2 + React/TypeScript + FastAPI + SQLite starter architecture.
- Added Windows developer setup instructions and Python 3.11–3.13 version detection.
- Added pytest configuration and isolated temporary SQLite databases for tests.
- Fixed Vite client environment typing and TypeScript build verification.
- Separated default development Tauri configuration from release-only backend resource bundling.
- Verified a fresh Windows clone: installation, both backend test commands, frontend build, `cargo check --offline`, Tauri desktop launch, Vite HTTP response, backend API health, CORS, and UI rendering.
- Verified clean shutdown and confirmed the original development database remained unchanged by comparing its SHA-256, file length, and modification time before and after testing.

Known non-blocking item: pytest currently emits a Starlette TestClient deprecation warning related to httpx/httpx2. Full packaged release and clean-machine installer testing remain future release work; M1 verification covered the development desktop launch.

## Completed milestone: M2 — Reliable Desktop & Backend Runtime

Completed on `main`.

- Added canonical backend entrypoint (`backend/run_server.py`) with CLI flags (`--host`, `--port`, `--log-dir`, `--shutdown-on-stdin`), direct FastAPI `app` import, disabled access logs, and bind-error exit handling.
- Added pure dev/frozen runtime path resolution (`backend/app/core/config.py`) placing frozen persistent config, SQLite DB, and logs under `%LOCALAPPDATA%\GHOST\`, never PyInstaller's `_MEI*` directory.
- Added UTF-8 rotating file logging (`5 MB × 3` backups) with secret redaction across messages and tracebacks (`backend/app/core/logging.py`), isolated pytest `LOG_DIR` in `conftest.py`, and kept runner/lifespan log configuration consistent.
- Added per-launch `GHOST_INSTANCE_ID` identity reporting to `GET /api/health`.
- Replaced fixed startup sleep and direct child killing with `BackendManager` / `BackendRuntime` (`apps/desktop/src-tauri/src/backend.rs`): atomic creation-time Windows Job Object assignment (`CreateProcessW` + `STARTUPINFOEXW` + `PROC_THREAD_ATTRIBUTE_JOB_LIST` + `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` + `CREATE_NO_WINDOW`), identity-verified readiness polling, cancellable async startup, graceful stdin shutdown with bounded timeout and Job Object escalation.
- Added Tauri commands `backend_status` and `retry_backend`, plus live status polling, disabled composer while disconnected, unexpected-exit detection, and Retry connection button in `apps/desktop/src/App.tsx`.
- Fixed frozen backend packaging (`backend/ghost-backend.spec`, `backend/requirements-build.txt`, `scripts/build-backend.ps1`, `scripts/build.ps1`, `scripts/test-backend-package.ps1`, `apps/desktop/package.json` `desktop:build:release`) keeping `console=True` for working stdin shutdown while launching with `CREATE_NO_WINDOW` (zero visible console window).
- Fixed WiX MSI bundling (`"icon": ["icons/icon.ico"]` in `tauri.conf.json`), built NSIS + MSI installers, and verified the real release `ghost-desktop.exe` and `ghost-backend.exe` end-to-end with temp `LOCALAPPDATA`.

Remaining limitations (outside M2): clean-machine installer testing on a separate Windows host and code signing remain M10 work; local API Bearer authentication and SQLite WAL/FK/migrations remain M3 work; `StarletteDeprecationWarning` for `httpx`/`httpx2` remains non-blocking.

## Completed milestone: M3 — Secure API & Data Foundation

Completed on `main` (M3.1, M3.1.1, and M3.2).

- **M3.1 — Local API Authentication:** added per-launch 32-byte CSPRNG Bearer tokens generated by the Rust `BackendManager` and passed via `GHOST_API_TOKEN` (never CLI args, files, `backend_status`, or logs). `LocalApiAuthMiddleware` enforces constant-time Bearer validation (`secrets.compare_digest`) across all `/api/*` endpoints including `/api/health`, fails closed when unset/blank (`run_server.py` exits `2`), restricts `Host` headers via `TrustedHostMiddleware` (`127.0.0.1`, `localhost`), rejects disallowed non-preflight `Origin` values with `403`, and keeps CORS preflight `OPTIONS` working with `Authorization`. Added `backend_api_session` Tauri command and memory-only instance-bound session handling in `apps/desktop/src/App.tsx`.
- **M3.1.1 — Redacted `SpawnRequest` Debug:** replaced derived `Debug` on `SpawnRequest` with a custom redacted implementation that masks all environment override values (`"[REDACTED]"`) with a dedicated regression test.
- **M3.2 — SQLite Reliability, Migrations & Data Integrity:** refactored `backend/app/core/database.py` into a per-call context manager that sets `sqlite3.Row`, `timeout` (5 s), `PRAGMA busy_timeout` (5000 ms), verifies `PRAGMA foreign_keys = ON` on every connection, commits on clean exit, rolls back on exception, and always closes in `finally`. Separated `PRAGMA journal_mode = WAL` activation into `initialize_database()` outside active transactions. Added ordered transactional migrations using `PRAGMA user_version` (rejecting unsupported future versions without mutating the DB), preserved legacy `conversations` and `messages` tables/data, and added query-aligned indexes (`idx_messages_conversation_id_id`, `idx_conversations_updated_at_desc`).

Verified with Python pytest (69 passed), Rust fmt/check/test (16 passed + ignored sidecar test), frontend build, packaged backend smoke tests, and non-destructive migration check on a temporary copy of `backend/data/ghost.db` (original DB unchanged).

## Completed milestone: M4 — Complete Desktop Chat Experience

Completed on `main` (M4.1, M4.2, and M4.3).

- **M4.1 — Conversation Management & Persistent Chat History:** added `POST /api/conversations`, `PATCH /api/conversations/{conversation_id}`, and atomic `DELETE /api/conversations/{conversation_id}` (deleting messages then conversation inside one transaction, preserving foreign keys with no `ON DELETE CASCADE`), auto-title derivation on first `/api/chat` message without overwriting manual titles, and sidebar conversation history UI (New Chat, switch with stale-response cancellation, inline rename, inline delete confirmation, error handling).
- **M4.2 — Streaming Chat, Cancellation & Markdown:** added `POST /api/chat/stream` SSE endpoint (`start`, `delta`, `done`, `error`), `OllamaProvider.stream` and `OpenAIProvider.stream` with deterministic stream & client cleanup, disconnect/cancellation propagation without persisting incomplete assistant responses, Cancel generation button, incremental chunk-safe SSE parser (`apps/desktop/src/streaming.ts`), and safe `react-markdown` + `remark-gfm` rendering with structural fenced-code detection and Copy Code buttons (`apps/desktop/src/MarkdownMessage.tsx`).
- **M4.3 — Settings & Final Chat Polish:** added SQLite migration v2 (`app_settings` table for non-secret preferences), Windows Credential Manager storage (`backend/app/core/credentials.py`, `GHOST_AI/openai_api_key`), authenticated settings & provider-test endpoints (`GET/PATCH /api/settings`, `POST /api/settings/reset`, `PUT/DELETE /api/settings/cloud-credentials`, `POST /api/settings/test-provider`), live effective-settings routing, and a 6-section desktop Settings panel (`apps/desktop/src/SettingsView.tsx`).

## Completed milestone: M5 — Hybrid AI Runtime & Resource Manager

Completed on `main` (M5.1, M5.2, M5.2.1, M5.3, and M5.4).

- **M5.1 — Hardware Discovery & Runtime Resource Diagnostics:** added `backend/app/core/resource_monitor.py`, authenticated read-only `GET /api/runtime/diagnostics`, and the **Hardware & Runtime Resources** panel in **Settings → Connection & Diagnostics**.
- **M5.2 & M5.2.1 — Provider Runtime Reliability, Endpoint Configuration & Stream Validation:** fixed Ollama diagnostic non-200 handling, added explicit categorized errors for Ollama and OpenAI (`openai 2.54.0`), split `connect_timeout_seconds` (`10s`) vs. `request_timeout_seconds` (`90s`), added validated `openai_base_url`, enforced strict no-silent-fallback routing, and hardened Ollama `generate()`/`stream()` validation against malformed payloads.
- **M5.3 — Ollama Context Window & Keep-Alive Controls:** added validated `ollama_num_ctx` (`512–32768`, default `4096`) and `ollama_keep_alive` (`0`, `-1`, or positive `ms`/`s`/`m`/`h`, default `5m`) across config, SQLite `app_settings`, API, shared `OllamaProvider._build_chat_payload()`, diagnostics, and **Settings → Local Model** UI.
- **M5.4 — Resource-Aware Model Lifecycle Management:** added `backend/app/core/model_lifecycle.py` (`ModelLifecycleCoordinator`), authenticated `GET /api/runtime/models/assessment`, `POST /api/runtime/models/load`, and `POST /api/runtime/models/unload` (configured model only, `/api/ps` verification, `keep_alive=0` guard, shared-Ollama unload confirmation dialog, active local generation conflict protection).

## Completed milestone: M6 — Safety Core, Permissions & Audit

Completed on `main` (M6.1, M6.1.1, M6.1.2, M6.2, M6.2.1, M6.3, M6.3.1, M6.4.1, M6.4.1.1, and M6.4.2).

- **M6.1 — Structured Tool Registry & Typed Contracts (Complete):** added `backend/app/tools/contracts.py` and `backend/app/tools/registry.py` with explicit `ToolRiskLevel` and `PermissionScope` enums, immutable `ToolDefinition` / `ToolMetadata` / `ValidatedToolCall` models, frozen `ToolRegistry`, strict JSON envelope and Pydantic validation (`extra="forbid"`, `strict=True`, depth/size bounds, sanitized errors), and `build_default_registry()` (empty, no execution path). No policy gateway, approval workflow, audit log, emergency stop, or tool execution is included yet.
- **M6.2 — Deny-by-Default Policy Gateway (Complete):** added `backend/app/tools/policy.py` with immutable `PolicyRules`, `PolicyContext`, `PolicyDecision`, stable `PolicyReasonCode` values, and `PolicyGateway.evaluate()` enforcing identifier/registry/enabled/schema/scope/risk checks against trusted metadata only. Never accepts caller-supplied `ValidatedToolCall` objects and never executes tools.
- **M6.3 — Exact-Action, Expiring, Single-Use Approvals (Complete):** added SQLite migration v3 (`tool_approvals` table + indexes), `backend/app/tools/approvals.py` (`ApprovalService`, SHA-256 exact-action binding, UTC expiration 5m default / 15m max, atomic `BEGIN IMMEDIATE` single-use consumption), authenticated approval lifecycle API endpoints (no `/consume` or `/execute`), and the desktop **Approvals** review view (`apps/desktop/src/ApprovalsView.tsx`). Approving or consuming an approval never executes a tool.
- **M6.4.1 — Append-Only Safety Audit Trail (Complete):** added SQLite migration v4 (`tool_audit_events` table, indexes, and `UPDATE`/`DELETE` abort triggers), `backend/app/tools/audit.py` (deterministic SHA-256 hash chain + `verify_chain()`), atomic audit writes across all `ApprovalService` transitions, authenticated read-only `GET /api/audit/events`, and the desktop **Audit** view (`apps/desktop/src/AuditView.tsx`).
- **M6.4.2 — Persistent Emergency Stop & Safety Control (Complete):** added SQLite migration v5 (`ghost_safety_state` singleton + safe `tool_audit_events` CHECK rebuild preserving all `seq`/hashes/triggers), `backend/app/tools/emergency_stop.py` (atomic activate/revoke/expire, explicit `CLEAR GHOST EMERGENCY STOP` confirmation, fail-closed in-transaction checks inside `ApprovalService`), authenticated safety endpoints, persistent desktop warning banner, and Emergency Stop controls in **Approvals**. No tool execution is implemented yet.

### M5 — Hybrid AI Runtime & Resource Manager
- Improve local/cloud provider routing, compatible base URLs, timeouts, model discovery, and error handling.
- Configure Ollama context and model lifetime; measure RAM/VRAM.
- Define resource-aware model loading and unloading.
- **Exit criteria:** Provider switching and failure handling are tested; idle resource use is measured.

## In progress: M7 — File & Software Project Intelligence

- **M7.1 — Secure Workspace & Read-Only File Intelligence (Complete):** added SQLite migration v6 (`workspaces` allowlist table with Windows case-insensitive uniqueness), `backend/app/tools/workspace.py` (strict containment, symlink/junction/reparse-point blocking, entry/depth/size/UTF-8 limits, sensitive-file exclusions), authenticated read-only workspace API routes, native Windows directory-picker Tauri command (`pick_workspace_directory`), and the desktop **Workspace** view (`apps/desktop/src/WorkspaceView.tsx`). Strictly read-only — no file editing, patch application, terminal execution, or LLM tool calling.
- **M7.2 — Structured Change Plans & Proposed Diffs (Complete):** added SQLite migration v7 (`workspace_proposals`), `backend/app/tools/proposals.py` (strict JSON `ModelPlanOutput` validation, in-process `difflib` unified diffs, explicit cloud-sharing confirmation, zero silent provider fallback, SHA-256 stale-proposal detection, untrusted `<untrusted_file>` framing), authenticated proposal review endpoints (`POST/GET/DELETE`), and the proposal workflow UI inside **Workspace**. Strictly proposal-only — never writes to disk.
- **M7.3 — Exact-Action Approval Binding for Workspace Changes (Complete):** added immutable `workspace.apply_proposal_change` contract (`backend/app/tools/workspace_change_tool.py`) to the frozen default registry (no handler/executor), `proposed_sha256` & `change_id` binding in `ProposalService`, `POST /api/workspaces/proposals/{proposal_id}/changes/{change_index}/approval` integrated with M6 `ApprovalService`/`PolicyGateway`/`AuditService`/`EmergencyStopService`, and **Request Approval** + **Open Approvals** UI controls in **Workspace**. No file writes or execution exist yet.
- **M7.4 — Approval-Bound Atomic Workspace File Application (Complete):** added SQLite migration v8 (`workspace_change_executions` durable journal table + safe `tool_audit_events` CHECK rebuild preserving all rows, hashes, indexes, and append-only triggers), `backend/app/tools/execution.py` (`WorkspaceExecutionService`, atomic `BEGIN IMMEDIATE` approval consumption + reservation via `_consume_approved_action_in_tx`, `O_CREAT | O_EXCL` + `fsync` staging, Windows `ReplaceFileW` for `modify` and `MoveFileExW(..., 0)` for no-overwrite `create`, emergency-stop check held across the final atomic operation, and idempotent startup crash recovery via `recover_incomplete_executions()`), narrow authenticated `POST /api/workspaces/proposals/{proposal_id}/changes/{change_index}/apply` (`{"approval_id": str}`, `extra="forbid"`) + read-only `GET /api/workspaces/executions`, and desktop UI confirmation & status controls in **Workspace** (`apps/desktop/src/WorkspaceView.tsx`) and **Audit** (`apps/desktop/src/AuditView.tsx`). No shell execution, test execution, multi-file batching, file deletion, or automatic post-approval application exists.
- **Remaining M7 scope:** command/test execution and broader software engineering workflows remain future milestones.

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
- **M8.1 — Persistent Memory Foundation & User-Controlled Memory Management (Complete):** added SQLite migration v11 (`memory_items` table with per-principal uniqueness, size checks, and extended `tool_audit_events` CHECK constraint for `memory_created`, `memory_updated`, `memory_deleted`), `backend/app/core/memory.py` (`MemoryService` with principal isolation, LIKE-escaped parameterized search, targeted secret rejection, zero content logging/auditing), authenticated `GET/POST/PATCH/DELETE /api/memory` routes (`extra="forbid"`, server-derived principal), and desktop **Memory** view (`apps/desktop/src/MemoryView.tsx`). No automatic extraction, embeddings, cloud sync, or prompt injection exist yet.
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
