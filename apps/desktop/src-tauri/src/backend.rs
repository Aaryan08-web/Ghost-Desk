//! Managed lifecycle controller for the local GHOST Python backend process.
//!
//! Responsibilities:
//! - Launch the canonical `backend/run_server.py` runner in development (and
//!   the packaged sidecar in release — note release packaging overhaul is M2.4).
//! - On Windows, create and configure a Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`)
//!   **before** process creation, then spawn via `CreateProcessW` with
//!   `STARTUPINFOEXW`, `PROC_THREAD_ATTRIBUTE_JOB_LIST`, and
//!   `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` so Job Object membership is atomic
//!   before the initial thread runs and no unrelated handles are inherited.
//! - Poll `GET /api/health` until the backend reports `status == "ok"`,
//!   `service == "ghost-api"`, and the exact per-launch `instance_id`.
//! - Perform graceful shutdown over piped stdin (`shutdown\n` + EOF), then
//!   escalate to Job Object termination only after a bounded timeout.

use std::fmt;
use std::fs::File;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::process::ExitStatus;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const DEFAULT_HOST: &str = "127.0.0.1";
pub const DEFAULT_PORT: u16 = 8000;
pub const DEFAULT_STARTUP_TIMEOUT: Duration = Duration::from_secs(20);
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_millis(250);
pub const DEFAULT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
const PORT_CHECK_TIMEOUT: Duration = Duration::from_millis(150);
const HTTP_IO_TIMEOUT: Duration = Duration::from_millis(500);
const SHUTDOWN_POLL_INTERVAL: Duration = Duration::from_millis(50);
const MAX_HEALTH_RESPONSE_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone)]
pub struct BackendConfig {
    pub host: String,
    pub port: u16,
    pub startup_timeout: Duration,
    pub poll_interval: Duration,
    pub shutdown_timeout: Duration,
}

impl Default for BackendConfig {
    fn default() -> Self {
        Self {
            host: DEFAULT_HOST.to_string(),
            port: DEFAULT_PORT,
            startup_timeout: DEFAULT_STARTUP_TIMEOUT,
            poll_interval: DEFAULT_POLL_INTERVAL,
            shutdown_timeout: DEFAULT_SHUTDOWN_TIMEOUT,
        }
    }
}

#[derive(Debug, Clone)]
pub enum LaunchSpec {
    PythonRunner {
        python_exe: PathBuf,
        runner_script: PathBuf,
        working_dir: PathBuf,
    },
    /// Release sidecar launch specification. Full packaged runner alignment
    /// (including `--shutdown-on-stdin` support) is scheduled for M2.4.
    Sidecar { executable: PathBuf },
}

#[derive(Clone)]
struct SpawnRequest {
    program: PathBuf,
    args: Vec<String>,
    working_dir: Option<PathBuf>,
    env_overrides: Vec<(String, String)>,
}

impl fmt::Debug for SpawnRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_env: Vec<(&str, &str)> = self
            .env_overrides
            .iter()
            .map(|(k, _)| (k.as_str(), "[REDACTED]"))
            .collect();
        f.debug_struct("SpawnRequest")
            .field("program", &self.program)
            .field("args", &self.args)
            .field("working_dir", &self.working_dir)
            .field("env_overrides", &redacted_env)
            .finish()
    }
}

impl SpawnRequest {
    fn from_launch_spec(
        spec: &LaunchSpec,
        config: &BackendConfig,
        instance_id: &str,
        api_token: &str,
    ) -> Self {
        let port_str = config.port.to_string();
        let env_overrides = vec![
            ("GHOST_INSTANCE_ID".to_string(), instance_id.to_string()),
            ("GHOST_API_TOKEN".to_string(), api_token.to_string()),
        ];
        match spec {
            LaunchSpec::PythonRunner {
                python_exe,
                runner_script,
                working_dir,
            } => Self {
                program: python_exe.clone(),
                args: vec![
                    runner_script.to_string_lossy().into_owned(),
                    "--host".to_string(),
                    config.host.clone(),
                    "--port".to_string(),
                    port_str,
                    "--shutdown-on-stdin".to_string(),
                ],
                working_dir: Some(working_dir.clone()),
                env_overrides,
            },
            LaunchSpec::Sidecar { executable } => Self {
                program: executable.clone(),
                args: vec![
                    "--host".to_string(),
                    config.host.clone(),
                    "--port".to_string(),
                    port_str,
                    "--shutdown-on-stdin".to_string(),
                ],
                working_dir: None,
                env_overrides,
            },
        }
    }
}

/// Generate a 256-bit (32-byte) CSPRNG bearer token encoded as lowercase hex.
pub fn generate_api_token() -> Result<String, BackendError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes)
        .map_err(|e| BackendError::SpawnFailed(format!("CSPRNG token generation failed: {e}")))?;
    let mut hex = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendError {
    MissingPython(PathBuf),
    MissingRunner(PathBuf),
    MissingSidecar(PathBuf),
    PortInUse {
        host: String,
        port: u16,
    },
    SpawnFailed(String),
    JobObjectFailed(String),
    EarlyExit {
        code: Option<i32>,
    },
    InstanceMismatch {
        expected: String,
        actual: Option<String>,
    },
    StartupTimeout {
        timeout: Duration,
        last_error: Option<String>,
    },
    Cancelled,
}

impl fmt::Display for BackendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingPython(path) => write!(
                f,
                "GHOST backend virtual environment Python not found at '{}'. Run .\\scripts\\install.ps1 first.",
                path.display()
            ),
            Self::MissingRunner(path) => write!(
                f,
                "GHOST backend runner script not found at '{}'.",
                path.display()
            ),
            Self::MissingSidecar(path) => write!(
                f,
                "GHOST packaged backend executable not found at '{}'.",
                path.display()
            ),
            Self::PortInUse { host, port } => write!(
                f,
                "Port {port} on {host} is already in use by another process. Close the conflicting process before starting GHOST."
            ),
            Self::SpawnFailed(msg) => write!(f, "Could not start GHOST backend process: {msg}"),
            Self::JobObjectFailed(msg) => write!(
                f,
                "Could not enable Windows process-tree protection (Job Object): {msg}"
            ),
            Self::EarlyExit { code } => match code {
                Some(c) => write!(
                    f,
                    "GHOST backend exited prematurely during startup (exit code {c})."
                ),
                None => write!(f, "GHOST backend exited prematurely during startup."),
            },
            Self::InstanceMismatch { expected, actual } => write!(
                f,
                "Port conflict detected: /api/health responded with instance_id {:?} instead of expected {:?}.",
                actual, expected
            ),
            Self::StartupTimeout {
                timeout,
                last_error,
            } => match last_error {
                Some(detail) => write!(
                    f,
                    "GHOST backend did not become ready within {:.1}s ({detail}).",
                    timeout.as_secs_f32()
                ),
                None => write!(
                    f,
                    "GHOST backend did not become ready within {:.1}s.",
                    timeout.as_secs_f32()
                ),
            },
            Self::Cancelled => write!(f, "GHOST backend startup was cancelled."),
        }
    }
}

impl std::error::Error for BackendError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShutdownOutcome {
    AlreadyStopped,
    Graceful { code: Option<i32> },
    Forced { code: Option<i32> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LifecycleState {
    Starting,
    Ready,
    Failed,
    Stopping,
    Stopped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BackendStatus {
    pub state: LifecycleState,
    pub message: String,
    pub pid: Option<u32>,
    pub instance_id: Option<String>,
    pub attempt: u64,
    pub retry_allowed: bool,
}

/// Active in-memory API session returned exclusively via `backend_api_session` when ready.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct BackendApiSession {
    pub instance_id: String,
    pub api_token: String,
}

impl fmt::Debug for BackendApiSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackendApiSession")
            .field("instance_id", &self.instance_id)
            .field("api_token", &"[REDACTED]")
            .finish()
    }
}

struct RuntimeInner {
    state: LifecycleState,
    message: String,
    attempt: u64,
    shutdown_requested: bool,
    worker_active: bool,
    last_error: Option<String>,
    manager: Option<BackendManager>,
}

/// Thread-safe runtime state coordinator owning the single `BackendManager`.
pub struct BackendRuntime {
    inner: Mutex<RuntimeInner>,
    worker: Mutex<Option<JoinHandle<()>>>,
    cancel_flag: Arc<AtomicBool>,
}

impl Default for BackendRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl BackendRuntime {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(RuntimeInner {
                state: LifecycleState::Stopped,
                message: "Backend stopped".to_string(),
                attempt: 0,
                shutdown_requested: false,
                worker_active: false,
                last_error: None,
                manager: None,
            }),
            worker: Mutex::new(None),
            cancel_flag: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn cancel_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.cancel_flag)
    }

    fn lock_inner(&self) -> std::sync::MutexGuard<'_, RuntimeInner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn lock_worker(&self) -> std::sync::MutexGuard<'_, Option<JoinHandle<()>>> {
        self.worker.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn snapshot_locked(inner: &RuntimeInner) -> BackendStatus {
        let (pid, instance_id) = match inner.manager.as_ref() {
            Some(m)
                if matches!(
                    inner.state,
                    LifecycleState::Ready | LifecycleState::Stopping
                ) =>
            {
                (m.pid(), Some(m.instance_id().to_string()))
            }
            _ => (None, None),
        };
        let retry_allowed = !inner.shutdown_requested
            && !inner.worker_active
            && matches!(
                inner.state,
                LifecycleState::Failed | LifecycleState::Stopped
            );

        BackendStatus {
            state: inner.state,
            message: inner.message.clone(),
            pid,
            instance_id,
            attempt: inner.attempt,
            retry_allowed,
        }
    }

    pub fn status(&self) -> BackendStatus {
        let exited_manager = {
            let mut inner = self.lock_inner();
            let unexpected_exit = if inner.state == LifecycleState::Ready {
                if let Some(manager) = inner.manager.as_mut() {
                    match manager.check_process_exited() {
                        Some(code) => Some(code),
                        None => None,
                    }
                } else {
                    Some(None)
                }
            } else {
                None
            };

            if let Some(code) = unexpected_exit {
                let message = match code {
                    Some(c) => format!("GHOST backend exited unexpectedly (exit code {c})."),
                    None => "GHOST backend exited unexpectedly.".to_string(),
                };
                let dropped = inner.manager.take();
                inner.state = LifecycleState::Failed;
                inner.message = message.clone();
                inner.last_error = Some(message);
                inner.worker_active = false;
                (dropped, Self::snapshot_locked(&inner))
            } else {
                return Self::snapshot_locked(&inner);
            }
        };

        if let Some(mut manager) = exited_manager.0 {
            let _ = manager.shutdown();
        }
        exited_manager.1
    }

    /// Return the active instance ID and bearer token only when the backend is ready.
    pub fn api_session(&self) -> Result<BackendApiSession, String> {
        let current = self.status();
        if current.state != LifecycleState::Ready {
            return Err("GHOST backend is not ready.".to_string());
        }
        let inner = self.lock_inner();
        if inner.shutdown_requested || inner.state != LifecycleState::Ready {
            return Err("GHOST backend is not ready.".to_string());
        }
        let Some(manager) = inner.manager.as_ref() else {
            return Err("GHOST backend session is unavailable.".to_string());
        };
        Ok(BackendApiSession {
            instance_id: manager.instance_id().to_string(),
            api_token: manager.api_token().to_string(),
        })
    }

    pub fn begin_start(&self, allow_initial: bool) -> Result<u64, String> {
        let mut inner = self.lock_inner();
        if inner.shutdown_requested {
            return Err("GHOST is shutting down.".to_string());
        }
        if inner.worker_active || inner.state == LifecycleState::Starting {
            return Err("GHOST backend startup is already in progress.".to_string());
        }
        if inner.state == LifecycleState::Ready {
            return Err("GHOST backend is already running.".to_string());
        }
        if inner.state == LifecycleState::Stopping {
            return Err("GHOST backend is shutting down.".to_string());
        }
        if !allow_initial
            && !matches!(
                inner.state,
                LifecycleState::Failed | LifecycleState::Stopped
            )
        {
            return Err("Retry is not allowed in the current backend state.".to_string());
        }

        inner.attempt += 1;
        inner.state = LifecycleState::Starting;
        inner.message = "Connecting to GHOST Engine…".to_string();
        inner.last_error = None;
        inner.worker_active = true;
        Ok(inner.attempt)
    }

    pub fn finish_start_success(&self, attempt: u64, mut manager: BackendManager) -> bool {
        let should_store = {
            let mut inner = self.lock_inner();
            if inner.shutdown_requested
                || inner.state == LifecycleState::Stopping
                || inner.state == LifecycleState::Stopped
                || attempt != inner.attempt
            {
                if attempt == inner.attempt {
                    inner.worker_active = false;
                }
                false
            } else {
                inner.state = LifecycleState::Ready;
                inner.message = "GHOST backend connected".to_string();
                inner.last_error = None;
                inner.worker_active = false;
                inner.manager = Some(manager);
                return true;
            }
        };
        if !should_store {
            let _ = manager.shutdown();
        }
        false
    }

    pub fn finish_start_failure(&self, attempt: u64, error_message: String) {
        let mut inner = self.lock_inner();
        if inner.shutdown_requested
            || inner.state == LifecycleState::Stopping
            || inner.state == LifecycleState::Stopped
            || attempt != inner.attempt
        {
            if attempt == inner.attempt {
                inner.worker_active = false;
            }
            return;
        }
        inner.state = LifecycleState::Failed;
        inner.message = error_message.clone();
        inner.last_error = Some(error_message);
        inner.worker_active = false;
    }

    pub fn spawn_start<F>(
        self: &Arc<Self>,
        allow_initial: bool,
        starter: F,
    ) -> Result<BackendStatus, String>
    where
        F: FnOnce(Arc<AtomicBool>) -> Result<BackendManager, BackendError> + Send + 'static,
    {
        let attempt = self.begin_start(allow_initial)?;
        let status = self.status();

        // Join any previously finished worker before replacing the handle.
        if let Some(prev) = self.lock_worker().take() {
            let _ = prev.join();
        }

        let runtime = Arc::clone(self);
        let cancel = self.cancel_flag();
        let handle = thread::Builder::new()
            .name(format!("ghost-backend-start-{attempt}"))
            .spawn(move || match starter(cancel) {
                Ok(manager) => {
                    let pid = manager.pid();
                    let instance_id = manager.instance_id().to_string();
                    if runtime.finish_start_success(attempt, manager) {
                        eprintln!(
                            "GHOST backend ready (attempt={attempt}, pid={pid:?}, instance_id={instance_id})"
                        );
                    } else {
                        eprintln!(
                            "GHOST backend startup completed after shutdown/supersede (attempt={attempt}); cleaned up."
                        );
                    }
                }
                Err(err) => {
                    let message = err.to_string();
                    if !matches!(err, BackendError::Cancelled) {
                        eprintln!("GHOST backend startup failed (attempt={attempt}): {message}");
                    }
                    runtime.finish_start_failure(attempt, message);
                }
            })
            .map_err(|e| {
                let message = format!("Failed to spawn backend startup worker: {e}");
                self.finish_start_failure(attempt, message.clone());
                message
            })?;

        *self.lock_worker() = Some(handle);
        Ok(status)
    }

    pub fn shutdown(&self) -> ShutdownOutcome {
        self.cancel_flag.store(true, Ordering::SeqCst);

        let manager = {
            let mut inner = self.lock_inner();
            inner.shutdown_requested = true;
            if inner.state != LifecycleState::Stopped {
                inner.state = LifecycleState::Stopping;
                inner.message = "Shutting down…".to_string();
            }
            inner.manager.take()
        };

        let mut outcome = ShutdownOutcome::AlreadyStopped;
        if let Some(mut manager) = manager {
            outcome = manager.shutdown();
        }

        // Wait for any in-flight startup worker to observe cancellation and clean up.
        if let Some(worker) = self.lock_worker().take() {
            let _ = worker.join();
        }

        // Guarantee no manager could remain stored after the worker exits.
        let leftover = {
            let mut inner = self.lock_inner();
            let leftover = inner.manager.take();
            inner.worker_active = false;
            inner.state = LifecycleState::Stopped;
            inner.message = "Backend stopped".to_string();
            leftover
        };
        if let Some(mut manager) = leftover {
            outcome = manager.shutdown();
        }

        outcome
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct HealthPayload {
    status: String,
    service: String,
    #[serde(default)]
    instance_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum HealthProbe {
    Ready,
    Mismatch { actual: Option<String> },
    Unreachable(String),
    InvalidResponse(String),
}

/// Resolve the development backend launch spec relative to `CARGO_MANIFEST_DIR`.
#[cfg_attr(not(debug_assertions), allow(dead_code))]
pub fn dev_launch_spec() -> Result<LaunchSpec, BackendError> {
    let backend_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../backend");
    let python_exe = backend_dir.join(".venv").join("Scripts").join("python.exe");
    let runner_script = backend_dir.join("run_server.py");
    build_dev_launch_spec(backend_dir, python_exe, runner_script)
}

fn build_dev_launch_spec(
    working_dir: PathBuf,
    python_exe: PathBuf,
    runner_script: PathBuf,
) -> Result<LaunchSpec, BackendError> {
    if !python_exe.is_file() {
        return Err(BackendError::MissingPython(python_exe));
    }
    if !runner_script.is_file() {
        return Err(BackendError::MissingRunner(runner_script));
    }
    Ok(LaunchSpec::PythonRunner {
        python_exe,
        runner_script,
        working_dir,
    })
}

/// Resolve the release sidecar executable path under the Tauri resource directory.
#[cfg_attr(debug_assertions, allow(dead_code))]
pub fn release_launch_spec(resource_dir: PathBuf) -> Result<LaunchSpec, BackendError> {
    let executable = resource_dir.join("ghost-backend.exe");
    if !executable.is_file() {
        return Err(BackendError::MissingSidecar(executable));
    }
    Ok(LaunchSpec::Sidecar { executable })
}

fn resolve_socket_addr(host: &str, port: u16) -> Result<std::net::SocketAddr, String> {
    (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("failed to resolve {host}:{port}: {e}"))?
        .next()
        .ok_or_else(|| format!("no socket address found for {host}:{port}"))
}

fn check_port_available(host: &str, port: u16) -> Result<(), BackendError> {
    let addr = resolve_socket_addr(host, port).map_err(BackendError::SpawnFailed)?;
    if TcpStream::connect_timeout(&addr, PORT_CHECK_TIMEOUT).is_ok() {
        return Err(BackendError::PortInUse {
            host: host.to_string(),
            port,
        });
    }
    Ok(())
}

fn parse_health_http_response(raw: &str) -> Result<(u16, &str), String> {
    let (headers, body) = raw
        .split_once("\r\n\r\n")
        .or_else(|| raw.split_once("\n\n"))
        .ok_or_else(|| "missing HTTP header terminator".to_string())?;
    let status_line = headers
        .lines()
        .next()
        .ok_or_else(|| "missing HTTP status line".to_string())?;
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| "malformed HTTP status line".to_string())?
        .parse()
        .map_err(|_| "invalid HTTP status code".to_string())?;
    Ok((code, body.trim()))
}

fn evaluate_health_response(raw: &str, expected_instance_id: &str) -> HealthProbe {
    let (code, body) = match parse_health_http_response(raw) {
        Ok(parsed) => parsed,
        Err(reason) => return HealthProbe::InvalidResponse(reason),
    };
    if code != 200 {
        return HealthProbe::InvalidResponse(format!("HTTP {code}"));
    }
    let payload: HealthPayload = match serde_json::from_str(body) {
        Ok(payload) => payload,
        Err(e) => return HealthProbe::InvalidResponse(format!("invalid health JSON: {e}")),
    };
    if payload.status != "ok" || payload.service != "ghost-api" {
        return HealthProbe::Mismatch {
            actual: payload.instance_id,
        };
    }
    match payload.instance_id.as_deref() {
        Some(actual) if actual == expected_instance_id => HealthProbe::Ready,
        other => HealthProbe::Mismatch {
            actual: other.map(ToOwned::to_owned),
        },
    }
}

fn probe_health(host: &str, port: u16, expected_instance_id: &str, api_token: &str) -> HealthProbe {
    let addr = match resolve_socket_addr(host, port) {
        Ok(a) => a,
        Err(reason) => return HealthProbe::Unreachable(reason),
    };
    let mut stream = match TcpStream::connect_timeout(&addr, HTTP_IO_TIMEOUT) {
        Ok(s) => s,
        Err(e) => return HealthProbe::Unreachable(e.to_string()),
    };
    let _ = stream.set_read_timeout(Some(HTTP_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HTTP_IO_TIMEOUT));

    let request = format!(
        "GET /api/health HTTP/1.1\r\nHost: {host}:{port}\r\nAuthorization: Bearer {api_token}\r\nConnection: close\r\n\r\n"
    );
    if let Err(e) = stream.write_all(request.as_bytes()) {
        return HealthProbe::Unreachable(e.to_string());
    }

    let mut buffer = Vec::new();
    let mut limited = stream.take(MAX_HEALTH_RESPONSE_BYTES as u64);
    if let Err(e) = limited.read_to_end(&mut buffer) {
        return HealthProbe::Unreachable(e.to_string());
    }

    let raw = String::from_utf8_lossy(&buffer);
    evaluate_health_response(&raw, expected_instance_id)
}

#[cfg(windows)]
mod platform {
    use std::collections::BTreeMap;
    use std::ffi::{c_void, OsStr};
    use std::fs::File;
    use std::io;
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use std::os::windows::process::ExitStatusExt;
    use std::path::Path;
    use std::process::ExitStatus;
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{
        CloseHandle, SetHandleInformation, GENERIC_READ, GENERIC_WRITE, HANDLE,
        HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, STILL_ACTIVE, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::JobObjects::{
        CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject,
        TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    use windows_sys::Win32::System::Pipes::CreatePipe;
    use windows_sys::Win32::System::Threading::{
        CreateProcessW, DeleteProcThreadAttributeList, GetExitCodeProcess,
        InitializeProcThreadAttributeList, TerminateProcess, UpdateProcThreadAttribute,
        WaitForSingleObject, CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT,
        EXTENDED_STARTUPINFO_PRESENT, INFINITE, LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION,
        PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_JOB_LIST, STARTF_USESTDHANDLES,
        STARTUPINFOEXW,
    };

    use super::SpawnRequest;

    /// RAII owner for a single Win32 `HANDLE`. Closes non-null/non-invalid handles once on drop.
    pub struct OwnedHandle(HANDLE);

    // Kernel handles (job objects, processes, pipes) are safe to transfer across threads.
    unsafe impl Send for OwnedHandle {}

    impl OwnedHandle {
        fn new(handle: HANDLE) -> Option<Self> {
            if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                None
            } else {
                Some(Self(handle))
            }
        }

        pub fn as_raw(&self) -> HANDLE {
            self.0
        }

        fn into_raw(mut self) -> HANDLE {
            let raw = self.0;
            self.0 = null_mut();
            raw
        }
    }

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: `OwnedHandle` uniquely owns `self.0` and zeroes it in `into_raw`.
                unsafe {
                    CloseHandle(self.0);
                }
                self.0 = null_mut();
            }
        }
    }

    /// RAII wrapper around a Windows Job Object configured with `KILL_ON_JOB_CLOSE`.
    pub struct JobObject {
        handle: OwnedHandle,
    }

    impl JobObject {
        pub fn create() -> Result<Self, String> {
            // SAFETY: Null attributes and name create an anonymous job owned by this process.
            let raw = unsafe { CreateJobObjectW(null(), null()) };
            let handle = OwnedHandle::new(raw).ok_or_else(|| {
                format!("CreateJobObjectW failed: {}", io::Error::last_os_error())
            })?;

            // SAFETY: Plain C struct where zero initialization is valid.
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

            // SAFETY: `handle` is valid and `info` has exact byte size for this class.
            let ok = unsafe {
                SetInformationJobObject(
                    handle.as_raw(),
                    JobObjectExtendedLimitInformation,
                    (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast::<c_void>(),
                    size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            };
            if ok == 0 {
                return Err(format!(
                    "SetInformationJobObject failed: {}",
                    io::Error::last_os_error()
                ));
            }

            Ok(Self { handle })
        }

        pub fn as_raw(&self) -> HANDLE {
            self.handle.as_raw()
        }

        pub fn terminate(&self, exit_code: u32) -> Result<(), String> {
            // SAFETY: `self.handle` is a valid Job Object uniquely owned by `self`.
            let ok = unsafe { TerminateJobObject(self.handle.as_raw(), exit_code) };
            if ok == 0 {
                return Err(format!(
                    "TerminateJobObject failed: {}",
                    io::Error::last_os_error()
                ));
            }
            Ok(())
        }
    }

    /// RAII owner for a Win32 `PROC_THREAD_ATTRIBUTE_LIST` and its aligned backing storage.
    struct ProcThreadAttributeList {
        ptr: LPPROC_THREAD_ATTRIBUTE_LIST,
        initialized: bool,
        // Kept alive for the full lifetime of `ptr`; dropped strictly after `DeleteProcThreadAttributeList`.
        _buffer: Vec<u64>,
    }

    impl ProcThreadAttributeList {
        fn new(attribute_count: u32) -> Result<Self, String> {
            let mut byte_size: usize = 0;
            // SAFETY: First call queries required buffer size (expected to return 0 with insufficient buffer).
            unsafe {
                InitializeProcThreadAttributeList(null_mut(), attribute_count, 0, &mut byte_size);
            }
            if byte_size == 0 {
                return Err(format!(
                    "InitializeProcThreadAttributeList size query failed: {}",
                    io::Error::last_os_error()
                ));
            }

            let word_count = byte_size.div_ceil(size_of::<u64>());
            let mut buffer = vec![0u64; word_count];
            let ptr = buffer.as_mut_ptr().cast::<c_void>() as LPPROC_THREAD_ATTRIBUTE_LIST;

            // SAFETY: `buffer` is 8-byte aligned and holds at least `byte_size` bytes.
            let ok = unsafe {
                InitializeProcThreadAttributeList(ptr, attribute_count, 0, &mut byte_size)
            };
            if ok == 0 {
                return Err(format!(
                    "InitializeProcThreadAttributeList failed: {}",
                    io::Error::last_os_error()
                ));
            }

            Ok(Self {
                ptr,
                initialized: true,
                _buffer: buffer,
            })
        }

        fn set_job_list(&mut self, job_handles: &[HANDLE]) -> Result<(), String> {
            // SAFETY: Caller guarantees `job_handles` remains valid and unmoved until `CreateProcessW` returns.
            let ok = unsafe {
                UpdateProcThreadAttribute(
                    self.ptr,
                    0,
                    PROC_THREAD_ATTRIBUTE_JOB_LIST as usize,
                    job_handles.as_ptr().cast::<c_void>(),
                    size_of_val(job_handles),
                    null_mut(),
                    null(),
                )
            };
            if ok == 0 {
                return Err(format!(
                    "UpdateProcThreadAttribute(JOB_LIST) failed: {}",
                    io::Error::last_os_error()
                ));
            }
            Ok(())
        }

        fn set_handle_list(&mut self, handles: &[HANDLE]) -> Result<(), String> {
            // SAFETY: Caller guarantees `handles` contains unique inheritable handles and remains
            // valid and unmoved until `CreateProcessW` returns.
            let ok = unsafe {
                UpdateProcThreadAttribute(
                    self.ptr,
                    0,
                    PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                    handles.as_ptr().cast::<c_void>(),
                    size_of_val(handles),
                    null_mut(),
                    null(),
                )
            };
            if ok == 0 {
                return Err(format!(
                    "UpdateProcThreadAttribute(HANDLE_LIST) failed: {}",
                    io::Error::last_os_error()
                ));
            }
            Ok(())
        }

        fn as_mut_ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
            self.ptr
        }
    }

    impl Drop for ProcThreadAttributeList {
        fn drop(&mut self) {
            if self.initialized {
                // SAFETY: `self.ptr` was initialized and `_buffer` is still alive during `drop`.
                unsafe {
                    DeleteProcThreadAttributeList(self.ptr);
                }
                self.initialized = false;
            }
        }
    }

    /// Managed process handle returned by creation-time Job Object spawning.
    pub struct ManagedProcess {
        handle: OwnedHandle,
        pid: u32,
    }

    impl ManagedProcess {
        pub fn pid(&self) -> u32 {
            self.pid
        }

        pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
            // SAFETY: `self.handle` is a valid process handle owned by `self`.
            let wait_res = unsafe { WaitForSingleObject(self.handle.as_raw(), 0) };
            match wait_res {
                WAIT_OBJECT_0 => Ok(Some(self.exit_status()?)),
                WAIT_TIMEOUT => Ok(None),
                _ => Err(io::Error::last_os_error()),
            }
        }

        pub fn kill(&mut self) -> io::Result<()> {
            // SAFETY: Terminates only this managed process handle.
            let ok = unsafe { TerminateProcess(self.handle.as_raw(), 1) };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        pub fn wait(&mut self) -> io::Result<ExitStatus> {
            // SAFETY: `self.handle` is a valid process handle owned by `self`.
            let wait_res = unsafe { WaitForSingleObject(self.handle.as_raw(), INFINITE) };
            if wait_res != WAIT_OBJECT_0 {
                return Err(io::Error::last_os_error());
            }
            self.exit_status()
        }

        fn exit_status(&self) -> io::Result<ExitStatus> {
            let mut code: u32 = 0;
            // SAFETY: Process has signaled exit; `code` is writable stack storage.
            let ok = unsafe { GetExitCodeProcess(self.handle.as_raw(), &mut code) };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            debug_assert!(code != STILL_ACTIVE as u32 || code == STILL_ACTIVE as u32);
            Ok(ExitStatus::from_raw(code))
        }
    }

    pub fn to_wide_null(value: &OsStr) -> Vec<u16> {
        value.encode_wide().chain(std::iter::once(0)).collect()
    }

    /// Quote a single argument according to Windows `CommandLineToArgvW` rules.
    pub fn quote_windows_arg(arg: &str) -> String {
        if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
            return arg.to_string();
        }
        let mut out = String::with_capacity(arg.len() + 2);
        out.push('"');
        let mut backslashes = 0usize;
        for ch in arg.chars() {
            match ch {
                '\\' => backslashes += 1,
                '"' => {
                    out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                    out.push('"');
                    backslashes = 0;
                }
                _ => {
                    out.extend(std::iter::repeat_n('\\', backslashes));
                    backslashes = 0;
                    out.push(ch);
                }
            }
        }
        out.extend(std::iter::repeat_n('\\', backslashes * 2));
        out.push('"');
        out
    }

    pub fn build_command_line(program: &Path, args: &[String]) -> Vec<u16> {
        let mut parts = Vec::with_capacity(args.len() + 1);
        parts.push(quote_windows_arg(&program.to_string_lossy()));
        for arg in args {
            parts.push(quote_windows_arg(arg));
        }
        to_wide_null(OsStr::new(&parts.join(" ")))
    }

    /// Build a sorted UTF-16 Windows environment block inheriting parent env plus overrides.
    fn build_environment_block(overrides: &[(String, String)]) -> Vec<u16> {
        let mut entries: BTreeMap<String, (String, String)> = BTreeMap::new();
        for (k, v) in std::env::vars_os() {
            let key = k.to_string_lossy().into_owned();
            let val = v.to_string_lossy().into_owned();
            entries.insert(key.to_ascii_uppercase(), (key, val));
        }
        for (k, v) in overrides {
            entries.insert(k.to_ascii_uppercase(), (k.clone(), v.clone()));
        }

        let mut block = Vec::new();
        for (_, (k, v)) in entries {
            block.extend(OsStr::new(&k).encode_wide());
            block.push(b'=' as u16);
            block.extend(OsStr::new(&v).encode_wide());
            block.push(0);
        }
        if block.is_empty() {
            block.push(0);
        }
        block.push(0);
        block
    }

    fn create_inheritable_stdin_pipe() -> Result<(OwnedHandle, OwnedHandle), String> {
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: null_mut(),
            bInheritHandle: 1,
        };
        let mut read_raw: HANDLE = null_mut();
        let mut write_raw: HANDLE = null_mut();
        // SAFETY: Output pointers are valid stack storage and `sa` is initialized.
        let ok = unsafe { CreatePipe(&mut read_raw, &mut write_raw, &sa, 0) };
        if ok == 0 {
            return Err(format!("CreatePipe failed: {}", io::Error::last_os_error()));
        }
        let read_handle = OwnedHandle::new(read_raw)
            .ok_or_else(|| "CreatePipe returned invalid read handle".to_string())?;
        let write_handle = OwnedHandle::new(write_raw)
            .ok_or_else(|| "CreatePipe returned invalid write handle".to_string())?;

        // Prevent the child from inheriting the parent write end so closing it delivers EOF.
        // SAFETY: `write_handle` is a valid pipe handle owned by this process.
        let clear_ok =
            unsafe { SetHandleInformation(write_handle.as_raw(), HANDLE_FLAG_INHERIT, 0) };
        if clear_ok == 0 {
            return Err(format!(
                "SetHandleInformation(stdin write) failed: {}",
                io::Error::last_os_error()
            ));
        }
        Ok((read_handle, write_handle))
    }

    fn open_inheritable_nul() -> Result<OwnedHandle, String> {
        let nul_name = to_wide_null(OsStr::new("NUL"));
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: null_mut(),
            bInheritHandle: 1,
        };
        // SAFETY: Opens Windows NUL device with inheritable handle for child stdout/stderr.
        let raw = unsafe {
            CreateFileW(
                nul_name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                &sa,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            )
        };
        OwnedHandle::new(raw)
            .ok_or_else(|| format!("CreateFileW(NUL) failed: {}", io::Error::last_os_error()))
    }

    /// Spawn a process atomically assigned to `job` via `PROC_THREAD_ATTRIBUTE_JOB_LIST`
    /// and inheriting strictly `[stdin_read, NUL]` via `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`.
    pub fn spawn_in_job(
        request: &SpawnRequest,
        job: &JobObject,
    ) -> Result<(ManagedProcess, File), String> {
        let (stdin_read, stdin_write) = create_inheritable_stdin_pipe()?;
        let nul_handle = open_inheritable_nul()?;

        // These arrays MUST remain valid and unmoved until `CreateProcessW` returns.
        let job_list: [HANDLE; 1] = [job.as_raw()];
        // Both handles are distinct (required by MSDN for PROC_THREAD_ATTRIBUTE_HANDLE_LIST).
        let inherit_list: [HANDLE; 2] = [stdin_read.as_raw(), nul_handle.as_raw()];

        let mut attr_list = ProcThreadAttributeList::new(2)?;
        attr_list.set_job_list(&job_list)?;
        attr_list.set_handle_list(&inherit_list)?;

        // SAFETY: Plain C struct where zero initialization is valid.
        let mut startup_info: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
        startup_info.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        startup_info.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup_info.StartupInfo.hStdInput = stdin_read.as_raw();
        startup_info.StartupInfo.hStdOutput = nul_handle.as_raw();
        startup_info.StartupInfo.hStdError = nul_handle.as_raw();
        startup_info.lpAttributeList = attr_list.as_mut_ptr();

        let app_name = to_wide_null(request.program.as_os_str());
        let mut cmd_line = build_command_line(&request.program, &request.args);
        let env_block = build_environment_block(&request.env_overrides);
        let cwd_wide = request
            .working_dir
            .as_ref()
            .map(|dir| to_wide_null(dir.as_os_str()));
        let cwd_ptr = cwd_wide.as_ref().map_or(null(), |buf| buf.as_ptr());

        // SAFETY: Plain C struct initialized to zero before `CreateProcessW` populates it.
        let mut proc_info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        let creation_flags =
            CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT;

        // SAFETY: All pointers reference live, null-terminated UTF-16 buffers or live stack
        // arrays; `STARTUPINFOEXW.cb` is set to `size_of::<STARTUPINFOEXW>()`.
        let ok = unsafe {
            CreateProcessW(
                app_name.as_ptr(),
                cmd_line.as_mut_ptr(),
                null(),
                null(),
                1, // Inherit only handles listed in PROC_THREAD_ATTRIBUTE_HANDLE_LIST.
                creation_flags,
                env_block.as_ptr().cast::<c_void>(),
                cwd_ptr,
                &startup_info.StartupInfo,
                &mut proc_info,
            )
        };
        if ok == 0 {
            return Err(format!(
                "CreateProcessW failed: {}",
                io::Error::last_os_error()
            ));
        }

        // Immediately wrap both returned handles so neither leaks on any path.
        let process_handle = OwnedHandle::new(proc_info.hProcess)
            .ok_or_else(|| "CreateProcessW returned invalid process handle".to_string())?;
        let _thread_handle = OwnedHandle::new(proc_info.hThread);

        // Explicitly drop child-side handles and attribute list before returning.
        drop(attr_list);
        drop(stdin_read);
        drop(nul_handle);
        drop(_thread_handle);

        // SAFETY: `stdin_write` is a valid, exclusively owned pipe write handle; transferring
        // ownership into `File` ensures it is closed exactly once.
        let stdin_file = unsafe { File::from_raw_handle(stdin_write.into_raw().cast::<c_void>()) };

        Ok((
            ManagedProcess {
                handle: process_handle,
                pid: proc_info.dwProcessId,
            },
            stdin_file,
        ))
    }
}

#[cfg(not(windows))]
mod platform {
    use std::fs::File;
    use std::io;
    use std::process::ExitStatus;

    use super::SpawnRequest;

    pub struct JobObject;

    impl JobObject {
        pub fn create() -> Result<Self, String> {
            Err("Windows Job Objects are only available on Windows.".to_string())
        }

        pub fn terminate(&self, _exit_code: u32) -> Result<(), String> {
            Ok(())
        }
    }

    pub struct ManagedProcess;

    impl ManagedProcess {
        pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
            Ok(None)
        }

        pub fn kill(&mut self) -> io::Result<()> {
            Ok(())
        }

        pub fn wait(&mut self) -> io::Result<ExitStatus> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unsupported platform",
            ))
        }
    }

    pub fn spawn_in_job(
        _request: &SpawnRequest,
        _job: &JobObject,
    ) -> Result<(ManagedProcess, File), String> {
        Err("Native Job Object process creation is only supported on Windows.".to_string())
    }
}

use platform::{JobObject, ManagedProcess};

pub struct BackendManager {
    process: Option<ManagedProcess>,
    stdin: Option<File>,
    job: Option<JobObject>,
    instance_id: String,
    api_token: String,
    config: BackendConfig,
    shutdown_completed: bool,
}

impl fmt::Debug for BackendManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackendManager")
            .field("instance_id", &self.instance_id)
            .field("api_token", &"[REDACTED]")
            .field("port", &self.config.port)
            .field("shutdown_completed", &self.shutdown_completed)
            .finish()
    }
}

impl BackendManager {
    /// Create the Job Object, spawn the backend atomically inside it, and poll for readiness.
    #[cfg(test)]
    pub fn start_with_spec(spec: LaunchSpec, config: BackendConfig) -> Result<Self, BackendError> {
        let cancel = Arc::new(AtomicBool::new(false));
        Self::start_with_spec_cancellable(spec, config, cancel)
    }

    /// Create the Job Object, spawn the backend atomically inside it, and poll for readiness
    /// while observing `cancel` so shutdown during startup aborts promptly.
    pub fn start_with_spec_cancellable(
        spec: LaunchSpec,
        config: BackendConfig,
        cancel: Arc<AtomicBool>,
    ) -> Result<Self, BackendError> {
        Self::start_with_hooks(spec, config, cancel, JobObject::create, |req, job| {
            platform::spawn_in_job(req, job)
        })
    }

    fn start_with_hooks<J, S>(
        spec: LaunchSpec,
        config: BackendConfig,
        cancel: Arc<AtomicBool>,
        job_creator: J,
        spawner: S,
    ) -> Result<Self, BackendError>
    where
        J: FnOnce() -> Result<JobObject, String>,
        S: FnOnce(&SpawnRequest, &JobObject) -> Result<(ManagedProcess, File), String>,
    {
        if cancel.load(Ordering::SeqCst) {
            return Err(BackendError::Cancelled);
        }
        check_port_available(&config.host, config.port)?;

        // Create and configure the Job Object BEFORE spawning so no race exists.
        let job = job_creator().map_err(BackendError::JobObjectFailed)?;

        let instance_id = Uuid::new_v4().to_string();
        let api_token = generate_api_token()?;
        let request = SpawnRequest::from_launch_spec(&spec, &config, &instance_id, &api_token);
        let (process, stdin) = spawner(&request, &job).map_err(BackendError::SpawnFailed)?;

        let mut manager = Self {
            process: Some(process),
            stdin: Some(stdin),
            job: Some(job),
            instance_id,
            api_token,
            config,
            shutdown_completed: false,
        };

        if let Err(err) = manager.wait_until_ready(&cancel) {
            let _ = manager.shutdown();
            return Err(err);
        }

        Ok(manager)
    }

    pub fn instance_id(&self) -> &str {
        &self.instance_id
    }

    pub fn api_token(&self) -> &str {
        &self.api_token
    }

    pub fn pid(&self) -> Option<u32> {
        self.process.as_ref().map(ManagedProcess::pid)
    }

    /// Non-blocking check returning `Some(exit_code)` if the backend process exited.
    pub fn check_process_exited(&mut self) -> Option<Option<i32>> {
        let process = self.process.as_mut()?;
        match process.try_wait() {
            Ok(Some(status)) => Some(status.code()),
            Ok(None) => None,
            Err(_) => Some(None),
        }
    }

    fn wait_until_ready(&mut self, cancel: &AtomicBool) -> Result<(), BackendError> {
        let deadline = Instant::now() + self.config.startup_timeout;
        let mut last_error: Option<String>;

        loop {
            if cancel.load(Ordering::SeqCst) {
                return Err(BackendError::Cancelled);
            }

            if let Some(process) = self.process.as_mut() {
                match process.try_wait() {
                    Ok(Some(status)) => {
                        return Err(BackendError::EarlyExit {
                            code: status.code(),
                        });
                    }
                    Ok(None) => {}
                    Err(e) => {
                        return Err(BackendError::SpawnFailed(format!(
                            "failed while checking backend process status: {e}"
                        )));
                    }
                }
            }

            match probe_health(
                &self.config.host,
                self.config.port,
                &self.instance_id,
                &self.api_token,
            ) {
                HealthProbe::Ready => return Ok(()),
                HealthProbe::Mismatch { actual } => {
                    return Err(BackendError::InstanceMismatch {
                        expected: self.instance_id.clone(),
                        actual,
                    });
                }
                HealthProbe::Unreachable(reason) | HealthProbe::InvalidResponse(reason) => {
                    last_error = Some(reason);
                }
            }

            let now = Instant::now();
            if now >= deadline {
                return Err(BackendError::StartupTimeout {
                    timeout: self.config.startup_timeout,
                    last_error,
                });
            }
            let remaining = deadline.saturating_duration_since(now);
            thread::sleep(self.config.poll_interval.min(remaining));
        }
    }

    /// Gracefully shut down the backend via piped stdin, escalating to Job Object termination
    /// only if the process does not exit within `shutdown_timeout`.
    pub fn shutdown(&mut self) -> ShutdownOutcome {
        if self.shutdown_completed {
            return ShutdownOutcome::AlreadyStopped;
        }
        self.shutdown_completed = true;

        // Send shutdown command and drop stdin (closing the pipe also delivers EOF).
        if let Some(mut stdin) = self.stdin.take() {
            let _ = stdin.write_all(b"shutdown\n");
            let _ = stdin.flush();
            drop(stdin);
        }

        let Some(mut process) = self.process.take() else {
            self.job.take();
            return ShutdownOutcome::AlreadyStopped;
        };

        if let Some(status) = wait_for_exit(&mut process, self.config.shutdown_timeout) {
            self.job.take();
            return ShutdownOutcome::Graceful {
                code: status.code(),
            };
        }

        // Graceful timeout expired: terminate only this instance's Job Object.
        if let Some(job) = self.job.as_ref() {
            let _ = job.terminate(1);
        }
        let _ = process.kill();
        let exit_code = process.wait().ok().and_then(|s| s.code());
        self.job.take();

        ShutdownOutcome::Forced { code: exit_code }
    }
}

fn wait_for_exit(process: &mut ManagedProcess, timeout: Duration) -> Option<ExitStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        match process.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) => {}
            Err(_) => return None,
        }
        let now = Instant::now();
        if now >= deadline {
            return None;
        }
        let remaining = deadline.saturating_duration_since(now);
        thread::sleep(SHUTDOWN_POLL_INTERVAL.min(remaining));
    }
}

impl Drop for BackendManager {
    fn drop(&mut self) {
        if !self.shutdown_completed {
            let _ = self.shutdown();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    fn reserve_free_port() -> u16 {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind ephemeral port");
        let port = listener.local_addr().expect("local_addr").port();
        drop(listener);
        port
    }

    fn dev_python_path() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../backend/.venv/Scripts/python.exe")
    }

    fn spawn_inline_python_in_job(
        code: &str,
        instance_id: &str,
    ) -> (JobObject, ManagedProcess, File) {
        let job = JobObject::create().expect("create job");
        let request = SpawnRequest {
            program: dev_python_path(),
            args: vec!["-c".to_string(), code.to_string()],
            working_dir: None,
            env_overrides: vec![("GHOST_INSTANCE_ID".to_string(), instance_id.to_string())],
        };
        let (process, stdin) = platform::spawn_in_job(&request, &job).expect("spawn_in_job");
        (job, process, stdin)
    }

    #[cfg(windows)]
    fn check_pid_in_job(pid: u32, job: &JobObject) -> Result<bool, String> {
        use windows_sys::core::BOOL;
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::JobObjects::IsProcessInJob;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };

        // SAFETY: Opens target PID with minimal query permission and closes handle unconditionally.
        let proc_handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if proc_handle.is_null() {
            return Err(format!(
                "OpenProcess({pid}) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut in_job: BOOL = 0;
        // SAFETY: Both handles are valid; `in_job` is writable stack storage.
        let ok = unsafe { IsProcessInJob(proc_handle, job.as_raw(), &mut in_job) };
        let err = std::io::Error::last_os_error();
        unsafe {
            CloseHandle(proc_handle);
        }
        if ok == 0 {
            return Err(format!("IsProcessInJob({pid}) failed: {err}"));
        }
        Ok(in_job != 0)
    }

    #[cfg(windows)]
    fn is_pid_alive(pid: u32) -> bool {
        use windows_sys::Win32::Foundation::{CloseHandle, STILL_ACTIVE, WAIT_TIMEOUT};
        use windows_sys::Win32::System::Threading::{
            GetExitCodeProcess, OpenProcess, WaitForSingleObject,
            PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
        };

        // SAFETY: Opens PID with query/synchronize only and closes handle before returning.
        let handle = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                pid,
            )
        };
        if handle.is_null() {
            return false;
        }
        let wait_res = unsafe { WaitForSingleObject(handle, 0) };
        let mut code: u32 = 0;
        let ok = unsafe { GetExitCodeProcess(handle, &mut code) };
        unsafe {
            CloseHandle(handle);
        }
        wait_res == WAIT_TIMEOUT || (ok != 0 && code == STILL_ACTIVE as u32)
    }

    #[cfg(windows)]
    fn wait_pid_dead(pid: u32, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if !is_pid_alive(pid) {
                return true;
            }
            thread::sleep(Duration::from_millis(50));
        }
        !is_pid_alive(pid)
    }

    #[test]
    fn missing_python_returns_actionable_error() {
        let missing_py = PathBuf::from("C:/nonexistent-ghost-venv/python.exe");
        let err = build_dev_launch_spec(
            PathBuf::from("."),
            missing_py.clone(),
            PathBuf::from("run_server.py"),
        )
        .unwrap_err();
        assert_eq!(err, BackendError::MissingPython(missing_py));
        assert!(err.to_string().contains("install.ps1"));
    }

    #[test]
    #[cfg(windows)]
    fn windows_command_line_quoting_handles_spaces_and_quotes() {
        assert_eq!(platform::quote_windows_arg("simple"), "simple");
        assert_eq!(
            platform::quote_windows_arg(r"C:\Program Files\GHOST\python.exe"),
            r#""C:\Program Files\GHOST\python.exe""#
        );
        assert_eq!(platform::quote_windows_arg(r#"a"b\c\"#), r#""a\"b\c\\""#);
    }

    #[test]
    fn health_response_validates_matching_instance_id() {
        let ok = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"status\":\"ok\",\"service\":\"ghost-api\",\"instance_id\":\"abc-123\"}";
        assert_eq!(evaluate_health_response(ok, "abc-123"), HealthProbe::Ready);
        assert_eq!(
            evaluate_health_response(ok, "other-id"),
            HealthProbe::Mismatch {
                actual: Some("abc-123".to_string())
            }
        );

        let missing = "HTTP/1.1 200 OK\r\n\r\n{\"status\":\"ok\",\"service\":\"ghost-api\"}";
        assert_eq!(
            evaluate_health_response(missing, "abc-123"),
            HealthProbe::Mismatch { actual: None }
        );

        let wrong_service = "HTTP/1.1 200 OK\r\n\r\n{\"status\":\"ok\",\"service\":\"unrelated\",\"instance_id\":\"abc-123\"}";
        assert_eq!(
            evaluate_health_response(wrong_service, "abc-123"),
            HealthProbe::Mismatch {
                actual: Some("abc-123".to_string())
            }
        );
    }

    #[test]
    fn port_in_use_rejects_unrelated_http_service_without_killing_it() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind blocker");
        let port = listener.local_addr().expect("local_addr").port();
        let handle = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 256];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"status\":\"ok\",\"service\":\"ghost-api\",\"instance_id\":\"wrong\"}",
                );
            }
            listener
        });

        let config = BackendConfig {
            port,
            startup_timeout: Duration::from_secs(2),
            ..BackendConfig::default()
        };
        let err = BackendManager::start_with_spec(
            LaunchSpec::Sidecar {
                executable: dev_python_path(),
            },
            config,
        )
        .err()
        .expect("should reject occupied port");
        assert!(matches!(err, BackendError::PortInUse { .. }));

        let listener = handle.join().expect("join blocker");
        drop(listener);
    }

    #[test]
    fn health_mismatch_is_rejected_during_polling() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind mock");
        let port = listener.local_addr().expect("local_addr").port();
        let server = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 512];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"status\":\"ok\",\"service\":\"ghost-api\",\"instance_id\":\"wrong-id\"}",
                );
            }
        });

        let probe = probe_health("127.0.0.1", port, "expected-id", "test-token");
        server.join().expect("join mock");
        assert_eq!(
            probe,
            HealthProbe::Mismatch {
                actual: Some("wrong-id".to_string())
            }
        );
    }

    #[test]
    fn early_exit_is_detected_immediately() {
        let port = reserve_free_port();
        let instance_id = Uuid::new_v4().to_string();
        let (job, process, stdin) =
            spawn_inline_python_in_job("import sys; sys.exit(7)", &instance_id);
        let mut manager = BackendManager {
            process: Some(process),
            stdin: Some(stdin),
            job: Some(job),
            instance_id,
            api_token: "test-token".to_string(),
            config: BackendConfig {
                port,
                startup_timeout: Duration::from_secs(10),
                poll_interval: Duration::from_millis(100),
                shutdown_timeout: Duration::from_secs(2),
                ..BackendConfig::default()
            },
            shutdown_completed: false,
        };
        let started = Instant::now();
        let cancel = AtomicBool::new(false);
        let err = manager
            .wait_until_ready(&cancel)
            .err()
            .expect("should detect early exit");
        assert_eq!(err, BackendError::EarlyExit { code: Some(7) });
        assert!(started.elapsed() < Duration::from_secs(4));
        let _ = manager.shutdown();
    }

    #[test]
    fn job_object_failure_does_not_spawn_unmanaged_child() {
        let port = reserve_free_port();
        let spawner_called = Arc::new(AtomicBool::new(false));
        let spawner_flag = Arc::clone(&spawner_called);

        let err = BackendManager::start_with_hooks(
            LaunchSpec::Sidecar {
                executable: dev_python_path(),
            },
            BackendConfig {
                port,
                startup_timeout: Duration::from_secs(2),
                poll_interval: Duration::from_millis(100),
                shutdown_timeout: Duration::from_secs(2),
                ..BackendConfig::default()
            },
            Arc::new(AtomicBool::new(false)),
            || Err("simulated job creation failure".to_string()),
            |_req, _job| {
                spawner_flag.store(true, Ordering::SeqCst);
                Err("should never be called".to_string())
            },
        )
        .err()
        .expect("should fail when job creation fails");

        assert!(matches!(err, BackendError::JobObjectFailed(_)));
        assert!(!spawner_called.load(Ordering::SeqCst));
    }

    #[test]
    #[cfg(windows)]
    fn job_object_failure_cleans_up_child_process() {
        let port = reserve_free_port();
        let captured_pid = Arc::new(std::sync::Mutex::new(None::<u32>));
        let captured_pid_ref = Arc::clone(&captured_pid);

        // Simulate a failed post-spawn startup/assignment boundary where the launcher must
        // clean up the newly created child and verify the OS PID actually terminates.
        let err = BackendManager::start_with_hooks(
            LaunchSpec::Sidecar {
                executable: dev_python_path(),
            },
            BackendConfig {
                port,
                startup_timeout: Duration::from_secs(2),
                poll_interval: Duration::from_millis(100),
                shutdown_timeout: Duration::from_secs(2),
                ..BackendConfig::default()
            },
            Arc::new(AtomicBool::new(false)),
            JobObject::create,
            |_req, job| {
                let req = SpawnRequest {
                    program: dev_python_path(),
                    args: vec!["-c".to_string(), "import time; time.sleep(60)".to_string()],
                    working_dir: None,
                    env_overrides: Vec::new(),
                };
                let (mut process, _stdin) = platform::spawn_in_job(&req, job)?;
                let pid = process.pid();
                *captured_pid_ref.lock().unwrap_or_else(|p| p.into_inner()) = Some(pid);
                // Clean up immediately to model post-spawn assignment failure handling.
                let _ = process.kill();
                let _ = process.wait();
                Err("simulated post-spawn job assignment failure".to_string())
            },
        )
        .err()
        .expect("should fail on simulated failure");

        assert!(matches!(err, BackendError::SpawnFailed(_)));
        let pid = captured_pid
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .expect("child pid recorded");
        assert!(wait_pid_dead(pid, Duration::from_secs(5)));
    }

    #[test]
    #[cfg(windows)]
    fn creation_time_job_object_tracks_and_terminates_child_and_grandchild() {
        let pid_file = std::env::temp_dir().join(format!("ghost-job-tree-{}.txt", Uuid::new_v4()));
        let pid_file_str = pid_file.to_string_lossy().replace('\\', "/");
        let script = format!(
            "import os, subprocess, sys, time; \
             g = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); \
             open('{pid_file_str}', 'w').write(f'{{os.getpid()}}\\n{{g.pid}}\\n'); \
             time.sleep(60)"
        );

        let (job, mut process, stdin) =
            spawn_inline_python_in_job(&script, &Uuid::new_v4().to_string());
        // Direct child returned by CreateProcessW (venv redirector shim on Windows).
        let direct_pid = process.pid();

        // Wait until the Python child spawns a grandchild and writes both PIDs.
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut recorded_pids: Option<(u32, u32)> = None;
        while Instant::now() < deadline {
            if let Ok(content) = std::fs::read_to_string(&pid_file) {
                let lines: Vec<&str> = content.lines().collect();
                if lines.len() >= 2 {
                    let python_pid: u32 = lines[0].trim().parse().expect("python pid");
                    let grandchild_pid: u32 = lines[1].trim().parse().expect("grandchild pid");
                    recorded_pids = Some((python_pid, grandchild_pid));
                    break;
                }
            }
            thread::sleep(Duration::from_millis(50));
        }

        let _ = std::fs::remove_file(&pid_file);
        let (python_pid, grandchild_pid) =
            recorded_pids.expect("python and grandchild PIDs must be recorded");

        // Verify the entire process tree (direct shim, real python, and grandchild) is in the Job.
        assert!(
            check_pid_in_job(direct_pid, &job).expect("IsProcessInJob(direct)"),
            "direct child PID {direct_pid} must be in Job Object"
        );
        assert!(
            check_pid_in_job(python_pid, &job).expect("IsProcessInJob(python)"),
            "python PID {python_pid} must be in Job Object"
        );
        assert!(
            check_pid_in_job(grandchild_pid, &job).expect("IsProcessInJob(grandchild)"),
            "grandchild PID {grandchild_pid} must be in Job Object"
        );

        println!(
            "IsProcessInJob verified: direct={direct_pid} python={python_pid} grandchild={grandchild_pid}"
        );

        // Terminate via Job Object and verify ALL processes in the tree exit cleanly.
        job.terminate(1).expect("job.terminate");
        let _ = process.wait();
        drop(stdin);
        drop(job);

        assert!(
            wait_pid_dead(direct_pid, Duration::from_secs(5)),
            "direct child PID {direct_pid} must exit after Job Object termination"
        );
        assert!(
            wait_pid_dead(python_pid, Duration::from_secs(5)),
            "python PID {python_pid} must exit after Job Object termination"
        );
        assert!(
            wait_pid_dead(grandchild_pid, Duration::from_secs(5)),
            "grandchild PID {grandchild_pid} must exit after Job Object termination"
        );
    }

    #[test]
    fn graceful_shutdown_timeout_escalates_to_job_termination() {
        let port = reserve_free_port();
        let instance_id = Uuid::new_v4().to_string();
        let (job, process, stdin) =
            spawn_inline_python_in_job("import time; time.sleep(60)", &instance_id);
        let pid = process.pid();

        let mut manager = BackendManager {
            process: Some(process),
            stdin: Some(stdin),
            job: Some(job),
            instance_id,
            api_token: "test-token".to_string(),
            config: BackendConfig {
                port,
                shutdown_timeout: Duration::from_millis(300),
                ..BackendConfig::default()
            },
            shutdown_completed: false,
        };

        let started = Instant::now();
        let outcome = manager.shutdown();
        assert!(matches!(outcome, ShutdownOutcome::Forced { .. }));
        assert!(started.elapsed() >= Duration::from_millis(250));
        assert!(started.elapsed() < Duration::from_secs(5));
        #[cfg(windows)]
        assert!(wait_pid_dead(pid, Duration::from_secs(5)));
        assert_eq!(manager.shutdown(), ShutdownOutcome::AlreadyStopped);
    }

    #[test]
    fn backend_status_serializes_expected_fields() {
        let status = BackendStatus {
            state: LifecycleState::Ready,
            message: "GHOST backend connected".to_string(),
            pid: Some(12345),
            instance_id: Some("abc-123".to_string()),
            attempt: 1,
            retry_allowed: false,
        };
        let value = serde_json::to_value(&status).expect("serialize status");
        assert_eq!(value["state"], "ready");
        assert_eq!(value["message"], "GHOST backend connected");
        assert_eq!(value["pid"], 12345);
        assert_eq!(value["instance_id"], "abc-123");
        assert_eq!(value["attempt"], 1);
        assert_eq!(value["retry_allowed"], false);
        assert!(value.get("api_token").is_none());
    }

    #[test]
    fn api_token_generation_is_unique_and_debug_is_redacted() {
        let token1 = generate_api_token().expect("token1");
        let token2 = generate_api_token().expect("token2");
        assert_eq!(token1.len(), 64);
        assert_eq!(token2.len(), 64);
        assert_ne!(token1, token2);
        assert!(token1.chars().all(|c| c.is_ascii_hexdigit()));

        let session = BackendApiSession {
            instance_id: "inst-1".to_string(),
            api_token: token1.clone(),
        };
        let debug_str = format!("{session:?}");
        assert!(!debug_str.contains(&token1));
        assert!(debug_str.contains("[REDACTED]"));
    }

    #[test]
    fn spawn_request_debug_redacts_env_override_values() {
        let secret_token = "m311-temporary-bearer-token-value-123456";
        let request = SpawnRequest {
            program: PathBuf::from(r"D:\GHOST\backend\.venv\Scripts\python.exe"),
            args: vec![
                "run_server.py".to_string(),
                "--host".to_string(),
                "127.0.0.1".to_string(),
                "--port".to_string(),
                "8000".to_string(),
            ],
            working_dir: Some(PathBuf::from(r"D:\GHOST\backend")),
            env_overrides: vec![
                ("GHOST_INSTANCE_ID".to_string(), "inst-debug-1".to_string()),
                ("GHOST_API_TOKEN".to_string(), secret_token.to_string()),
            ],
        };

        let debug_str = format!("{request:?}");
        assert!(!debug_str.contains(secret_token));
        assert!(debug_str.contains("[REDACTED]"));
        assert!(!debug_str.contains("inst-debug-1"));
        assert!(debug_str.contains("GHOST_API_TOKEN"));
        assert!(debug_str.contains("python.exe"));
        assert!(debug_str.contains("run_server.py"));
        assert!(debug_str.contains("working_dir"));
    }

    #[test]
    fn runtime_transitions_prevent_duplicate_start_and_allow_retry_after_failure() {
        let runtime = BackendRuntime::new();
        assert_eq!(runtime.status().state, LifecycleState::Stopped);
        assert!(runtime.status().retry_allowed);

        let attempt1 = runtime.begin_start(true).expect("initial start");
        assert_eq!(attempt1, 1);
        assert_eq!(runtime.status().state, LifecycleState::Starting);
        assert!(!runtime.status().retry_allowed);
        assert!(runtime.begin_start(false).is_err());

        runtime.finish_start_failure(attempt1, "simulated failure".to_string());
        let failed = runtime.status();
        assert_eq!(failed.state, LifecycleState::Failed);
        assert_eq!(failed.message, "simulated failure");
        assert!(failed.retry_allowed);

        let attempt2 = runtime.begin_start(false).expect("retry after failure");
        assert_eq!(attempt2, 2);
        assert_eq!(runtime.status().state, LifecycleState::Starting);
        // Stale attempt failure must not overwrite attempt 2.
        runtime.finish_start_failure(attempt1, "stale failure".to_string());
        assert_eq!(runtime.status().state, LifecycleState::Starting);
    }

    #[test]
    fn runtime_detects_unexpected_process_exit_and_allows_retry() {
        let runtime = BackendRuntime::new();
        let attempt = runtime.begin_start(true).expect("start");
        let (job, process, stdin) =
            spawn_inline_python_in_job("import sys; sys.exit(9)", &Uuid::new_v4().to_string());
        let pid = process.pid();
        let manager = BackendManager {
            process: Some(process),
            stdin: Some(stdin),
            job: Some(job),
            instance_id: Uuid::new_v4().to_string(),
            api_token: "test-token".to_string(),
            config: BackendConfig {
                shutdown_timeout: Duration::from_millis(200),
                ..BackendConfig::default()
            },
            shutdown_completed: false,
        };
        assert!(runtime.finish_start_success(attempt, manager));
        #[cfg(windows)]
        assert!(wait_pid_dead(pid, Duration::from_secs(5)));

        let status = runtime.status();
        assert_eq!(status.state, LifecycleState::Failed);
        assert!(status.retry_allowed);
        assert!(status.pid.is_none());
        assert!(status.message.contains("exited unexpectedly"));
        assert!(runtime.api_session().is_err());
    }

    #[test]
    fn runtime_shuts_down_manager_completed_after_shutdown_requested() {
        let runtime = BackendRuntime::new();
        let attempt = runtime.begin_start(true).expect("start");
        let _ = runtime.shutdown();
        assert_eq!(runtime.status().state, LifecycleState::Stopped);
        assert!(runtime.api_session().is_err());

        let (job, process, stdin) =
            spawn_inline_python_in_job("import time; time.sleep(60)", &Uuid::new_v4().to_string());
        let pid = process.pid();
        let manager = BackendManager {
            process: Some(process),
            stdin: Some(stdin),
            job: Some(job),
            instance_id: Uuid::new_v4().to_string(),
            api_token: "test-token".to_string(),
            config: BackendConfig {
                shutdown_timeout: Duration::from_millis(250),
                ..BackendConfig::default()
            },
            shutdown_completed: false,
        };

        // Must reject storing the live manager AND immediately shut it down.
        assert!(!runtime.finish_start_success(attempt, manager));
        #[cfg(windows)]
        assert!(wait_pid_dead(pid, Duration::from_secs(5)));
        assert_eq!(runtime.status().state, LifecycleState::Stopped);
        assert!(runtime.status().pid.is_none());
        assert!(runtime.status().instance_id.is_none());
    }

    #[test]
    #[ignore = "requires packaged resources/ghost-backend.exe (run after scripts/build-backend.ps1)"]
    #[cfg(windows)]
    fn release_sidecar_starts_in_job_and_shuts_down_gracefully() {
        let resources_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("resources");
        let spec = release_launch_spec(resources_dir).expect("packaged ghost-backend.exe exists");

        let temp_root = std::env::temp_dir().join(format!("ghost-sidecar-it-{}", Uuid::new_v4()));
        let temp_db = temp_root.join("ghost-test.db");
        let temp_log = temp_root.join("logs");
        std::fs::create_dir_all(&temp_log).expect("create temp log dir");

        let prev_db = std::env::var_os("DATABASE_PATH");
        let prev_log = std::env::var_os("LOG_DIR");
        // SAFETY: Single ignored integration test; restored before returning.
        unsafe {
            std::env::set_var("DATABASE_PATH", &temp_db);
            std::env::set_var("LOG_DIR", &temp_log);
        }

        let port = reserve_free_port();
        let config = BackendConfig {
            port,
            startup_timeout: Duration::from_secs(30),
            poll_interval: Duration::from_millis(200),
            shutdown_timeout: Duration::from_secs(10),
            ..BackendConfig::default()
        };

        let mut manager =
            BackendManager::start_with_spec(spec.clone(), config.clone()).expect("start sidecar");
        let pid = manager.pid().expect("sidecar pid");
        let expected_id = manager.instance_id().to_string();
        let expected_token = manager.api_token().to_string();

        // Confirm PyInstaller bootloader PID is inside our Job Object.
        let job_ref = manager.job.as_ref().expect("job present");
        assert!(
            check_pid_in_job(pid, job_ref).expect("IsProcessInJob(sidecar)"),
            "sidecar PID {pid} must be inside Job Object"
        );
        // Wrong token must be rejected (HTTP 401), correct token must succeed.
        assert!(matches!(
            probe_health("127.0.0.1", port, &expected_id, "wrong-token"),
            HealthProbe::InvalidResponse(ref msg) if msg == "HTTP 401"
        ));
        assert_eq!(
            probe_health("127.0.0.1", port, &expected_id, &expected_token),
            HealthProbe::Ready
        );

        let outcome = manager.shutdown();
        assert_eq!(outcome, ShutdownOutcome::Graceful { code: Some(0) });
        assert!(wait_pid_dead(pid, Duration::from_secs(5)));

        // Second sidecar launch must rotate to a brand-new token and support forced termination.
        let port2 = reserve_free_port();
        let mut manager2 = BackendManager::start_with_spec(
            spec,
            BackendConfig {
                port: port2,
                shutdown_timeout: Duration::from_millis(0),
                ..config
            },
        )
        .expect("start second sidecar");
        assert_ne!(manager2.api_token(), expected_token);
        let pid2 = manager2.pid().expect("second sidecar pid");
        let forced_outcome = manager2.shutdown();
        assert!(matches!(forced_outcome, ShutdownOutcome::Forced { .. }));
        assert!(wait_pid_dead(pid2, Duration::from_secs(5)));

        unsafe {
            match prev_db {
                Some(v) => std::env::set_var("DATABASE_PATH", v),
                None => std::env::remove_var("DATABASE_PATH"),
            }
            match prev_log {
                Some(v) => std::env::set_var("LOG_DIR", v),
                None => std::env::remove_var("LOG_DIR"),
            }
        }
        let _ = std::fs::remove_dir_all(&temp_root);
    }
}
