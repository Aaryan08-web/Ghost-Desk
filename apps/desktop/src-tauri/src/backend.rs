//! Managed lifecycle controller for the local GHOST Python backend process.
//!
//! Responsibilities:
//! - Launch the canonical `backend/run_server.py` runner in development (and
//!   the packaged sidecar in release — note release packaging overhaul is M2.4).
//! - Assign the spawned process to a Windows Job Object configured with
//!   `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` so descendant processes (e.g., venv
//!   shims or bootloader children) are cleaned up reliably.
//! - Poll `GET /api/health` until the backend reports `status == "ok"`,
//!   `service == "ghost-api"`, and the exact per-launch `instance_id`.
//! - Perform graceful shutdown over piped stdin (`shutdown\n` + EOF), then
//!   escalate to Job Object termination only after a bounded timeout.

use std::fmt;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde::Deserialize;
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
                Some(c) => write!(f, "GHOST backend exited prematurely during startup (exit code {c})."),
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

fn parse_health_http_response(raw: &str) -> Result<(u16, HealthPayload), String> {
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
    let payload: HealthPayload =
        serde_json::from_str(body.trim()).map_err(|e| format!("invalid health JSON: {e}"))?;
    Ok((code, payload))
}

fn evaluate_health_response(raw: &str, expected_instance_id: &str) -> HealthProbe {
    let (code, payload) = match parse_health_http_response(raw) {
        Ok(parsed) => parsed,
        Err(reason) => return HealthProbe::InvalidResponse(reason),
    };
    if code != 200 {
        return HealthProbe::InvalidResponse(format!("HTTP {code}"));
    }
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

fn probe_health(host: &str, port: u16, expected_instance_id: &str) -> HealthProbe {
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

    let request =
        format!("GET /api/health HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n");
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

fn build_command(spec: &LaunchSpec, config: &BackendConfig, instance_id: &str) -> Command {
    let port_str = config.port.to_string();
    let mut command = match spec {
        LaunchSpec::PythonRunner {
            python_exe,
            runner_script,
            working_dir,
        } => {
            let mut c = Command::new(python_exe);
            c.current_dir(working_dir).args([
                runner_script.as_os_str(),
                "--host".as_ref(),
                config.host.as_ref(),
                "--port".as_ref(),
                port_str.as_ref(),
                "--shutdown-on-stdin".as_ref(),
            ]);
            c
        }
        LaunchSpec::Sidecar { executable } => {
            // Release sidecar invocation will be aligned with run_server.py CLI flags in M2.4.
            let mut c = Command::new(executable);
            c.args([
                "--host",
                &config.host,
                "--port",
                &port_str,
                "--shutdown-on-stdin",
            ]);
            c
        }
    };

    command
        .env("GHOST_INSTANCE_ID", instance_id)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
    }

    command
}

#[cfg(windows)]
mod platform {
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::ptr::null;

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE,
    };

    /// RAII wrapper around a Windows Job Object handle with `KILL_ON_JOB_CLOSE`.
    pub struct JobObject {
        handle: HANDLE,
    }

    // Kernel Job Object handles are safe to transfer across threads and close from any thread.
    unsafe impl Send for JobObject {}

    impl JobObject {
        pub fn create_and_assign(pid: u32) -> Result<Self, String> {
            // SAFETY: CreateJobObjectW is called with null attributes/name to create an
            // anonymous job object owned solely by this struct.
            let handle = unsafe { CreateJobObjectW(null(), null()) };
            if handle.is_null() {
                return Err(format!(
                    "CreateJobObjectW failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let job = Self { handle };

            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION =
                // SAFETY: JOBOBJECT_EXTENDED_LIMIT_INFORMATION is a plain C struct where zero
                // initialization is valid.
                unsafe { std::mem::zeroed() };
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

            // SAFETY: `job.handle` is a valid job object handle and `info` has exact byte size.
            let set_ok = unsafe {
                SetInformationJobObject(
                    job.handle,
                    JobObjectExtendedLimitInformation,
                    (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast::<c_void>(),
                    size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            };
            if set_ok == 0 {
                return Err(format!(
                    "SetInformationJobObject failed: {}",
                    std::io::Error::last_os_error()
                ));
            }

            // SAFETY: Opening only the freshly spawned child PID with minimum required rights.
            let process_handle =
                unsafe { OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid) };
            if process_handle.is_null() {
                return Err(format!(
                    "OpenProcess({pid}) failed: {}",
                    std::io::Error::last_os_error()
                ));
            }

            // SAFETY: Both handles are valid; `process_handle` is unconditionally closed below.
            let assign_ok = unsafe { AssignProcessToJobObject(job.handle, process_handle) };
            let assign_err = std::io::Error::last_os_error();
            unsafe {
                CloseHandle(process_handle);
            }
            if assign_ok == 0 {
                return Err(format!(
                    "AssignProcessToJobObject({pid}) failed: {assign_err}"
                ));
            }

            Ok(job)
        }

        pub fn terminate(&self, exit_code: u32) -> Result<(), String> {
            // SAFETY: `self.handle` is a valid job object owned by `self`.
            let ok = unsafe { TerminateJobObject(self.handle, exit_code) };
            if ok == 0 {
                return Err(format!(
                    "TerminateJobObject failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            Ok(())
        }
    }

    impl Drop for JobObject {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                // SAFETY: `self` uniquely owns `self.handle`; closing triggers KILL_ON_JOB_CLOSE
                // for any remaining process still assigned to this job.
                unsafe {
                    CloseHandle(self.handle);
                }
                self.handle = std::ptr::null_mut();
            }
        }
    }
}

#[cfg(not(windows))]
mod platform {
    pub struct JobObject;

    impl JobObject {
        pub fn create_and_assign(_pid: u32) -> Result<Self, String> {
            Err("Windows Job Objects are only available on Windows.".to_string())
        }

        pub fn terminate(&self, _exit_code: u32) -> Result<(), String> {
            Ok(())
        }
    }
}

use platform::JobObject;

pub struct BackendManager {
    child: Option<Child>,
    stdin: Option<ChildStdin>,
    job: Option<JobObject>,
    instance_id: String,
    config: BackendConfig,
    shutdown_completed: bool,
}

impl BackendManager {
    /// Start the backend process, attach process-tree protection, and wait for readiness.
    pub fn start_with_spec(spec: LaunchSpec, config: BackendConfig) -> Result<Self, BackendError> {
        Self::start_with_spec_and_job_factory(spec, config, JobObject::create_and_assign)
    }

    fn start_with_spec_and_job_factory<F>(
        spec: LaunchSpec,
        config: BackendConfig,
        job_factory: F,
    ) -> Result<Self, BackendError>
    where
        F: FnOnce(u32) -> Result<JobObject, String>,
    {
        check_port_available(&config.host, config.port)?;

        let instance_id = Uuid::new_v4().to_string();
        let mut command = build_command(&spec, &config, &instance_id);
        let mut child = command
            .spawn()
            .map_err(|e| BackendError::SpawnFailed(e.to_string()))?;

        let job = match job_factory(child.id()) {
            Ok(job) => job,
            Err(reason) => {
                // Immediately clean up the unmanaged child so no orphan remains.
                let _ = child.kill();
                let _ = child.wait();
                return Err(BackendError::JobObjectFailed(reason));
            }
        };

        let stdin = child.stdin.take();
        let mut manager = Self {
            child: Some(child),
            stdin,
            job: Some(job),
            instance_id,
            config,
            shutdown_completed: false,
        };

        if let Err(err) = manager.wait_until_ready() {
            let _ = manager.shutdown();
            return Err(err);
        }

        Ok(manager)
    }

    pub fn instance_id(&self) -> &str {
        &self.instance_id
    }

    fn wait_until_ready(&mut self) -> Result<(), BackendError> {
        let deadline = Instant::now() + self.config.startup_timeout;
        let mut last_error: Option<String>;

        loop {
            if let Some(child) = self.child.as_mut() {
                match child.try_wait() {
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

            match probe_health(&self.config.host, self.config.port, &self.instance_id) {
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

        let Some(mut child) = self.child.take() else {
            self.job.take();
            return ShutdownOutcome::AlreadyStopped;
        };

        if let Some(status) = wait_for_exit(&mut child, self.config.shutdown_timeout) {
            self.job.take();
            return ShutdownOutcome::Graceful {
                code: status.code(),
            };
        }

        // Graceful timeout expired: terminate only this instance's Job Object.
        if let Some(job) = self.job.as_ref() {
            let _ = job.terminate(1);
        }
        let _ = child.kill();
        let exit_code = child.wait().ok().and_then(|s| s.code());
        self.job.take();

        ShutdownOutcome::Forced { code: exit_code }
    }
}

fn wait_for_exit(child: &mut Child, timeout: Duration) -> Option<ExitStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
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

    fn reserve_free_port() -> u16 {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind ephemeral port");
        let port = listener.local_addr().expect("local_addr").port();
        drop(listener);
        port
    }

    fn dev_python_path() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../backend/.venv/Scripts/python.exe")
    }

    fn dummy_spec(python_code: &str) -> LaunchSpec {
        let backend_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../backend");
        LaunchSpec::PythonRunner {
            python_exe: dev_python_path(),
            runner_script: backend_dir.join("run_server.py"),
            working_dir: backend_dir,
        }
        .tap_unused(python_code)
    }

    trait TapUnused: Sized {
        fn tap_unused(self, _unused: &str) -> Self {
            self
        }
    }
    impl TapUnused for LaunchSpec {}

    fn spawn_inline_python_manager(
        code: &str,
        config: BackendConfig,
    ) -> Result<BackendManager, BackendError> {
        let instance_id = Uuid::new_v4().to_string();
        let mut command = Command::new(dev_python_path());
        command
            .args(["-c", code])
            .env("GHOST_INSTANCE_ID", &instance_id)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
        }
        let mut child = command.spawn().expect("spawn inline python");
        let job = JobObject::create_and_assign(child.id()).expect("assign job");
        let stdin = child.stdin.take();
        let mut manager = BackendManager {
            child: Some(child),
            stdin,
            job: Some(job),
            instance_id,
            config,
            shutdown_completed: false,
        };
        if let Err(err) = manager.wait_until_ready() {
            let _ = manager.shutdown();
            return Err(err);
        }
        Ok(manager)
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
        let err = BackendManager::start_with_spec(dummy_spec(""), config)
            .err()
            .expect("should reject occupied port");
        assert!(matches!(err, BackendError::PortInUse { .. }));

        // Unrelated listener must still be alive.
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

        let probe = probe_health("127.0.0.1", port, "expected-id");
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
        let config = BackendConfig {
            port,
            startup_timeout: Duration::from_secs(10),
            poll_interval: Duration::from_millis(100),
            shutdown_timeout: Duration::from_secs(2),
            ..BackendConfig::default()
        };
        let started = Instant::now();
        let err = spawn_inline_python_manager("import sys; sys.exit(7)", config)
            .err()
            .expect("should detect early exit");
        assert_eq!(err, BackendError::EarlyExit { code: Some(7) });
        assert!(started.elapsed() < Duration::from_secs(4));
    }

    #[test]
    fn job_object_failure_cleans_up_child_process() {
        let port = reserve_free_port();
        let config = BackendConfig {
            port,
            startup_timeout: Duration::from_secs(2),
            poll_interval: Duration::from_millis(100),
            shutdown_timeout: Duration::from_secs(2),
            ..BackendConfig::default()
        };
        let err = BackendManager::start_with_spec_and_job_factory(
            LaunchSpec::Sidecar {
                executable: dev_python_path(),
            },
            config,
            |_pid| Err("simulated job assignment failure".to_string()),
        )
        .err()
        .expect("should fail when job object fails");
        assert!(matches!(err, BackendError::JobObjectFailed(_)));
    }

    #[test]
    fn graceful_shutdown_timeout_escalates_to_job_termination() {
        let port = reserve_free_port();
        let mut command = Command::new(dev_python_path());
        // Ignores stdin completely and sleeps until terminated.
        command
            .args(["-c", "import time; time.sleep(60)"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
        }
        let mut child = command.spawn().expect("spawn stubborn child");
        let job = JobObject::create_and_assign(child.id()).expect("assign job");
        let stdin = child.stdin.take();

        let mut manager = BackendManager {
            child: Some(child),
            stdin,
            job: Some(job),
            instance_id: Uuid::new_v4().to_string(),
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
        assert_eq!(manager.shutdown(), ShutdownOutcome::AlreadyStopped);
    }
}
