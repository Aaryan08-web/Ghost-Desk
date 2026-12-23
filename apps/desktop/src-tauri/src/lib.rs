mod backend;

use std::sync::Arc;

use backend::{BackendApiSession, BackendConfig, BackendManager, BackendRuntime, BackendStatus};
use tauri::{Manager, RunEvent};

struct BackendState(Arc<BackendRuntime>);

#[tauri::command]
fn app_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[tauri::command]
fn backend_status(state: tauri::State<'_, BackendState>) -> BackendStatus {
    state.0.status()
}

#[tauri::command]
fn backend_api_session(state: tauri::State<'_, BackendState>) -> Result<BackendApiSession, String> {
    state.0.api_session()
}

fn resolve_launch_spec(
    handle: &tauri::AppHandle,
) -> Result<backend::LaunchSpec, backend::BackendError> {
    #[cfg(debug_assertions)]
    {
        let _ = handle;
        backend::dev_launch_spec()
    }

    #[cfg(not(debug_assertions))]
    {
        let resource_dir = handle
            .path()
            .resource_dir()
            .map_err(|e| backend::BackendError::SpawnFailed(e.to_string()))?;
        backend::release_launch_spec(resource_dir)
    }
}

fn launch_async(
    runtime: &Arc<BackendRuntime>,
    handle: tauri::AppHandle,
    allow_initial: bool,
) -> Result<BackendStatus, String> {
    runtime.spawn_start(allow_initial, move |cancel| {
        let spec = resolve_launch_spec(&handle)?;
        BackendManager::start_with_spec_cancellable(spec, BackendConfig::default(), cancel)
    })
}

#[tauri::command]
fn retry_backend(
    handle: tauri::AppHandle,
    state: tauri::State<'_, BackendState>,
) -> Result<BackendStatus, String> {
    launch_async(&state.0, handle, false)
}

#[tauri::command]
async fn pick_workspace_directory() -> Result<Option<String>, String> {
    #[cfg(windows)]
    {
        tauri::async_runtime::spawn_blocking(|| {
            use std::os::windows::process::CommandExt;
            use std::process::Command;

            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            let script = concat!(
                "Add-Type -AssemblyName System.Windows.Forms; ",
                "$d = New-Object System.Windows.Forms.FolderBrowserDialog; ",
                "$d.Description = 'Select a project directory for read-only GHOST inspection'; ",
                "$d.ShowNewFolderButton = $false; ",
                "if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { ",
                "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; ",
                "Write-Output $d.SelectedPath }"
            );
            let output = Command::new("powershell.exe")
                .args(["-NoProfile", "-NonInteractive", "-Sta", "-Command", script])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| format!("Could not open folder picker: {e}"))?;
            if !output.status.success() {
                return Err("Folder picker exited unexpectedly.".to_string());
            }
            let selected = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if selected.is_empty() {
                Ok(None)
            } else {
                Ok(Some(selected))
            }
        })
        .await
        .map_err(|e| format!("Folder picker task failed: {e}"))?
    }

    #[cfg(not(windows))]
    {
        Err("Native directory picker is only implemented on Windows.".to_string())
    }
}

pub fn run() {
    let runtime = Arc::new(BackendRuntime::new());
    let app = tauri::Builder::default()
        .manage(BackendState(Arc::clone(&runtime)))
        .invoke_handler(tauri::generate_handler![
            app_version,
            backend_status,
            backend_api_session,
            retry_backend,
            pick_workspace_directory
        ])
        .setup(|app| {
            let state = app.state::<BackendState>();
            // Start asynchronously so the window opens even if backend startup fails.
            if let Err(err) = launch_async(&state.0, app.handle().clone(), true) {
                eprintln!("GHOST backend initial launch error: {err}");
            }
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while building GHOST desktop application");

    app.run(|handle, event| {
        if let RunEvent::Exit = event {
            if let Some(state) = handle.try_state::<BackendState>() {
                let outcome = state.0.shutdown();
                eprintln!("GHOST backend shutdown outcome: {outcome:?}");
            }
        }
    });
}
