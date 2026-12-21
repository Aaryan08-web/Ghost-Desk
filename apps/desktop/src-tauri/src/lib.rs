use std::{process::{Child, Command, Stdio}, sync::Mutex, thread, time::Duration};
use tauri::{Manager, RunEvent};

struct BackendProcess(Mutex<Option<Child>>);

#[cfg_attr(debug_assertions, allow(unused_variables))]
fn start_backend(app: &tauri::App) -> Result<Child, String> {
    // Development uses the project venv. Production uses the PyInstaller sidecar.
    #[cfg(debug_assertions)]
    let mut command = {
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../backend");
        let python = root.join(".venv/Scripts/python.exe");
        let mut c = if python.exists() { Command::new(python) } else { Command::new("py") };
        c.current_dir(&root).args(["-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8000"]);
        c
    };
    #[cfg(not(debug_assertions))]
    let mut command = {
        let sidecar = app.path().resource_dir().map_err(|e| e.to_string())?.join("ghost-backend.exe");
        let mut c = Command::new(sidecar);
        c
    };
    command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    command.spawn().map_err(|e| format!("Could not start GHOST engine: {e}"))
}

#[tauri::command]
fn app_version() -> &'static str { env!("CARGO_PKG_VERSION") }

pub fn run() {
    let app = tauri::Builder::default()
        .manage(BackendProcess(Mutex::new(None)))
        .invoke_handler(tauri::generate_handler![app_version])
        .setup(|app| {
            let child = start_backend(app).map_err(std::io::Error::other)?;
            *app.state::<BackendProcess>().0.lock().unwrap() = Some(child);
            // Give the local API a moment to bind before the UI's first health check.
            thread::sleep(Duration::from_millis(350));
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while building GHOST desktop application");

    app.run(|handle, event| {
        if let RunEvent::Exit = event {
            if let Some(state) = handle.try_state::<BackendProcess>() {
                if let Ok(mut guard) = state.0.lock() {
                    if let Some(mut child) = guard.take() { let _ = child.kill(); let _ = child.wait(); }
                }
            }
        }
    });
}
