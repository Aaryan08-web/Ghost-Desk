mod backend;

use std::sync::Mutex;

use backend::{BackendConfig, BackendManager};
use tauri::{Manager, RunEvent};

struct BackendState(Mutex<Option<BackendManager>>);

#[tauri::command]
fn app_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

fn start_managed_backend(app: &tauri::App) -> Result<BackendManager, backend::BackendError> {
    #[cfg(debug_assertions)]
    let spec = {
        let _ = app;
        backend::dev_launch_spec()?
    };

    #[cfg(not(debug_assertions))]
    let spec = {
        let resource_dir = app
            .path()
            .resource_dir()
            .map_err(|e| backend::BackendError::SpawnFailed(e.to_string()))?;
        backend::release_launch_spec(resource_dir)?
    };

    BackendManager::start_with_spec(spec, BackendConfig::default())
}

fn store_backend_manager(state: &BackendState, manager: BackendManager) {
    let mut guard = state.0.lock().unwrap_or_else(|poison| poison.into_inner());
    *guard = Some(manager);
}

fn shutdown_managed_backend(handle: &tauri::AppHandle) {
    let Some(state) = handle.try_state::<BackendState>() else {
        return;
    };
    let manager = {
        let mut guard = state.0.lock().unwrap_or_else(|poison| poison.into_inner());
        guard.take()
    };
    if let Some(mut manager) = manager {
        let outcome = manager.shutdown();
        eprintln!("GHOST backend shutdown outcome: {outcome:?}");
    }
}

pub fn run() {
    let app = tauri::Builder::default()
        .manage(BackendState(Mutex::new(None)))
        .invoke_handler(tauri::generate_handler![app_version])
        .setup(|app| {
            let manager = start_managed_backend(app).map_err(|err| {
                eprintln!("GHOST backend startup failed: {err}");
                std::io::Error::other(err.to_string())
            })?;
            eprintln!(
                "GHOST backend ready (pid={:?}, instance_id={})",
                manager.pid(),
                manager.instance_id()
            );
            let state = app.state::<BackendState>();
            store_backend_manager(&state, manager);
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while building GHOST desktop application");

    app.run(|handle, event| {
        if let RunEvent::Exit = event {
            shutdown_managed_backend(handle);
        }
    });
}
