mod commands;
mod modules;

use commands::AppState;
use std::time::Duration;
use tauri::Manager;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(AppState::default())
        .setup(|app| {
            let handle = app.handle().clone();
            std::thread::spawn(move || loop {
                std::thread::sleep(Duration::from_secs(1));
                commands::enforce_idle_lock(&handle);
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::create_vault,
            commands::generate_keyfile,
            commands::vault_requires_keyfile,
            commands::open_vault,
            commands::lock_vault,
            commands::report_activity,
            commands::vault_status,
            commands::list_files,
            commands::add_file,
            commands::extract_file,
            commands::remove_file,
            commands::export_backup,
            commands::change_credentials,
        ])
        .run(tauri::generate_context!())
        .expect("erro ao iniciar o aplicativo Tauri");
}
