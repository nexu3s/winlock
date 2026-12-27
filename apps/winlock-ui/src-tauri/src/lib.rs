pub mod commands;
pub mod ipc_client;
pub mod overlay;
pub mod tray;
pub mod updater;

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use tauri::{Emitter, Manager, WindowEvent};
use tracing_subscriber::EnvFilter;
use winlock_ipc::IpcRequest;
use winlock_windows::{
    apply_window_backdrop, query_system_theme, spawn_global_hotkey, spawn_system_theme_watcher,
    strip_native_caption_sysmenu, GlobalHotkeyHandle, ThemeWatcherHandle, WindowBackdrop,
};

use crate::ipc_client::AppState;
use crate::tray::TrayState;

pub struct ThemeControllerState {
    pub theme_mode: Mutex<String>,
    pub main_backdrop: Mutex<WindowBackdrop>,
    pub _watcher: Mutex<Option<ThemeWatcherHandle>>,
    pub _panic_hotkey: Mutex<Option<GlobalHotkeyHandle>>,
}

impl ThemeControllerState {
    pub fn new() -> Self {
        Self {
            theme_mode: Mutex::new("system".to_string()),
            main_backdrop: Mutex::new(WindowBackdrop::MicaAlt),
            _watcher: Mutex::new(None),
            _panic_hotkey: Mutex::new(None),
        }
    }
}

pub fn apply_backdrop_for_app(app: &tauri::AppHandle, is_dark: bool, backdrop: WindowBackdrop) {
    if let Some(main_win) = app.get_webview_window("main") {
        if let Ok(hwnd) = overlay::extract_hwnd(&main_win) {
            let _ = apply_window_backdrop(hwnd, backdrop, is_dark);
        }
    }
    if let Some(overlay_win) = app.get_webview_window(overlay::LOCK_OVERLAY_LABEL) {
        if let Ok(hwnd) = overlay::extract_hwnd(&overlay_win) {
            let _ = apply_window_backdrop(hwnd, WindowBackdrop::Acrylic, is_dark);
        }
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
impl Default for ThemeControllerState {
    fn default() -> Self {
        Self::new()
    }
}

pub fn run() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .try_init();

    let app_state = Arc::new(AppState::new());

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_single_instance::init(|app, args, _cwd| {
            // Respect `--minimized` if triggered by autostart while already running.
            if !args.iter().any(|a| a.eq_ignore_ascii_case("--minimized")) {
                tray::show_main_window(app);
            }
        }))
        .manage(app_state)
        .manage(TrayState::new())
        .manage(ThemeControllerState::new())
        .setup(|app| {
            tray::setup_tray(app.handle())?;

            let sys_theme = query_system_theme();
            apply_backdrop_for_app(app.handle(), sys_theme.is_dark, WindowBackdrop::MicaAlt);

            // Support silent background startup in System Tray on Windows logon (`winlock-ui.exe --minimized`).
            // Main window starts hidden in tauri.conf.json so `--minimized` never flashes a window!
            let start_minimized =
                std::env::args().any(|arg| arg.eq_ignore_ascii_case("--minimized"));
            let state = app.state::<Arc<AppState>>();
            if start_minimized {
                state.main_window_visible.store(false, Ordering::SeqCst);
                if let Some(main_win) = app.get_webview_window("main") {
                    let _ = main_win.hide();
                }
            } else {
                state.main_window_visible.store(true, Ordering::SeqCst);
                if let Some(main_win) = app.get_webview_window("main") {
                    let _ = main_win.show();
                    let _ = main_win.set_focus();
                }
            }

            if let Some(overlay_win) = app.get_webview_window(overlay::LOCK_OVERLAY_LABEL) {
                let state = app.state::<Arc<AppState>>();
                let _ = overlay::apply_capture_exclusion(&overlay_win, &state);
            }

            let app_handle = app.handle().clone();
            let watcher = spawn_system_theme_watcher(move |next_sys_theme| {
                let theme_ctrl = app_handle.state::<ThemeControllerState>();
                let mode = theme_ctrl
                    .theme_mode
                    .lock()
                    .map(|g| g.clone())
                    .unwrap_or_else(|_| "system".to_string());
                let backdrop = theme_ctrl
                    .main_backdrop
                    .lock()
                    .map(|g| *g)
                    .unwrap_or(WindowBackdrop::MicaAlt);
                if mode == "system" {
                    apply_backdrop_for_app(&app_handle, next_sys_theme.is_dark, backdrop);
                }
                let _ = app_handle.emit("winlock://system-theme-changed", &next_sys_theme);
            });
            if let Ok(mut guard) = app.state::<ThemeControllerState>()._watcher.lock() {
                *guard = Some(watcher);
            }

            // Global Panic Veil Hotkey (Ctrl+Shift+H) -> immediately hides & locks stream-sensitive apps.
            let panic_app = app.handle().clone();
            if let Some(hk) = spawn_global_hotkey("Ctrl+Shift+H", move || {
                let handle = panic_app.clone();
                tauri::async_runtime::spawn(async move {
                    let st = handle.state::<Arc<AppState>>();
                    let _ = st.send_request(IpcRequest::TriggerPanicVeil).await;
                });
            }) {
                if let Ok(mut guard) = app.state::<ThemeControllerState>()._panic_hotkey.lock() {
                    *guard = Some(hk);
                }
            }

            ipc_client::spawn_event_subscriber(app.handle().clone());
            Ok(())
        })
        .on_window_event(|window, event| match event {
            WindowEvent::Resized(_) | WindowEvent::Focused(true) => {
                if window.label() == "main" {
                    if let Some(wv) = window.app_handle().get_webview_window("main") {
                        if let Ok(hwnd) = overlay::extract_hwnd(&wv) {
                            strip_native_caption_sysmenu(hwnd);
                        }
                    }
                }
            }
            WindowEvent::CloseRequested { api, .. } => {
                let label = window.label();
                if label == "main" {
                    let state = window.app_handle().state::<Arc<AppState>>();
                    if !state.allow_exit.load(Ordering::SeqCst) {
                        api.prevent_close();
                        if state.close_to_tray.load(Ordering::SeqCst) {
                            state.main_window_visible.store(false, Ordering::SeqCst);
                            let _ = window.hide();
                            // Re-lock WinLock UI whenever hidden to tray so reopening requires auth!
                            let app_handle = window.app_handle().clone();
                            tauri::async_runtime::spawn(async move {
                                let st = app_handle.state::<Arc<AppState>>();
                                st.set_admin_token(None).await;
                                let _ = app_handle.emit("winlock://ui-locked", ());
                            });
                        } else if !state.is_service_connected() {
                            // If winlock-service is offline in Quit mode, allow closing cleanly instead of trapping the user.
                            state.allow_exit.store(true, Ordering::SeqCst);
                            window.app_handle().exit(0);
                        } else {
                            // Even in "Quit on Close" mode, quitting requires master auth (SEC-03).
                            let _ = window.app_handle().emit("winlock://open-quit-auth", ());
                        }
                    }
                } else if label == overlay::LOCK_OVERLAY_LABEL {
                    overlay::handle_overlay_close_requested(window.app_handle(), api);
                }
            }
            _ => {}
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_service_connection_status,
            commands::get_cached_admin_token,
            commands::clear_cached_admin_token,
            commands::ping_service,
            commands::get_status,
            commands::initialize_vault,
            commands::verify_auth,
            commands::submit_unlock,
            commands::cancel_unlock,
            commands::reset_credentials_with_recovery_key,
            commands::list_locked_apps,
            commands::upsert_locked_app,
            commands::remove_locked_app,
            commands::list_groups,
            commands::upsert_group,
            commands::remove_group,
            commands::list_profiles,
            commands::set_active_profile,
            commands::upsert_profile,
            commands::remove_profile,
            commands::get_security_config,
            commands::update_auth_method,
            commands::begin_totp_setup,
            commands::confirm_totp_setup,
            commands::disable_auth_method,
            commands::regenerate_recovery_keys,
            commands::get_settings,
            commands::update_settings,
            commands::lock_all_now,
            commands::pause_protection,
            commands::resume_protection,
            commands::query_audit_logs,
            commands::verify_audit_chain,
            commands::export_encrypted_backup,
            commands::import_encrypted_backup,
            commands::scan_installed_apps,
            commands::list_running_apps,
            commands::resolve_shortcut_target,
            commands::extract_app_icon,
            commands::check_windows_hello_availability,
            commands::trigger_windows_hello,
            commands::get_overlay_affinity_status,
            commands::get_pending_lock_prompt,
            commands::get_pending_lock_prompts,
            commands::show_lock_overlay_preview,
            commands::hide_lock_overlay_cmd,
            commands::confirm_quit_app,
            commands::get_system_theme,
            commands::apply_window_theme,
            commands::get_stream_guard_status,
            commands::set_stream_guard_manual,
            commands::trigger_panic_veil,
            commands::get_repair_mode_status,
            commands::enable_repair_mode,
            commands::disable_repair_mode,
            commands::check_bitlocker_status_cmd,
            commands::inspect_app_pe_identity,
            commands::get_autostart_enabled,
            commands::set_autostart_enabled,
            commands::set_close_to_tray,
            commands::is_main_window_visible,
            commands::check_github_updates,
            commands::download_and_install_update,
            commands::open_external_url,
            commands::export_audit_logs_csv,
        ])
        .run(tauri::generate_context!())
        .expect("error while running WinLock Tauri application");
}
