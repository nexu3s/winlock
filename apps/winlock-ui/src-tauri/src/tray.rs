use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use tauri::menu::{Menu, MenuBuilder, MenuItem, MenuItemBuilder, Submenu, SubmenuBuilder};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager};
use tracing::warn;
use winlock_ipc::{AuthProof, IpcRequest, IpcResponse, Profile};

use crate::ipc_client::AppState;

const TRAY_ID: &str = "winlock-tray";
const MENU_OPEN: &str = "tray:open";
const MENU_QUICK_LOCK: &str = "tray:quick_lock";
const MENU_PAUSE: &str = "tray:pause_protection";
const MENU_QUIT: &str = "tray:quit";
const PROFILE_PREFIX: &str = "tray:profile:";

pub struct TrayState {
    profiles_submenu: Mutex<Option<Submenu<tauri::Wry>>>,
}

impl TrayState {
    pub fn new() -> Self {
        Self {
            profiles_submenu: Mutex::new(None),
        }
    }
}

impl Default for TrayState {
    fn default() -> Self {
        Self::new()
    }
}

pub fn show_main_window(app: &AppHandle) {
    let state = app.state::<Arc<AppState>>();
    state.main_window_visible.store(true, Ordering::SeqCst);
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    }
    let _ = app.emit("winlock://main-window-shown", ());
}

fn build_tray_menu(
    app: &AppHandle,
    profiles: &[Profile],
) -> tauri::Result<(Menu<tauri::Wry>, Submenu<tauri::Wry>)> {
    let open_item = MenuItemBuilder::with_id(MENU_OPEN, "Open WinLock").build(app)?;
    let quick_lock_item = MenuItemBuilder::with_id(MENU_QUICK_LOCK, "Quick Lock All").build(app)?;
    let pause_item = MenuItemBuilder::with_id(MENU_PAUSE, "Pause Protection...").build(app)?;

    let mut submenu_builder = SubmenuBuilder::new(app, "Switch Profile");
    if profiles.is_empty() {
        let empty = MenuItemBuilder::with_id("tray:profile:none", "Default (Active)")
            .enabled(false)
            .build(app)?;
        submenu_builder = submenu_builder.item(&empty);
    } else {
        for profile in profiles {
            let label = if profile.is_active {
                format!("* {}", profile.name)
            } else {
                profile.name.clone()
            };
            let item: MenuItem<tauri::Wry> =
                MenuItemBuilder::with_id(format!("{PROFILE_PREFIX}{}", profile.id), label)
                    .build(app)?;
            submenu_builder = submenu_builder.item(&item);
        }
    }
    let profiles_submenu = submenu_builder.build()?;

    let quit_item = MenuItemBuilder::with_id(MENU_QUIT, "Quit").build(app)?;

    let menu = MenuBuilder::new(app)
        .item(&open_item)
        .separator()
        .item(&quick_lock_item)
        .item(&pause_item)
        .item(&profiles_submenu)
        .separator()
        .item(&quit_item)
        .build()?;

    Ok((menu, profiles_submenu))
}

pub fn setup_tray(app: &AppHandle) -> tauri::Result<()> {
    let (menu, submenu) = build_tray_menu(app, &[])?;
    let tray_state = app.state::<TrayState>();
    if let Ok(mut guard) = tray_state.profiles_submenu.lock() {
        *guard = Some(submenu);
    }

    let mut builder = TrayIconBuilder::with_id(TRAY_ID)
        .menu(&menu)
        .tooltip("WinLock")
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| {
            let id = event.id().as_ref().to_string();
            handle_tray_menu_action(app, &id);
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        });

    if let Some(icon) = app.default_window_icon().cloned() {
        builder = builder.icon(icon);
    }

    builder.build(app)?;
    Ok(())
}

pub fn refresh_tray_profiles(app: &AppHandle, profiles: &[Profile]) {
    let Some(tray) = app.tray_by_id(TRAY_ID) else {
        return;
    };
    if let Ok((menu, submenu)) = build_tray_menu(app, profiles) {
        let tray_state = app.state::<TrayState>();
        if let Ok(mut guard) = tray_state.profiles_submenu.lock() {
            *guard = Some(submenu);
        }
        if let Err(err) = tray.set_menu(Some(menu)) {
            warn!(error = %err, "Failed to refresh tray profile menu");
        }
    }
}

fn is_auth_error(err: &str) -> bool {
    let lower = err.to_lowercase();
    lower.contains("unauthenticated")
        || lower.contains("admin_token_expired")
        || lower.contains("auth_failed")
        || lower.contains("token")
}

fn handle_tray_menu_action(app: &AppHandle, id: &str) {
    match id {
        MENU_OPEN => show_main_window(app),
        MENU_QUICK_LOCK => {
            let app_handle = app.clone();
            tauri::async_runtime::spawn(async move {
                let state = app_handle.state::<Arc<AppState>>();
                state.set_admin_token(None).await;
                let _ = app_handle.emit("winlock://ui-locked", ());
                if let Err(err) = state.send_request(IpcRequest::LockAllNow).await {
                    warn!(error = %err, "Quick Lock All from tray failed");
                }
            });
        }
        MENU_PAUSE => {
            show_main_window(app);
            let _ = app.emit("winlock://open-pause-modal", ());
        }
        MENU_QUIT => {
            let app_handle = app.clone();
            tauri::async_runtime::spawn(async move {
                let state = app_handle.state::<Arc<AppState>>();
                match state.send_request(IpcRequest::GetStatus).await {
                    Ok(IpcResponse::Status(status))
                        if status.initialized && status.protection_active =>
                    {
                        show_main_window(&app_handle);
                        let _ = app_handle.emit("winlock://open-quit-auth", ());
                    }
                    _ => {
                        state.allow_exit.store(true, Ordering::SeqCst);
                        app_handle.exit(0);
                    }
                }
            });
        }
        other if other.starts_with(PROFILE_PREFIX) => {
            let profile_id = other.trim_start_matches(PROFILE_PREFIX).to_string();
            let app_handle = app.clone();
            tauri::async_runtime::spawn(async move {
                let state = app_handle.state::<Arc<AppState>>();
                let Some(token) = state.get_admin_token().await else {
                    show_main_window(&app_handle);
                    let _ = app_handle.emit(
                        "tray-auth-required",
                        serde_json::json!({
                            "action": "set_active_profile",
                            "profile_id": profile_id,
                        }),
                    );
                    return;
                };

                if let Err(err) = state
                    .send_request(IpcRequest::SetActiveProfile {
                        auth: AuthProof::AdminToken { token },
                        profile_id: profile_id.clone(),
                    })
                    .await
                {
                    if is_auth_error(&err) {
                        state.set_admin_token(None).await;
                        show_main_window(&app_handle);
                        let _ = app_handle.emit(
                            "tray-auth-required",
                            serde_json::json!({
                                "action": "set_active_profile",
                                "profile_id": profile_id,
                            }),
                        );
                    } else {
                        warn!(error = %err, "Switch Profile from tray failed");
                    }
                    return;
                }

                if let Ok(IpcResponse::Profiles(profiles)) =
                    state.send_request(IpcRequest::ListProfiles).await
                {
                    refresh_tray_profiles(&app_handle, &profiles);
                    let _ = app_handle.emit("winlock://profiles-changed", &profiles);
                }
            });
        }
        _ => {}
    }
}
