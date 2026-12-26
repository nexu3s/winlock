use std::sync::atomic::Ordering;
use std::sync::Arc;

use base64::Engine as _;
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, State};
use winlock_ipc::{
    AppGroup, AuditEntry, AuditEventKind, AuthMethod, AuthProof, AuthResult, CredentialInput,
    IpcRequest, IpcResponse, LockPromptPayload, LockedApp, PatternGridSize, Profile,
    RepairModeConfig, RepairModeStatus, SecurityConfigSnapshot, ServiceStatus, StreamGuardStatus,
    UiAndSecuritySettings, UnlockOutcome,
};
use winlock_windows::{
    check_bitlocker_status, check_hello_availability, extract_icon_data_uri,
    get_window_display_affinity, inspect_pe_identity, list_running_apps as win_list_running_apps,
    query_system_theme, request_hello_verification_for_window, resolve_lnk_target, scan_uwp_apps,
    scan_win32_apps, BitLockerStatus, DiscoveredApp, HelloAvailability, HelloVerifyOutcome,
    PeIdentity, RunningProcess, WindowBackdrop, WindowsSystemTheme,
};

use crate::ipc_client::AppState;
use crate::{apply_backdrop_for_app, overlay, tray, ThemeControllerState};

#[derive(Debug, Serialize)]
pub struct PongInfo {
    pub version: String,
    pub dev_mode: bool,
}

#[derive(Debug, Serialize)]
pub struct VaultInitializedDto {
    pub recovery_keys: Vec<String>,
    pub admin_token: String,
}

#[derive(Debug, Serialize)]
pub struct TotpEnrollmentDto {
    pub secret_base32: String,
    pub otpauth_uri: String,
    pub qr_svg: String,
}

#[derive(Debug, Serialize)]
pub struct AuditLogsDto {
    pub entries: Vec<AuditEntry>,
    pub total: usize,
}

#[derive(Debug, Serialize)]
pub struct AuditChainStatusDto {
    pub valid: bool,
    pub checked_count: usize,
    pub error: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct InstalledAppsScanDto {
    pub win32: Vec<DiscoveredApp>,
    pub uwp: Vec<DiscoveredApp>,
}

#[derive(Debug, Serialize)]
pub struct HelloAvailabilityDto {
    pub available: bool,
    pub status: String,
    pub detail: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct WindowsHelloPromptResult {
    pub status: String,
    pub detail: Option<String>,
    pub ui_session_nonce: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct OverlayAffinityStatusDto {
    pub excluded: bool,
    pub affinity: u32,
}

#[tauri::command]
pub fn get_service_connection_status(state: State<'_, Arc<AppState>>) -> bool {
    state.is_service_connected()
}

#[tauri::command]
pub async fn get_cached_admin_token(
    state: State<'_, Arc<AppState>>,
) -> Result<Option<String>, String> {
    Ok(state.get_admin_token().await)
}

#[tauri::command]
pub async fn clear_cached_admin_token(state: State<'_, Arc<AppState>>) -> Result<(), String> {
    state.set_admin_token(None).await;
    Ok(())
}

#[tauri::command]
pub async fn ping_service(state: State<'_, Arc<AppState>>) -> Result<PongInfo, String> {
    match state.send_request(IpcRequest::Ping).await? {
        IpcResponse::Pong { version, dev_mode } => Ok(PongInfo { version, dev_mode }),
        other => Err(format!("Unexpected IPC response for Ping: {other:?}")),
    }
}

#[tauri::command]
pub async fn get_status(state: State<'_, Arc<AppState>>) -> Result<ServiceStatus, String> {
    match state.send_request(IpcRequest::GetStatus).await? {
        IpcResponse::Status(status) => Ok(status),
        other => Err(format!("Unexpected IPC response for GetStatus: {other:?}")),
    }
}

#[tauri::command]
pub async fn initialize_vault(
    state: State<'_, Arc<AppState>>,
    master_password: String,
    pin: Option<String>,
    pattern: Option<(PatternGridSize, Vec<u8>)>,
    language: String,
    theme: String,
) -> Result<VaultInitializedDto, String> {
    match state
        .send_request(IpcRequest::InitializeVault {
            master_password,
            pin,
            pattern,
            language,
            theme,
        })
        .await?
    {
        IpcResponse::VaultInitialized {
            recovery_keys,
            admin_token,
        } => Ok(VaultInitializedDto {
            recovery_keys,
            admin_token,
        }),
        other => Err(format!(
            "Unexpected IPC response for InitializeVault: {other:?}"
        )),
    }
}

#[tauri::command]
pub async fn verify_auth(
    state: State<'_, Arc<AppState>>,
    credential: CredentialInput,
    totp_code: Option<String>,
) -> Result<AuthResult, String> {
    match state
        .send_request(IpcRequest::VerifyAuth {
            credential,
            totp_code,
        })
        .await?
    {
        IpcResponse::AuthResult(res) => Ok(res),
        other => Err(format!("Unexpected IPC response for VerifyAuth: {other:?}")),
    }
}

#[tauri::command]
pub async fn submit_unlock(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    challenge_id: String,
    credential: CredentialInput,
    totp_code: Option<String>,
) -> Result<UnlockOutcome, String> {
    match state
        .send_request(IpcRequest::SubmitUnlock {
            challenge_id,
            credential,
            totp_code,
        })
        .await?
    {
        IpcResponse::UnlockOutcome(outcome) => {
            let is_stale_challenge = outcome
                .error
                .as_deref()
                .is_some_and(|e| e.to_ascii_lowercase().contains("challenge not found"));
            if outcome.granted || outcome.terminated || is_stale_challenge {
                let (_, next_front) = state.remove_lock_prompt(&outcome.challenge_id).await;
                let queue_len = state.pending_lock_prompts.read().await.len();
                let _ = app.emit("winlock://lock-queue-changed", queue_len);
                if let Some(next) = next_front {
                    overlay::show_lock_overlay(&app);
                    let _ = app.emit("winlock://lock-prompt", &next);
                } else {
                    overlay::hide_lock_overlay(&app);
                }
            }
            Ok(outcome)
        }
        other => Err(format!(
            "Unexpected IPC response for SubmitUnlock: {other:?}"
        )),
    }
}

#[tauri::command]
pub async fn cancel_unlock(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    challenge_id: String,
) -> Result<(), String> {
    let (_, next_front) = state.remove_lock_prompt(&challenge_id).await;
    let queue_len = state.pending_lock_prompts.read().await.len();
    let _ = app.emit("winlock://lock-queue-changed", queue_len);
    if let Some(next) = next_front {
        overlay::show_lock_overlay(&app);
        let _ = app.emit("winlock://lock-prompt", &next);
    } else {
        overlay::hide_lock_overlay(&app);
    }

    match state
        .send_request(IpcRequest::CancelUnlock { challenge_id })
        .await?
    {
        IpcResponse::Ok => Ok(()),
        other => Err(format!(
            "Unexpected IPC response for CancelUnlock: {other:?}"
        )),
    }
}

#[tauri::command]
pub async fn reset_credentials_with_recovery_key(
    state: State<'_, Arc<AppState>>,
    recovery_key: String,
    new_master_password: String,
    clear_pin: bool,
    clear_pattern: bool,
) -> Result<(), String> {
    match state
        .send_request(IpcRequest::ResetCredentialsWithRecoveryKey {
            recovery_key,
            new_master_password,
            clear_pin,
            clear_pattern,
        })
        .await?
    {
        IpcResponse::Ok => Ok(()),
        other => Err(format!(
            "Unexpected IPC response for ResetCredentialsWithRecoveryKey: {other:?}"
        )),
    }
}

#[tauri::command]
pub async fn list_locked_apps(state: State<'_, Arc<AppState>>) -> Result<Vec<LockedApp>, String> {
    match state.send_request(IpcRequest::ListLockedApps).await? {
        IpcResponse::LockedApps(apps) => Ok(apps),
        other => Err(format!(
            "Unexpected IPC response for ListLockedApps: {other:?}"
        )),
    }
}

#[tauri::command]
pub async fn upsert_locked_app(
    state: State<'_, Arc<AppState>>,
    auth: AuthProof,
    app: LockedApp,
) -> Result<(), String> {
    match state
        .send_request(IpcRequest::UpsertLockedApp { auth, app })
        .await?
    {
        IpcResponse::Ok => Ok(()),
        other => Err(format!(
            "Unexpected IPC response for UpsertLockedApp: {other:?}"
        )),
    }
}

#[tauri::command]
pub async fn remove_locked_app(
    state: State<'_, Arc<AppState>>,
    auth: AuthProof,
    app_id: String,
) -> Result<(), String> {
    match state
        .send_request(IpcRequest::RemoveLockedApp { auth, app_id })
        .await?
    {
        IpcResponse::Ok => Ok(()),
        other => Err(format!(
            "Unexpected IPC response for RemoveLockedApp: {other:?}"
        )),
    }
}

#[tauri::command]
pub async fn list_groups(state: State<'_, Arc<AppState>>) -> Result<Vec<AppGroup>, String> {
    match state.send_request(IpcRequest::ListGroups).await? {
        IpcResponse::Groups(groups) => Ok(groups),
        other => Err(format!("Unexpected IPC response for ListGroups: {other:?}")),
    }
}

#[tauri::command]
pub async fn upsert_group(
    state: State<'_, Arc<AppState>>,
    auth: AuthProof,
    group: AppGroup,
) -> Result<(), String> {
    match state
        .send_request(IpcRequest::UpsertGroup { auth, group })
        .await?
    {
        IpcResponse::Ok => Ok(()),
        other => Err(format!(
            "Unexpected IPC response for UpsertGroup: {other:?}"
        )),
    }
}

#[tauri::command]
pub async fn remove_group(
    state: State<'_, Arc<AppState>>,
    auth: AuthProof,
    group_id: String,
) -> Result<(), String> {
    match state
        .send_request(IpcRequest::RemoveGroup { auth, group_id })
        .await?
    {
        IpcResponse::Ok => Ok(()),
        other => Err(format!(
            "Unexpected IPC response for RemoveGroup: {other:?}"
        )),
    }
}

#[tauri::command]
pub async fn list_profiles(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<Profile>, String> {
    match state.send_request(IpcRequest::ListProfiles).await? {
        IpcResponse::Profiles(profiles) => {
            tray::refresh_tray_profiles(&app, &profiles);
            Ok(profiles)
        }
        other => Err(format!(
            "Unexpected IPC response for ListProfiles: {other:?}"
        )),
    }
}

#[tauri::command]
pub async fn set_active_profile(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    auth: AuthProof,
    profile_id: String,
) -> Result<(), String> {
    match state
        .send_request(IpcRequest::SetActiveProfile { auth, profile_id })
        .await?
    {
        IpcResponse::Ok => {
            if let Ok(IpcResponse::Profiles(profiles)) =
                state.send_request(IpcRequest::ListProfiles).await
            {
                tray::refresh_tray_profiles(&app, &profiles);
                let _ = app.emit("winlock://profiles-changed", &profiles);
            }
            Ok(())
        }
        other => Err(format!(
            "Unexpected IPC response for SetActiveProfile: {other:?}"
        )),
    }
}

#[tauri::command]
pub async fn upsert_profile(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    auth: AuthProof,
    profile: Profile,
) -> Result<(), String> {
    match state
        .send_request(IpcRequest::UpsertProfile { auth, profile })
        .await?
    {
        IpcResponse::Ok => {
            if let Ok(IpcResponse::Profiles(profiles)) =
                state.send_request(IpcRequest::ListProfiles).await
            {
                tray::refresh_tray_profiles(&app, &profiles);
            }
            Ok(())
        }
        other => Err(format!(
            "Unexpected IPC response for UpsertProfile: {other:?}"
        )),
    }
}

#[tauri::command]
pub async fn remove_profile(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    auth: AuthProof,
    profile_id: String,
) -> Result<(), String> {
    match state
        .send_request(IpcRequest::RemoveProfile { auth, profile_id })
        .await?
    {
        IpcResponse::Ok => {
            if let Ok(IpcResponse::Profiles(profiles)) =
                state.send_request(IpcRequest::ListProfiles).await
            {
                tray::refresh_tray_profiles(&app, &profiles);
            }
            Ok(())
        }
        other => Err(format!(
            "Unexpected IPC response for RemoveProfile: {other:?}"
        )),
    }
}

#[tauri::command]
pub async fn get_security_config(
    state: State<'_, Arc<AppState>>,
) -> Result<SecurityConfigSnapshot, String> {
    match state.send_request(IpcRequest::GetSecurityConfig).await? {
        IpcResponse::SecurityConfig(cfg) => Ok(cfg),
        other => Err(format!(
            "Unexpected IPC response for GetSecurityConfig: {other:?}"
        )),
    }
}

#[tauri::command]
pub async fn update_auth_method(
    state: State<'_, Arc<AppState>>,
    auth: AuthProof,
    credential: CredentialInput,
) -> Result<(), String> {
    match state
        .send_request(IpcRequest::UpdateAuthMethod { auth, credential })
        .await?
    {
        IpcResponse::Ok => Ok(()),
        other => Err(format!(
            "Unexpected IPC response for UpdateAuthMethod: {other:?}"
        )),
    }
}

#[tauri::command]
pub async fn begin_totp_setup(
    state: State<'_, Arc<AppState>>,
    auth: AuthProof,
    account_label: String,
) -> Result<TotpEnrollmentDto, String> {
    match state
        .send_request(IpcRequest::BeginTotpSetup {
            auth,
            account_label,
        })
        .await?
    {
        IpcResponse::TotpEnrollment {
            secret_base32,
            otpauth_uri,
            qr_svg,
        } => Ok(TotpEnrollmentDto {
            secret_base32,
            otpauth_uri,
            qr_svg,
        }),
        other => Err(format!(
            "Unexpected IPC response for BeginTotpSetup: {other:?}"
        )),
    }
}

#[tauri::command]
pub async fn confirm_totp_setup(
    state: State<'_, Arc<AppState>>,
    auth: AuthProof,
    secret_base32: String,
    code: String,
) -> Result<(), String> {
    match state
        .send_request(IpcRequest::ConfirmTotpSetup {
            auth,
            secret_base32,
            code,
        })
        .await?
    {
        IpcResponse::Ok => Ok(()),
        other => Err(format!(
            "Unexpected IPC response for ConfirmTotpSetup: {other:?}"
        )),
    }
}

#[tauri::command]
pub async fn disable_auth_method(
    state: State<'_, Arc<AppState>>,
    auth: AuthProof,
    method: AuthMethod,
) -> Result<(), String> {
    match state
        .send_request(IpcRequest::DisableAuthMethod { auth, method })
        .await?
    {
        IpcResponse::Ok => Ok(()),
        other => Err(format!(
            "Unexpected IPC response for DisableAuthMethod: {other:?}"
        )),
    }
}

#[tauri::command]
pub async fn regenerate_recovery_keys(
    state: State<'_, Arc<AppState>>,
    auth: AuthProof,
) -> Result<Vec<String>, String> {
    match state
        .send_request(IpcRequest::RegenerateRecoveryKeys { auth })
        .await?
    {
        IpcResponse::RecoveryKeys(keys) => Ok(keys),
        other => Err(format!(
            "Unexpected IPC response for RegenerateRecoveryKeys: {other:?}"
        )),
    }
}

#[tauri::command]
pub async fn get_settings(
    state: State<'_, Arc<AppState>>,
) -> Result<UiAndSecuritySettings, String> {
    match state.send_request(IpcRequest::GetSettings).await? {
        IpcResponse::Settings(settings) => Ok(settings),
        other => Err(format!(
            "Unexpected IPC response for GetSettings: {other:?}"
        )),
    }
}

#[tauri::command]
pub async fn update_settings(
    state: State<'_, Arc<AppState>>,
    auth: AuthProof,
    settings: UiAndSecuritySettings,
) -> Result<(), String> {
    match state
        .send_request(IpcRequest::UpdateSettings { auth, settings })
        .await?
    {
        IpcResponse::Ok => Ok(()),
        other => Err(format!(
            "Unexpected IPC response for UpdateSettings: {other:?}"
        )),
    }
}

#[tauri::command]
pub async fn lock_all_now(state: State<'_, Arc<AppState>>) -> Result<(), String> {
    match state.send_request(IpcRequest::LockAllNow).await? {
        IpcResponse::Ok => Ok(()),
        other => Err(format!("Unexpected IPC response for LockAllNow: {other:?}")),
    }
}

#[tauri::command]
pub async fn pause_protection(
    state: State<'_, Arc<AppState>>,
    auth: AuthProof,
    duration_secs: Option<u64>,
) -> Result<(), String> {
    match state
        .send_request(IpcRequest::PauseProtection {
            auth,
            duration_secs,
        })
        .await?
    {
        IpcResponse::Ok => Ok(()),
        other => Err(format!(
            "Unexpected IPC response for PauseProtection: {other:?}"
        )),
    }
}

#[tauri::command]
pub async fn resume_protection(
    state: State<'_, Arc<AppState>>,
    auth: AuthProof,
) -> Result<(), String> {
    match state
        .send_request(IpcRequest::ResumeProtection { auth })
        .await?
    {
        IpcResponse::Ok => Ok(()),
        other => Err(format!(
            "Unexpected IPC response for ResumeProtection: {other:?}"
        )),
    }
}

#[tauri::command]
pub async fn query_audit_logs(
    state: State<'_, Arc<AppState>>,
    limit: usize,
    offset: usize,
    event_kind: Option<AuditEventKind>,
    search: Option<String>,
) -> Result<AuditLogsDto, String> {
    match state
        .send_request(IpcRequest::QueryAuditLogs {
            limit,
            offset,
            event_kind,
            search,
        })
        .await?
    {
        IpcResponse::AuditLogs { entries, total } => Ok(AuditLogsDto { entries, total }),
        other => Err(format!(
            "Unexpected IPC response for QueryAuditLogs: {other:?}"
        )),
    }
}

#[tauri::command]
pub async fn verify_audit_chain(
    state: State<'_, Arc<AppState>>,
) -> Result<AuditChainStatusDto, String> {
    match state.send_request(IpcRequest::VerifyAuditChain).await? {
        IpcResponse::AuditChainStatus {
            valid,
            checked_count,
            error,
        } => Ok(AuditChainStatusDto {
            valid,
            checked_count,
            error,
        }),
        other => Err(format!(
            "Unexpected IPC response for VerifyAuditChain: {other:?}"
        )),
    }
}

#[tauri::command]
pub async fn export_encrypted_backup(
    state: State<'_, Arc<AppState>>,
    auth: AuthProof,
    passphrase: String,
    output_path: Option<String>,
) -> Result<String, String> {
    let backup_bytes_b64 = match state
        .send_request(IpcRequest::ExportEncryptedBackup { auth, passphrase })
        .await?
    {
        IpcResponse::BackupData { backup_bytes_b64 } => backup_bytes_b64,
        other => {
            return Err(format!(
                "Unexpected IPC response for ExportEncryptedBackup: {other:?}"
            ))
        }
    };

    if let Some(path) = output_path.filter(|p| !p.trim().is_empty()) {
        let raw = base64::engine::general_purpose::STANDARD
            .decode(&backup_bytes_b64)
            .map_err(|e| format!("Failed to decode backup bytes: {e}"))?;
        std::fs::write(&path, raw)
            .map_err(|e| format!("Failed to write backup file '{path}': {e}"))?;
    }

    Ok(backup_bytes_b64)
}

#[tauri::command]
pub async fn import_encrypted_backup(
    state: State<'_, Arc<AppState>>,
    auth: AuthProof,
    backup_bytes_b64: Option<String>,
    input_path: Option<String>,
    passphrase: String,
) -> Result<(), String> {
    let encoded = if let Some(b64) = backup_bytes_b64.filter(|s| !s.trim().is_empty()) {
        b64
    } else if let Some(path) = input_path.filter(|p| !p.trim().is_empty()) {
        let bytes = std::fs::read(&path)
            .map_err(|e| format!("Failed to read backup file '{path}': {e}"))?;
        base64::engine::general_purpose::STANDARD.encode(bytes)
    } else {
        return Err("No backup data or file path provided".to_string());
    };

    match state
        .send_request(IpcRequest::ImportEncryptedBackup {
            auth,
            backup_bytes_b64: encoded,
            passphrase,
        })
        .await?
    {
        IpcResponse::Ok => Ok(()),
        other => Err(format!(
            "Unexpected IPC response for ImportEncryptedBackup: {other:?}"
        )),
    }
}

#[tauri::command]
pub async fn scan_installed_apps() -> Result<InstalledAppsScanDto, String> {
    tokio::task::spawn_blocking(|| {
        let win32 = scan_win32_apps().map_err(|e| format!("Win32 app scan failed: {e}"))?;
        let uwp = scan_uwp_apps().map_err(|e| format!("UWP app scan failed: {e}"))?;
        Ok(InstalledAppsScanDto { win32, uwp })
    })
    .await
    .map_err(|e| format!("App scan task panicked: {e}"))?
}

#[tauri::command]
pub async fn list_running_apps() -> Result<Vec<RunningProcess>, String> {
    tokio::task::spawn_blocking(|| {
        win_list_running_apps().map_err(|e| format!("Running apps scan failed: {e}"))
    })
    .await
    .map_err(|e| format!("Running apps task panicked: {e}"))?
}

#[tauri::command]
pub async fn resolve_shortcut_target(path: String) -> Result<String, String> {
    tokio::task::spawn_blocking(move || {
        resolve_lnk_target(&path).map_err(|e| format!("Failed to resolve shortcut target: {e}"))
    })
    .await
    .map_err(|e| format!("Shortcut resolution task panicked: {e}"))?
}

#[tauri::command]
pub async fn extract_app_icon(path: String) -> Result<Option<String>, String> {
    tokio::task::spawn_blocking(move || extract_icon_data_uri(&path))
        .await
        .map_err(|e| format!("Icon extraction task panicked: {e}"))
}

#[tauri::command]
pub async fn check_windows_hello_availability() -> Result<HelloAvailabilityDto, String> {
    tokio::task::spawn_blocking(|| match check_hello_availability() {
        HelloAvailability::Available => HelloAvailabilityDto {
            available: true,
            status: "available".to_string(),
            detail: None,
        },
        HelloAvailability::DeviceNotPresent => HelloAvailabilityDto {
            available: false,
            status: "device_not_present".to_string(),
            detail: None,
        },
        HelloAvailability::NotConfiguredForUser => HelloAvailabilityDto {
            available: false,
            status: "not_configured_for_user".to_string(),
            detail: None,
        },
        HelloAvailability::DisabledByPolicy => HelloAvailabilityDto {
            available: false,
            status: "disabled_by_policy".to_string(),
            detail: None,
        },
        HelloAvailability::Unknown(reason) => HelloAvailabilityDto {
            available: false,
            status: "unknown".to_string(),
            detail: Some(reason),
        },
    })
    .await
    .map_err(|e| format!("Hello availability check panicked: {e}"))
}

#[tauri::command]
pub async fn trigger_windows_hello(
    window: tauri::WebviewWindow,
    state: State<'_, Arc<AppState>>,
    prompt_message: String,
) -> Result<WindowsHelloPromptResult, String> {
    // Always bind Windows Hello to the exact window that invoked it (main vs lock-overlay).
    let hwnd = overlay::extract_hwnd(&window)?;
    let outcome = request_hello_verification_for_window(hwnd, &prompt_message).await;

    match outcome {
        HelloVerifyOutcome::Verified => {
            let nonce = state.current_session_nonce().await;
            Ok(WindowsHelloPromptResult {
                status: "verified".to_string(),
                detail: None,
                ui_session_nonce: nonce,
            })
        }
        HelloVerifyOutcome::Canceled => Ok(WindowsHelloPromptResult {
            status: "canceled".to_string(),
            detail: None,
            ui_session_nonce: None,
        }),
        HelloVerifyOutcome::NotAvailable(reason) => Ok(WindowsHelloPromptResult {
            status: "not_available".to_string(),
            detail: Some(reason),
            ui_session_nonce: None,
        }),
        HelloVerifyOutcome::Failed(reason) => Ok(WindowsHelloPromptResult {
            status: "failed".to_string(),
            detail: Some(reason),
            ui_session_nonce: None,
        }),
    }
}

#[tauri::command]
pub fn get_overlay_affinity_status(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<OverlayAffinityStatusDto, String> {
    let Some(win) = app.get_webview_window(overlay::LOCK_OVERLAY_LABEL) else {
        return Ok(OverlayAffinityStatusDto {
            excluded: state.overlay_affinity_excluded.load(Ordering::SeqCst),
            affinity: 0,
        });
    };
    let hwnd = overlay::extract_hwnd(&win)?;
    let affinity = get_window_display_affinity(hwnd)
        .map_err(|e| format!("Failed to read display affinity: {e}"))?;
    let excluded = affinity == 0x0000_0011;
    state
        .overlay_affinity_excluded
        .store(excluded, Ordering::SeqCst);
    Ok(OverlayAffinityStatusDto { excluded, affinity })
}

#[tauri::command]
pub async fn get_pending_lock_prompt(
    state: State<'_, Arc<AppState>>,
) -> Result<Option<LockPromptPayload>, String> {
    Ok(state.front_lock_prompt().await)
}

#[tauri::command]
pub async fn get_pending_lock_prompts(
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<LockPromptPayload>, String> {
    Ok(state.all_lock_prompts().await)
}

#[tauri::command]
pub async fn show_lock_overlay_preview(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    payload: LockPromptPayload,
) -> Result<(), String> {
    let (is_front, queue_len) = state.push_lock_prompt(payload.clone()).await;
    overlay::show_lock_overlay(&app);
    if is_front {
        let _ = app.emit("winlock://lock-prompt", &payload);
    }
    let _ = app.emit("winlock://lock-queue-changed", queue_len);
    Ok(())
}

#[tauri::command]
pub async fn hide_lock_overlay_cmd(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<(), String> {
    let (_, next_front) = state.pop_front_lock_prompt().await;
    let queue_len = state.pending_lock_prompts.read().await.len();
    let _ = app.emit("winlock://lock-queue-changed", queue_len);
    if let Some(next) = next_front {
        overlay::show_lock_overlay(&app);
        let _ = app.emit("winlock://lock-prompt", &next);
    } else {
        overlay::hide_lock_overlay(&app);
    }
    Ok(())
}

#[tauri::command]
pub fn confirm_quit_app(app: AppHandle, state: State<'_, Arc<AppState>>) {
    state.allow_exit.store(true, Ordering::SeqCst);
    app.exit(0);
}

#[tauri::command]
pub async fn get_system_theme() -> WindowsSystemTheme {
    tauri::async_runtime::spawn_blocking(query_system_theme)
        .await
        .unwrap_or_else(|_| query_system_theme())
}

#[tauri::command]
pub async fn apply_window_theme(
    app: AppHandle,
    theme_ctrl: State<'_, ThemeControllerState>,
    theme_mode: String,
    backdrop: Option<String>,
) -> Result<WindowsSystemTheme, String> {
    let sys = tauri::async_runtime::spawn_blocking(query_system_theme)
        .await
        .map_err(|e| format!("query_system_theme failed: {e}"))?;
    let normalized_mode = match theme_mode.as_str() {
        "dark" => "dark".to_string(),
        "light" => "light".to_string(),
        _ => "system".to_string(),
    };
    let effective_dark = match normalized_mode.as_str() {
        "dark" => true,
        "light" => false,
        _ => sys.is_dark,
    };
    let next_backdrop = match backdrop.as_deref() {
        Some("mica") => WindowBackdrop::Mica,
        Some("acrylic") => WindowBackdrop::Acrylic,
        Some("mica_alt") => WindowBackdrop::MicaAlt,
        None => theme_ctrl
            .main_backdrop
            .lock()
            .map(|g| *g)
            .unwrap_or(WindowBackdrop::MicaAlt),
        _ => WindowBackdrop::MicaAlt,
    };

    if let Ok(mut m) = theme_ctrl.theme_mode.lock() {
        *m = normalized_mode;
    }
    if let Ok(mut b) = theme_ctrl.main_backdrop.lock() {
        *b = next_backdrop;
    }

    apply_backdrop_for_app(&app, effective_dark, next_backdrop);
    Ok(sys)
}

#[tauri::command]
pub async fn get_stream_guard_status(
    state: State<'_, Arc<AppState>>,
) -> Result<StreamGuardStatus, String> {
    match state.send_request(IpcRequest::GetStreamGuardStatus).await? {
        IpcResponse::StreamGuardStatus(status) => Ok(status),
        other => Err(format!(
            "Unexpected IPC response for GetStreamGuardStatus: {other:?}"
        )),
    }
}

#[tauri::command]
pub async fn set_stream_guard_manual(
    state: State<'_, Arc<AppState>>,
    auth: Option<AuthProof>,
    armed: bool,
) -> Result<StreamGuardStatus, String> {
    match state
        .send_request(IpcRequest::SetStreamGuardManual { auth, armed })
        .await?
    {
        IpcResponse::StreamGuardStatus(status) => Ok(status),
        other => Err(format!(
            "Unexpected IPC response for SetStreamGuardManual: {other:?}"
        )),
    }
}

#[tauri::command]
pub async fn trigger_panic_veil(
    state: State<'_, Arc<AppState>>,
) -> Result<StreamGuardStatus, String> {
    match state.send_request(IpcRequest::TriggerPanicVeil).await? {
        IpcResponse::StreamGuardStatus(status) => Ok(status),
        other => Err(format!(
            "Unexpected IPC response for TriggerPanicVeil: {other:?}"
        )),
    }
}

#[tauri::command]
pub async fn get_repair_mode_status(
    state: State<'_, Arc<AppState>>,
) -> Result<RepairModeStatus, String> {
    match state.send_request(IpcRequest::GetRepairModeStatus).await? {
        IpcResponse::RepairModeStatus(status) => Ok(status),
        other => Err(format!(
            "Unexpected IPC response for GetRepairModeStatus: {other:?}"
        )),
    }
}

#[tauri::command]
pub async fn enable_repair_mode(
    state: State<'_, Arc<AppState>>,
    auth: AuthProof,
    config: RepairModeConfig,
) -> Result<RepairModeStatus, String> {
    match state
        .send_request(IpcRequest::EnableRepairMode { auth, config })
        .await?
    {
        IpcResponse::RepairModeStatus(status) => Ok(status),
        other => Err(format!(
            "Unexpected IPC response for EnableRepairMode: {other:?}"
        )),
    }
}

#[tauri::command]
pub async fn disable_repair_mode(
    state: State<'_, Arc<AppState>>,
    auth: AuthProof,
) -> Result<RepairModeStatus, String> {
    match state
        .send_request(IpcRequest::DisableRepairMode { auth })
        .await?
    {
        IpcResponse::RepairModeStatus(status) => Ok(status),
        other => Err(format!(
            "Unexpected IPC response for DisableRepairMode: {other:?}"
        )),
    }
}

#[tauri::command]
pub fn check_bitlocker_status_cmd() -> BitLockerStatus {
    check_bitlocker_status()
}

#[tauri::command]
pub async fn inspect_app_pe_identity(path: String) -> Result<PeIdentity, String> {
    tauri::async_runtime::spawn_blocking(move || inspect_pe_identity(&path))
        .await
        .map_err(|e| format!("PE identity task failed: {e}"))
}

#[tauri::command]
pub fn get_autostart_enabled() -> bool {
    winlock_windows::get_windows_autostart_enabled()
}

#[tauri::command]
pub fn set_autostart_enabled(enabled: bool) -> Result<bool, String> {
    let exe =
        std::env::current_exe().map_err(|e| format!("Failed to locate WinLock executable: {e}"))?;
    winlock_windows::set_windows_autostart_enabled(enabled, &exe.to_string_lossy())
        .map_err(|e| format!("Failed to update Windows startup setting: {e}"))?;
    Ok(winlock_windows::get_windows_autostart_enabled())
}

#[tauri::command]
pub fn set_close_to_tray(state: State<'_, Arc<AppState>>, close_to_tray: bool) {
    state.close_to_tray.store(close_to_tray, Ordering::SeqCst);
}

#[tauri::command]
pub fn is_main_window_visible(state: State<'_, Arc<AppState>>) -> bool {
    state.main_window_visible.load(Ordering::SeqCst)
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateCheckResult {
    pub status: String, // "up_to_date" | "update_available" | "offline"
    pub current_version: String,
    pub latest_version: Option<String>,
    pub release_url: Option<String>,
    pub detail: Option<String>,
}

fn parse_semver_tuple(raw: &str) -> Option<(u32, u32, u32)> {
    let clean = raw.trim().trim_start_matches(['v', 'V']);
    let core = clean.split('-').next().unwrap_or(clean);
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().unwrap_or("0").parse().ok()?;
    let patch = parts.next().unwrap_or("0").parse().ok()?;
    Some((major, minor, patch))
}

fn fetch_github_latest_release_winhttp() -> Result<String, String> {
    use std::ffi::c_void;

    #[link(name = "winhttp")]
    extern "system" {
        fn WinHttpOpen(
            agent: *const u16,
            access_type: u32,
            proxy: *const u16,
            proxy_bypass: *const u16,
            flags: u32,
        ) -> *mut c_void;
        fn WinHttpConnect(
            session: *mut c_void,
            server_name: *const u16,
            server_port: u16,
            reserved: u32,
        ) -> *mut c_void;
        fn WinHttpOpenRequest(
            connect: *mut c_void,
            verb: *const u16,
            object_name: *const u16,
            version: *const u16,
            referrer: *const u16,
            accept_types: *const *const u16,
            flags: u32,
        ) -> *mut c_void;
        fn WinHttpAddRequestHeaders(
            request: *mut c_void,
            headers: *const u16,
            headers_length: u32,
            modifiers: u32,
        ) -> i32;
        fn WinHttpSetTimeouts(
            handle: *mut c_void,
            resolve_ms: i32,
            connect_ms: i32,
            send_ms: i32,
            receive_ms: i32,
        ) -> i32;
        fn WinHttpSendRequest(
            request: *mut c_void,
            headers: *const u16,
            headers_length: u32,
            optional: *mut c_void,
            optional_length: u32,
            total_length: u32,
            context: usize,
        ) -> i32;
        fn WinHttpReceiveResponse(request: *mut c_void, reserved: *mut c_void) -> i32;
        fn WinHttpQueryDataAvailable(request: *mut c_void, available: *mut u32) -> i32;
        fn WinHttpReadData(
            request: *mut c_void,
            buffer: *mut u8,
            to_read: u32,
            read: *mut u32,
        ) -> i32;
        fn WinHttpCloseHandle(handle: *mut c_void) -> i32;
    }

    const WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY: u32 = 4;
    const WINHTTP_FLAG_SECURE: u32 = 0x0080_0000;
    const WINHTTP_ADDREQ_FLAG_ADD: u32 = 0x2000_0000;
    const INTERNET_DEFAULT_HTTPS_PORT: u16 = 443;

    let to_wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() };

    let agent = to_wide("WinLock-Desktop/1.0");
    let host = to_wide("api.github.com");
    let verb = to_wide("GET");
    let path = to_wide("/repos/nexu3s/winlock/releases/latest");
    let hdrs = to_wide("Accept: application/vnd.github+json\r\n");

    unsafe {
        let session = WinHttpOpen(
            agent.as_ptr(),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        if session.is_null() {
            return Err("WinHttpOpen failed".into());
        }
        let _ = WinHttpSetTimeouts(session, 4000, 4000, 4000, 5000);

        let connect = WinHttpConnect(session, host.as_ptr(), INTERNET_DEFAULT_HTTPS_PORT, 0);
        if connect.is_null() {
            let _ = WinHttpCloseHandle(session);
            return Err("WinHttpConnect failed".into());
        }

        let req = WinHttpOpenRequest(
            connect,
            verb.as_ptr(),
            path.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            WINHTTP_FLAG_SECURE,
        );
        if req.is_null() {
            let _ = WinHttpCloseHandle(connect);
            let _ = WinHttpCloseHandle(session);
            return Err("WinHttpOpenRequest failed".into());
        }

        let _ = WinHttpAddRequestHeaders(req, hdrs.as_ptr(), u32::MAX, WINHTTP_ADDREQ_FLAG_ADD);
        let sent = WinHttpSendRequest(req, std::ptr::null(), 0, std::ptr::null_mut(), 0, 0, 0);
        let received = if sent != 0 {
            WinHttpReceiveResponse(req, std::ptr::null_mut())
        } else {
            0
        };

        let mut body = Vec::new();
        if received != 0 {
            loop {
                let mut avail: u32 = 0;
                if WinHttpQueryDataAvailable(req, &mut avail) == 0 || avail == 0 {
                    break;
                }
                let to_read = avail.min(8192);
                let mut chunk = vec![0u8; to_read as usize];
                let mut read: u32 = 0;
                if WinHttpReadData(req, chunk.as_mut_ptr(), to_read, &mut read) == 0 || read == 0 {
                    break;
                }
                body.extend_from_slice(&chunk[..read as usize]);
                if body.len() > 262_144 {
                    break;
                }
            }
        }

        let _ = WinHttpCloseHandle(req);
        let _ = WinHttpCloseHandle(connect);
        let _ = WinHttpCloseHandle(session);

        if received == 0 || body.is_empty() {
            return Err("Unable to reach GitHub Releases".into());
        }
        String::from_utf8(body).map_err(|e| format!("Invalid UTF-8 response: {e}"))
    }
}

#[tauri::command]
pub async fn check_github_updates() -> UpdateCheckResult {
    let current = env!("CARGO_PKG_VERSION").to_string();
    let res = tauri::async_runtime::spawn_blocking(fetch_github_latest_release_winhttp).await;

    match res {
        Ok(Ok(json_str)) => {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&json_str) {
                if let Some(tag) = val.get("tag_name").and_then(|v| v.as_str()) {
                    let release_url = val
                        .get("html_url")
                        .and_then(|v| v.as_str())
                        .map(String::from);
                    let cur_v = parse_semver_tuple(&current).unwrap_or((1, 0, 0));
                    let lat_v = parse_semver_tuple(tag).unwrap_or(cur_v);
                    if lat_v > cur_v {
                        return UpdateCheckResult {
                            status: "update_available".into(),
                            current_version: current,
                            latest_version: Some(tag.to_string()),
                            release_url,
                            detail: None,
                        };
                    }
                    return UpdateCheckResult {
                        status: "up_to_date".into(),
                        current_version: current,
                        latest_version: Some(tag.to_string()),
                        release_url,
                        detail: None,
                    };
                }
                // GitHub API error JSON (e.g. 403 rate-limit or 404 Not Found) carries `"message"`.
                if let Some(msg) = val.get("message").and_then(|v| v.as_str()) {
                    return UpdateCheckResult {
                        status: "offline".into(),
                        current_version: current,
                        latest_version: None,
                        release_url: Some("https://github.com/nexu3s/winlock/releases".into()),
                        detail: Some(msg.to_string()),
                    };
                }
            }
            UpdateCheckResult {
                status: "offline".into(),
                current_version: current,
                latest_version: None,
                release_url: Some("https://github.com/nexu3s/winlock/releases".into()),
                detail: Some("Unexpected response from GitHub Releases.".into()),
            }
        }
        _ => UpdateCheckResult {
            status: "offline".into(),
            current_version: current,
            latest_version: None,
            release_url: Some("https://github.com/nexu3s/winlock/releases".into()),
            detail: Some("Could not contact GitHub Releases (offline or rate-limited).".into()),
        },
    }
}

fn csv_escape_safe(raw: &str) -> String {
    // Neutralize spreadsheet formula injection (=, +, -, @) before RFC 4180 quoting.
    let neutralized = if raw.starts_with(['=', '+', '-', '@']) {
        format!("'{raw}")
    } else {
        raw.to_string()
    };
    if neutralized.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", neutralized.replace('"', "\"\""))
    } else {
        neutralized
    }
}

#[tauri::command]
pub async fn export_audit_logs_csv(
    state: State<'_, Arc<AppState>>,
    output_path: String,
    event_kind: Option<AuditEventKind>,
    search: Option<String>,
) -> Result<usize, String> {
    let trimmed = output_path.trim();
    if !trimmed.to_ascii_lowercase().ends_with(".csv") {
        return Err("Export path must end with .csv".into());
    }
    let entries = match state
        .send_request(IpcRequest::QueryAuditLogs {
            limit: 5_000,
            offset: 0,
            event_kind,
            search,
        })
        .await?
    {
        IpcResponse::AuditLogs { entries, .. } => entries,
        other => {
            return Err(format!(
                "Unexpected IPC response for QueryAuditLogs: {other:?}"
            ))
        }
    };

    // UTF-8 BOM ensures Persian/Unicode characters open cleanly in Microsoft Excel.
    let mut csv =
        String::from("\u{FEFF}seq,timestamp,event_kind,target,outcome,details,entry_hash\r\n");
    for e in &entries {
        let details_str = serde_json::to_string(&e.details).unwrap_or_default();
        csv.push_str(&format!(
            "{},{},{},{},{},{},{}\r\n",
            e.seq,
            csv_escape_safe(&e.timestamp.to_rfc3339()),
            csv_escape_safe(&format!("{:?}", e.event_kind)),
            csv_escape_safe(&e.target),
            csv_escape_safe(&format!("{:?}", e.outcome)),
            csv_escape_safe(&details_str),
            csv_escape_safe(&e.entry_hash),
        ));
    }

    std::fs::write(trimmed, csv)
        .map_err(|e| format!("Failed to write CSV export '{trimmed}': {e}"))?;
    Ok(entries.len())
}
