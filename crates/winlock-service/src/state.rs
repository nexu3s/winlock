//! Runtime state, system/self process exclusions, PID-grouped lock challenges,
//! admin verification tokens, and Windows Hello IPC peer trust validation.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use chrono::{DateTime, Duration, Utc};
use tokio::sync::mpsc;
use uuid::Uuid;

use winlock_core::{
    Argon2Params, AuditEntry, CoreError, CoreResult, DpapiScope, LockPolicy, RepairBlockedAttempt,
    RepairModeConfig, RepairSessionReport, SessionStore, Vault,
};
use winlock_ipc::{
    ClientPeerInfo, IpcEvent, LockPromptPayload, RepairModeStatus, ServiceStatus, StreamGuardStatus,
};

/// Default lifetime of short-lived administrative verification tokens issued by `VerifyAuth`.
pub const ADMIN_TOKEN_TTL_SECS: i64 = 300;

/// Core Windows OS process names excluded ONLY when residing under `%SystemRoot%` (or when
/// kernel-protected without an accessible image path).
const SYSTEM_ROOT_EXCLUDED_NAMES: &[&str] = &[
    "applicationframehost.exe",
    "runtimebroker.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "smss.exe",
    "dwm.exe",
    "svchost.exe",
    "explorer.exe",
];

/// WinLock's own binaries, excluded only when matching current PID or verified install/dev directory.
const SELF_PROCESS_NAMES: &[&str] = &["winlock-service.exe", "winlock-ui.exe"];

/// Non-interactive Windows OS background infrastructure binaries residing strictly under
/// `%SystemRoot%` that Repair Mode must never terminate or log as user launch attempts.
const REPAIR_MODE_OS_PLUMBING_NAMES: &[&str] = &[
    "conhost.exe",
    "dllhost.exe",
    "sihost.exe",
    "ctfmon.exe",
    "taskhostw.exe",
    "backgroundtaskhost.exe",
    "searchprotocolhost.exe",
    "searchfilterhost.exe",
    "searchindexer.exe",
    "searchhost.exe",
    "shellexperiencehost.exe",
    "startmenuexperiencehost.exe",
    "textinputhost.exe",
    "lockapp.exe",
    "credentialuibroker.exe",
    "consent.exe",
    "smartscreen.exe",
    "pickerhost.exe",
    "audiodg.exe",
    "fontdrvhost.exe",
    "spoolsv.exe",
    "wmiprvse.exe",
    "werfault.exe",
    "wermgr.exe",
    "tabtip.exe",
    "chsime.exe",
    "openwith.exe",
    "tiworker.exe",
    "trustedinstaller.exe",
    "mousocoreworker.exe",
    "usoclient.exe",
    "musnotification.exe",
    "compattelrunner.exe",
    "dashost.exe",
    "wudfhost.exe",
    "sppsvc.exe",
    "upfc.exe",
    "ngciso.exe",
    "bioiso.exe",
    "lsaiso.exe",
    "useroobebroker.exe",
    "securityhealthsystray.exe",
    "securityhealthservice.exe",
    "msmpeng.exe",
    "nissrv.exe",
    "widgets.exe",
    "widgetservice.exe",
    "phoneexperiencehost.exe",
    "crossdeviceresume.exe",
    "gamebarpresencewriter.exe",
    "filecoauth.exe",
    "locationnotificationwindows.exe",
    "dataexchangehost.exe",
    "shellhost.exe",
    "systemtray.exe",
    "wlanext.exe",
    "prevhost.exe",
    "thumbcache.exe",
];

/// Active lock challenge grouping one or more suspended processes for a single `app_id`.
#[derive(Debug, Clone)]
pub struct PendingChallenge {
    pub challenge_id: String,
    pub app_id: String,
    pub app_name: String,
    pub exe_name: String,
    pub icon_data_uri: Option<String>,
    pub pids: Vec<u32>,
    pub hidden_hwnds: Vec<isize>,
    pub policy: LockPolicy,
    pub primary_verified: bool,
    pub created_at: DateTime<Utc>,
    pub timeout_secs: u64,
    pub prompt_sent: bool,
    /// When `true`, this challenge came from re-locking an already-running app (auto-relock,
    /// Stream Guard, or Lock All Now): timeout/cancel/orphan parks the app safely instead of
    /// calling `TerminateProcess`, preventing unsaved work loss.
    pub is_already_running: bool,
}

/// Active `SubscribeEvents` client stream registered with the service.
#[derive(Debug, Clone)]
pub struct SubscriberSession {
    #[allow(dead_code)]
    pub session_nonce: String,
    pub peer: ClientPeerInfo,
    pub sender: mpsc::Sender<IpcEvent>,
    #[allow(dead_code)]
    pub connected_at: DateTime<Utc>,
}

/// Shared mutable state for the WinLock guard service / dev daemon.
pub struct RuntimeState {
    pub dev_mode: bool,
    pub dpapi_scope: DpapiScope,
    pub vault: Vault,
    pub sessions: SessionStore,
    pub admin_tokens: HashMap<String, DateTime<Utc>>,
    pub active_subscribers: HashMap<String, SubscriberSession>,
    pub pending_challenges: HashMap<String, PendingChallenge>,
    pub app_to_challenge: HashMap<String, String>,
    pub pid_to_app: HashMap<u32, String>,
    pub app_to_pids: HashMap<String, HashSet<u32>>,
    /// Already-running (e.g. open or System Tray) PIDs & hidden HWNDs suspended immediately
    /// when a lock rule is added/enabled, restored cleanly on unlock, disable, remove, or pause.
    pub parked_locked_apps: HashMap<String, (Vec<u32>, Vec<isize>)>,
    /// Single source of truth of PIDs currently suspended via `NtSuspendProcess`, guaranteeing
    /// WinLock NEVER double-suspends a process (which would leave suspend_count >= 1 after resume).
    pub suspended_pids: HashSet<u32>,
    pub protection_paused: bool,
    pub paused_until: Option<DateTime<Utc>>,
    pub monitor_backend: String,
    pub hello_available: bool,
    pub argon2_params: Argon2Params,
    pub service_exe_dir: Option<PathBuf>,
    // Path 1: Stream Guard runtime state
    pub stream_guard_manual_armed: bool,
    pub stream_guard_detected_triggers: Vec<String>,
    pub stream_guard_notifications_suppressed: bool,
    pub stream_guard_prev_toast_value: Option<u32>,
    // Path 1: Repair / Lend My PC Mode runtime state
    pub repair_mode_active: bool,
    pub repair_mode_config: RepairModeConfig,
    pub repair_mode_started_at: Option<DateTime<Utc>>,
    pub repair_mode_blocked_attempts: Vec<RepairBlockedAttempt>,
    pub repair_mode_last_logged: HashMap<String, DateTime<Utc>>,
    pub repair_mode_last_report: Option<RepairSessionReport>,
    #[cfg(test)]
    pub skip_close_open_apps_on_repair_enable: bool,
}

impl RuntimeState {
    /// Create a new [`RuntimeState`] wrapping an opened (and optionally unlocked) [`Vault`].
    #[must_use]
    pub fn new(
        dev_mode: bool,
        dpapi_scope: DpapiScope,
        vault: Vault,
        monitor_backend: impl Into<String>,
        hello_available: bool,
    ) -> Self {
        let service_exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf));

        Self {
            dev_mode,
            dpapi_scope,
            vault,
            sessions: SessionStore::new(),
            admin_tokens: HashMap::new(),
            active_subscribers: HashMap::new(),
            pending_challenges: HashMap::new(),
            app_to_challenge: HashMap::new(),
            pid_to_app: HashMap::new(),
            app_to_pids: HashMap::new(),
            parked_locked_apps: HashMap::new(),
            suspended_pids: HashSet::new(),
            protection_paused: false,
            paused_until: None,
            monitor_backend: monitor_backend.into(),
            hello_available,
            argon2_params: Argon2Params::default(),
            service_exe_dir,
            stream_guard_manual_armed: false,
            stream_guard_detected_triggers: Vec::new(),
            stream_guard_notifications_suppressed: false,
            stream_guard_prev_toast_value: None,
            repair_mode_active: false,
            repair_mode_config: RepairModeConfig::default(),
            repair_mode_started_at: None,
            repair_mode_blocked_attempts: Vec::new(),
            repair_mode_last_logged: HashMap::new(),
            repair_mode_last_report: None,
            #[cfg(test)]
            skip_close_open_apps_on_repair_enable: false,
        }
    }

    /// Returns `true` when Stream Guard is currently armed (either manually or by an active trigger).
    #[must_use]
    pub fn is_stream_guard_armed(&self) -> bool {
        self.stream_guard_manual_armed || !self.stream_guard_detected_triggers.is_empty()
    }

    /// Builds a [`StreamGuardStatus`] snapshot.
    pub fn build_stream_guard_status(&self) -> CoreResult<StreamGuardStatus> {
        let config = if self.vault.is_unlocked() && self.vault.is_initialized().unwrap_or(false) {
            self.vault.get_settings()?.stream_guard
        } else {
            winlock_core::StreamGuardConfig::default()
        };
        let protected_app_count =
            if self.vault.is_unlocked() && self.vault.is_initialized().unwrap_or(false) {
                let apps = self.vault.list_locked_apps()?;
                let tagged = apps
                    .iter()
                    .filter(|a| a.enabled && a.stream_sensitive)
                    .count();
                if tagged > 0 {
                    tagged
                } else {
                    apps.iter().filter(|a| a.enabled).count()
                }
            } else {
                0
            };

        Ok(StreamGuardStatus {
            config,
            armed: self.is_stream_guard_armed(),
            manual_override: self.stream_guard_manual_armed,
            detected_triggers: self.stream_guard_detected_triggers.clone(),
            protected_app_count,
            notifications_suppressed: self.stream_guard_notifications_suppressed,
        })
    }

    /// Builds a [`RepairModeStatus`] snapshot.
    #[must_use]
    pub fn build_repair_mode_status(&self) -> RepairModeStatus {
        RepairModeStatus {
            active: self.repair_mode_active,
            config: self.repair_mode_config.clone(),
            started_at: self.repair_mode_started_at,
            blocked_attempts_count: self.repair_mode_blocked_attempts.len(),
            last_report: self.repair_mode_last_report.clone(),
        }
    }

    /// Returns `true` when the vault is initialized/unlocked and protection is not paused.
    #[must_use]
    pub fn is_protection_active(&self) -> bool {
        if self.protection_paused {
            return false;
        }
        self.vault.is_unlocked() && self.vault.is_initialized().unwrap_or(false)
    }

    /// Issue a fresh 300-second administrative token, pruning any expired tokens first.
    pub fn issue_admin_token(&mut self, now: DateTime<Utc>) -> String {
        self.prune_expired_admin_tokens(now);
        let token = Uuid::new_v4().to_string();
        let expires_at = now + Duration::seconds(ADMIN_TOKEN_TTL_SECS);
        self.admin_tokens.insert(token.clone(), expires_at);
        token
    }

    /// Validate an administrative token issued by `VerifyAuth`.
    pub fn validate_admin_token(&mut self, token: &str, now: DateTime<Utc>) -> bool {
        self.prune_expired_admin_tokens(now);
        self.admin_tokens
            .get(token)
            .is_some_and(|expires| *expires > now)
    }

    /// Remove expired admin tokens to keep memory bounded.
    pub fn prune_expired_admin_tokens(&mut self, now: DateTime<Utc>) {
        self.admin_tokens.retain(|_, expires| *expires > now);
    }

    /// Register a new `SubscribeEvents` client stream and return its `session_nonce`.
    pub fn register_subscriber(
        &mut self,
        peer: ClientPeerInfo,
        sender: mpsc::Sender<IpcEvent>,
    ) -> String {
        let session_nonce = Uuid::new_v4().to_string();
        self.active_subscribers.insert(
            session_nonce.clone(),
            SubscriberSession {
                session_nonce: session_nonce.clone(),
                peer,
                sender,
                connected_at: Utc::now(),
            },
        );
        session_nonce
    }

    /// Remove a `SubscribeEvents` client stream upon disconnect.
    pub fn unregister_subscriber(&mut self, session_nonce: &str) {
        self.active_subscribers.remove(session_nonce);
    }

    /// Broadcast an [`IpcEvent`] to all currently connected event subscribers,
    /// pruning any disconnected channels.
    pub fn broadcast_event(&mut self, event: IpcEvent) {
        let mut dead = Vec::new();
        for (nonce, sub) in &self.active_subscribers {
            match sub.sender.try_send(event.clone()) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    dead.push(nonce.clone());
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    tracing::warn!(session_nonce = %nonce, "subscriber event channel full; dropping event");
                }
            }
        }
        for nonce in dead {
            self.active_subscribers.remove(&nonce);
        }
    }

    /// Verifies BOTH that `ui_session_nonce` belongs to an active `SubscribeEvents` session
    /// AND that `peer.exe_path` matches the trusted `winlock-ui.exe` executable.
    #[must_use]
    pub fn is_trusted_hello_peer(&self, ui_session_nonce: &str, peer: &ClientPeerInfo) -> bool {
        let trimmed_nonce = ui_session_nonce.trim();
        if trimmed_nonce.is_empty() {
            return false;
        }
        let Some(subscriber) = self.active_subscribers.get(trimmed_nonce) else {
            return false;
        };
        if subscriber.peer.pid != peer.pid {
            return false;
        }

        let Some(peer_exe_raw) = peer.exe_path.as_deref() else {
            return false;
        };
        let Some(sub_exe_raw) = subscriber.peer.exe_path.as_deref() else {
            return false;
        };
        if !paths_equal_windows(peer_exe_raw, sub_exe_raw) {
            return false;
        }

        let peer_path = Path::new(peer_exe_raw);
        let Some(file_name) = peer_path.file_name().and_then(|n| n.to_str()) else {
            return false;
        };
        if !file_name.eq_ignore_ascii_case("winlock-ui.exe") {
            return false;
        }

        if !self.dev_mode {
            let Some(service_dir) = self.service_exe_dir.as_deref() else {
                return false;
            };
            let Some(peer_dir) = peer_path.parent() else {
                return false;
            };
            return paths_equal_windows(
                &peer_dir.to_string_lossy(),
                &service_dir.to_string_lossy(),
            );
        }

        peer_path.is_absolute()
    }

    /// Track a running PID associated with a protected `app_id` for `AppClosed` / `AppMinimized`.
    pub fn track_app_pid(&mut self, app_id: &str, pid: u32) {
        if let Some(prev_app) = self.pid_to_app.insert(pid, app_id.to_string()) {
            if prev_app != app_id {
                if let Some(set) = self.app_to_pids.get_mut(&prev_app) {
                    set.remove(&pid);
                    if set.is_empty() {
                        self.app_to_pids.remove(&prev_app);
                    }
                }
            }
        }
        self.app_to_pids
            .entry(app_id.to_string())
            .or_default()
            .insert(pid);
    }

    /// Untrack a terminated PID; returns `Some(app_id)` when the last process of that app exits.
    pub fn untrack_stopped_pid(&mut self, pid: u32) -> Option<String> {
        let app_id = self.pid_to_app.remove(&pid)?;
        if let Some(pids) = self.app_to_pids.get_mut(&app_id) {
            pids.remove(&pid);
            if pids.is_empty() {
                self.app_to_pids.remove(&app_id);
                return Some(app_id);
            }
        }
        None
    }

    /// Build a [`ServiceStatus`] snapshot from the current runtime state and vault.
    pub fn build_status(&self) -> CoreResult<ServiceStatus> {
        let now = Utc::now();
        let initialized = self.vault.is_initialized()?;
        let unlocked = self.vault.is_unlocked();
        let protection_active = initialized && unlocked && !self.protection_paused;

        let (active_profile_id, locked_app_count, windows_hello_enabled) =
            if initialized && unlocked {
                let profile_id = self.vault.get_active_profile()?.map(|p| p.id);
                let app_count = self.vault.list_locked_apps()?.len();
                let hello_enabled = self.vault.get_security_config()?.windows_hello_enabled;
                (profile_id, app_count, hello_enabled)
            } else {
                (None, 0, false)
            };

        let hello_available = if !self.dev_mode {
            self.hello_available || windows_hello_enabled
        } else {
            self.hello_available
        };

        let brute_force_locked_until = self
            .vault
            .brute_force()
            .locked_until()
            .filter(|until| *until > now);

        Ok(ServiceStatus {
            initialized,
            protection_active,
            paused_until: self.paused_until,
            active_profile_id,
            locked_app_count,
            active_session_count: self.sessions.active_count(now),
            monitor_backend: self.monitor_backend.clone(),
            hello_available,
            brute_force_locked_until,
            stream_guard_armed: self.is_stream_guard_armed(),
            repair_mode_active: self.repair_mode_active,
        })
    }

    /// Build a [`LockPromptPayload`] for a newly intercepted [`PendingChallenge`].
    pub fn build_lock_prompt_payload(
        &self,
        challenge: &PendingChallenge,
    ) -> CoreResult<LockPromptPayload> {
        let now = Utc::now();
        let settings = self.vault.get_settings()?;
        let security_cfg = self.vault.get_security_config()?;
        let lockout_remaining_secs = self.vault.brute_force().remaining_lockout_secs(now);
        let hello_available =
            (self.hello_available || !self.dev_mode) && security_cfg.windows_hello_enabled;

        Ok(LockPromptPayload {
            challenge_id: challenge.challenge_id.clone(),
            app_id: challenge.app_id.clone(),
            app_name: challenge.app_name.clone(),
            exe_name: challenge.exe_name.clone(),
            icon_data_uri: challenge.icon_data_uri.clone(),
            pids: challenge.pids.clone(),
            allowed_methods: challenge.policy.allowed_methods.clone(),
            require_totp_2fa: challenge.policy.require_totp_2fa && security_cfg.totp_enabled,
            pin_scramble: settings.pin_scramble,
            pattern_grid: security_cfg.pattern_grid,
            pattern_stealth: settings.pattern_stealth,
            hello_available,
            lockout_remaining_secs,
            timeout_secs: challenge.timeout_secs,
        })
    }

    /// Append an audit entry if the vault is unlocked and broadcast `AuditRecorded`.
    pub fn record_and_broadcast_audit(
        &mut self,
        event_kind: winlock_core::AuditEventKind,
        target: &str,
        outcome: winlock_core::AuditOutcome,
        details: serde_json::Value,
    ) -> CoreResult<AuditEntry> {
        let entry = self
            .vault
            .append_audit(event_kind, target, outcome, details)?;
        self.broadcast_event(IpcEvent::AuditRecorded(entry.clone()));
        Ok(entry)
    }

    /// Broadcast `StatusChanged` if status snapshot builds cleanly.
    pub fn broadcast_status_changed(&mut self) {
        if let Ok(status) = self.build_status() {
            self.broadcast_event(IpcEvent::StatusChanged(status));
        }
    }

    /// Ensure vault is initialized and unlocked before accessing encrypted records.
    pub fn ensure_vault_ready(&self) -> CoreResult<()> {
        if !self.vault.is_initialized()? || !self.vault.is_unlocked() {
            return Err(CoreError::NotInitialized);
        }
        Ok(())
    }
}

/// Returns `true` if `pid` or `exe_name` (validated against `image_path`) belongs to WinLock
/// itself, kernel/system IDs (`<= 4`), or genuine `%SystemRoot%` OS processes.
/// Prevents path-spoofing attacks such as copying a locked app to `C:\Temp\svchost.exe`
/// or `C:\Temp\winlock-ui.exe`.
#[must_use]
pub fn is_excluded_process_with_path(
    pid: u32,
    exe_name: &str,
    image_path: Option<&str>,
    service_exe_dir: Option<&Path>,
    dev_mode: bool,
    current_pid: u32,
) -> bool {
    if pid <= 4 || pid == current_pid {
        return true;
    }

    let normalized = Path::new(exe_name.trim())
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(exe_name.trim())
        .to_ascii_lowercase();

    if normalized.is_empty() {
        return false;
    }

    let norm_path = image_path
        .map(normalize_windows_path)
        .filter(|p| !p.is_empty());

    if SYSTEM_ROOT_EXCLUDED_NAMES.contains(&normalized.as_str()) {
        return match norm_path.as_deref() {
            // Inaccessible protected OS process with no readable image path -> safely exclude.
            None => true,
            Some(path) => is_under_windows_root(path),
        };
    }

    if SELF_PROCESS_NAMES.contains(&normalized.as_str()) {
        return match norm_path.as_deref() {
            None => false,
            Some(path) => {
                let p = Path::new(path);
                if let Some(svc_dir) = service_exe_dir {
                    let norm_svc_dir = normalize_windows_path(&svc_dir.to_string_lossy());
                    if let Some(parent) = p.parent() {
                        if normalize_windows_path(&parent.to_string_lossy()) == norm_svc_dir {
                            return true;
                        }
                    }
                    // In --dev mode, winlock-service sits in `<repo>\target\release` while
                    // winlock-ui sits in `<repo>\apps\winlock-ui\src-tauri\target\release`.
                    if dev_mode {
                        if let Some(repo_root) = svc_dir.parent().and_then(Path::parent) {
                            let norm_root = normalize_windows_path(&repo_root.to_string_lossy());
                            if !norm_root.is_empty() && path.starts_with(&norm_root) {
                                return true;
                            }
                        }
                    }
                }
                false
            }
        };
    }

    false
}

/// Legacy helper when only `pid` and `exe_name` are known (e.g. tracked PID cleanup).
#[must_use]
pub fn is_excluded_process(pid: u32, exe_name: &str, current_pid: u32) -> bool {
    if pid <= 4 || pid == current_pid {
        return true;
    }

    let normalized = Path::new(exe_name.trim())
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(exe_name.trim())
        .to_ascii_lowercase();

    if normalized.is_empty() {
        return false;
    }

    SYSTEM_ROOT_EXCLUDED_NAMES.contains(&normalized.as_str())
        || SELF_PROCESS_NAMES.contains(&normalized.as_str())
}

/// Returns `true` if a process is non-interactive Windows OS background plumbing (Session 0
/// services, genuine `%SystemRoot%` shell/COM/search helpers, or Edge WebView2 runtime) that
/// Repair Mode must NOT terminate or log as a blocked user launch attempt.
#[must_use]
pub fn is_repair_mode_background_plumbing(
    exe_name: &str,
    image_path: Option<&str>,
    session_id: Option<u32>,
) -> bool {
    // Session 0 exclusively hosts non-interactive Windows services and OS background helpers
    // (e.g. SearchProtocolHost, hardware/backup daemons). Interactive desktop apps run in Session >= 1.
    if session_id == Some(0) {
        return true;
    }

    let normalized = Path::new(exe_name.trim())
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(exe_name.trim())
        .to_ascii_lowercase();
    if normalized.is_empty() {
        return false;
    }

    let norm_path = image_path
        .map(normalize_windows_path)
        .filter(|p| !p.is_empty());

    // Keep Edge WebView2 runtime alive so WinLock's own Tauri UI and Windows widgets never crash.
    if normalized == "msedgewebview2.exe" {
        return match norm_path.as_deref() {
            None => true,
            Some(path) => path.contains(r"\microsoft\edgewebview\"),
        };
    }

    if REPAIR_MODE_OS_PLUMBING_NAMES.contains(&normalized.as_str()) {
        return match norm_path.as_deref() {
            // Protected/inaccessible OS process with no readable path -> safely skip.
            None => true,
            Some(path) => is_under_windows_root(path),
        };
    }

    false
}

fn is_under_windows_root(normalized_lower_path: &str) -> bool {
    let sys_root = std::env::var("SystemRoot")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| r"C:\Windows".to_string());
    let norm_root = normalize_windows_path(&sys_root);
    let prefix = format!(r"{norm_root}\");
    if normalized_lower_path.starts_with(&prefix)
        || normalized_lower_path.starts_with(r"\systemroot\")
    {
        return true;
    }
    // Accept genuine NT kernel device volume paths ONLY (`\device\harddiskvolume<digits>\windows\...`),
    // never arbitrary user folders like `C:\Users\Public\windows\system32\svchost.exe`.
    if let Some(rest) = normalized_lower_path.strip_prefix(r"\device\harddiskvolume") {
        let digits_len = rest.bytes().take_while(u8::is_ascii_digit).count();
        if digits_len > 0 && rest[digits_len..].starts_with(r"\windows\") {
            return true;
        }
    }
    false
}

fn normalize_windows_path(raw: &str) -> String {
    let trimmed = raw.trim().replace('/', "\\");
    let without_prefix = trimmed.strip_prefix(r"\\?\").unwrap_or(&trimmed);
    without_prefix.trim_end_matches('\\').to_ascii_lowercase()
}

fn paths_equal_windows(a: &str, b: &str) -> bool {
    normalize_windows_path(a) == normalize_windows_path(b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use winlock_core::{InitializeParams, MasterKey, PatternGridSize};

    fn create_initialized_state(dev_mode: bool) -> RuntimeState {
        let mut vault = Vault::open_in_memory().expect("in-memory vault");
        let mk = MasterKey::generate();
        let wrapped = mk.as_bytes().to_vec();
        vault
            .initialize(InitializeParams {
                master_password: "MasterPassword#2026",
                pin: Some("1234"),
                pattern: Some((PatternGridSize::Grid3x3, &[0, 1, 2, 5])),
                language: "en",
                theme: "dark",
                dpapi_scope: if dev_mode {
                    DpapiScope::CurrentUser
                } else {
                    DpapiScope::LocalMachine
                },
                master_key: mk,
                wrapped_master_key: wrapped,
                argon2_params: Argon2Params::fast_for_tests(),
            })
            .expect("vault init");

        let mut state = RuntimeState::new(
            dev_mode,
            if dev_mode {
                DpapiScope::CurrentUser
            } else {
                DpapiScope::LocalMachine
            },
            vault,
            "etw_kernel_process",
            true,
        );
        state.argon2_params = Argon2Params::fast_for_tests();
        state.service_exe_dir = Some(PathBuf::from(r"C:\Program Files\WinLock"));
        state
    }

    #[test]
    fn excluded_processes_never_intercepted() {
        let current = 9876;
        assert!(is_excluded_process(0, "System Idle Process", current));
        assert!(is_excluded_process(4, "System", current));
        assert!(is_excluded_process(current, "custom.exe", current));

        for name in [
            "winlock-service.exe",
            "WinLock-UI.exe",
            "ApplicationFrameHost.exe",
            "RuntimeBroker.exe",
            "csrss.exe",
            "wininit.exe",
            "services.exe",
            "lsass.exe",
            "smss.exe",
            "dwm.exe",
            "svchost.exe",
            "explorer.exe",
            r"C:\Windows\System32\LSASS.EXE",
        ] {
            assert!(
                is_excluded_process(4242, name, current),
                "{name} must be excluded"
            );
        }

        assert!(!is_excluded_process(4242, "notepad.exe", current));
        assert!(!is_excluded_process(4242, "chrome.exe", current));
    }

    #[test]
    fn windows_hello_peer_trust_rejects_untrusted_peers_and_nonces() {
        let mut service_state = create_initialized_state(false);
        let (tx, _rx) = mpsc::channel(8);

        let trusted_peer = ClientPeerInfo {
            pid: 5100,
            exe_path: Some(r"C:\Program Files\WinLock\winlock-ui.exe".into()),
        };
        let nonce = service_state.register_subscriber(trusted_peer.clone(), tx);

        // Valid nonce + matching PID + matching winlock-ui.exe in service dir -> trusted
        assert!(service_state.is_trusted_hello_peer(&nonce, &trusted_peer));

        // Unknown / empty nonce -> denied
        assert!(!service_state.is_trusted_hello_peer("", &trusted_peer));
        assert!(!service_state.is_trusted_hello_peer("forged-nonce", &trusted_peer));

        // Different PID using valid nonce -> denied
        let spoofing_pid = ClientPeerInfo {
            pid: 9999,
            exe_path: Some(r"C:\Program Files\WinLock\winlock-ui.exe".into()),
        };
        assert!(!service_state.is_trusted_hello_peer(&nonce, &spoofing_pid));

        // Wrong binary name -> denied
        let evil_exe = ClientPeerInfo {
            pid: 5100,
            exe_path: Some(r"C:\Program Files\WinLock\evil.exe".into()),
        };
        assert!(!service_state.is_trusted_hello_peer(&nonce, &evil_exe));

        // Service mode rejects winlock-ui.exe from another folder
        let (tx2, _rx2) = mpsc::channel(8);
        let foreign_ui = ClientPeerInfo {
            pid: 6200,
            exe_path: Some(r"C:\Temp\winlock-ui.exe".into()),
        };
        let foreign_nonce = service_state.register_subscriber(foreign_ui.clone(), tx2);
        assert!(!service_state.is_trusted_hello_peer(&foreign_nonce, &foreign_ui));

        // Dev mode accepts verified absolute winlock-ui.exe path matching subscriber PID/path
        let mut dev_state = create_initialized_state(true);
        let (tx3, _rx3) = mpsc::channel(8);
        let dev_ui = ClientPeerInfo {
            pid: 7100,
            exe_path: Some(r"D:\dev\winlock\apps\winlock-ui\target\debug\winlock-ui.exe".into()),
        };
        let dev_nonce = dev_state.register_subscriber(dev_ui.clone(), tx3);
        assert!(dev_state.is_trusted_hello_peer(&dev_nonce, &dev_ui));
    }

    #[test]
    fn admin_tokens_expire_after_ttl() {
        let mut state = create_initialized_state(true);
        let t0 = Utc::now();
        let token = state.issue_admin_token(t0);

        assert!(state.validate_admin_token(&token, t0 + Duration::seconds(299)));
        assert!(!state.validate_admin_token(&token, t0 + Duration::seconds(300)));
        assert!(state.admin_tokens.is_empty());
    }

    #[test]
    fn service_mode_hello_available_uses_vault_config_in_session_zero() {
        let mut state = create_initialized_state(false);
        state.hello_available = false;

        // Before Windows Hello is enabled in vault, Session-0 reports false.
        let status_disabled = state.build_status().expect("status");
        assert!(!status_disabled.hello_available);

        // Once Windows Hello is enabled in vault, Session-0 reports hello_available = true
        // for both ServiceStatus and LockPromptPayload even though local Session-0 probe is false.
        state
            .vault
            .update_credential(
                &winlock_core::CredentialInput::WindowsHello {
                    ui_session_nonce: "setup".into(),
                },
                Argon2Params::fast_for_tests(),
            )
            .expect("enable hello");

        let status_enabled = state.build_status().expect("status");
        assert!(status_enabled.hello_available);

        let challenge = PendingChallenge {
            challenge_id: "ch-1".into(),
            app_id: "app-1".into(),
            app_name: "Notepad".into(),
            exe_name: "notepad.exe".into(),
            icon_data_uri: None,
            pids: vec![1234],
            hidden_hwnds: vec![],
            policy: LockPolicy::default(),
            primary_verified: false,
            created_at: Utc::now(),
            timeout_secs: 120,
            prompt_sent: false,
            is_already_running: false,
        };
        let prompt = state
            .build_lock_prompt_payload(&challenge)
            .expect("lock prompt");
        assert!(prompt.hello_available);
    }

    #[test]
    fn path_spoofing_of_system_and_winlock_exclusions_is_rejected() {
        let svc_dir = PathBuf::from(r"C:\Program Files\WinLock");
        let cur = 9999;

        // Genuine Windows OS paths are excluded.
        assert!(is_excluded_process_with_path(
            500,
            "svchost.exe",
            Some(r"C:\Windows\System32\svchost.exe"),
            Some(&svc_dir),
            false,
            cur
        ));
        assert!(is_excluded_process_with_path(
            501,
            "explorer.exe",
            Some(r"C:\Windows\explorer.exe"),
            Some(&svc_dir),
            false,
            cur
        ));
        // Spoofed subdirectories mimicking `\windows\system32\` or `\windows\explorer.exe` MUST NOT be excluded!
        assert!(!is_excluded_process_with_path(
            502,
            "svchost.exe",
            Some(r"C:\Users\Public\windows\system32\svchost.exe"),
            Some(&svc_dir),
            false,
            cur
        ));
        assert!(!is_excluded_process_with_path(
            503,
            "explorer.exe",
            Some(r"C:\Temp\windows\explorer.exe"),
            Some(&svc_dir),
            false,
            cur
        ));
        // Genuine WinLock UI in the verified install dir is excluded.
        assert!(is_excluded_process_with_path(
            502,
            "winlock-ui.exe",
            Some(r"C:\Program Files\WinLock\winlock-ui.exe"),
            Some(&svc_dir),
            false,
            cur
        ));

        // Pentest SEC-02: spoofed binaries outside SystemRoot / WinLock dir MUST NOT be excluded!
        assert!(!is_excluded_process_with_path(
            600,
            "svchost.exe",
            Some(r"C:\Temp\svchost.exe"),
            Some(&svc_dir),
            false,
            cur
        ));
        assert!(!is_excluded_process_with_path(
            601,
            "explorer.exe",
            Some(r"C:\Users\Alice\Desktop\explorer.exe"),
            Some(&svc_dir),
            false,
            cur
        ));
        assert!(!is_excluded_process_with_path(
            602,
            "winlock-ui.exe",
            Some(r"C:\Temp\winlock-ui.exe"),
            Some(&svc_dir),
            false,
            cur
        ));
    }
}
