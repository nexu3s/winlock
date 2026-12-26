//! Lock policy resolution, app/group/profile models, session tickets,
//! auto-relock triggers, and anti-brute-force exponential backoff.

use std::collections::HashMap;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

use crate::auth::{AuthMethod, PatternGridSize};
use crate::error::{CoreError, CoreResult};

/// Kind of protected Windows application.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppKind {
    Win32,
    UwpMsix,
}

impl AppKind {
    /// Canonical SQLite identifier string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Win32 => "win32",
            Self::UwpMsix => "uwp_msix",
        }
    }

    /// Parse from canonical SQLite identifier string.
    pub fn from_db_str(s: &str) -> CoreResult<Self> {
        match s {
            "win32" => Ok(Self::Win32),
            "uwp_msix" => Ok(Self::UwpMsix),
            other => Err(CoreError::InvalidFormat(format!(
                "unknown app kind: {other}"
            ))),
        }
    }
}

/// Protected application rule stored in the encrypted vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockedApp {
    pub id: String,
    pub display_name: String,
    pub kind: AppKind,
    pub exe_path: Option<String>,
    pub exe_name: String,
    pub package_family_name: Option<String>,
    pub aumid: Option<String>,
    pub group_id: Option<String>,
    pub enabled: bool,
    pub custom_policy: Option<LockPolicy>,
    pub icon_data_uri: Option<String>,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub pe_original_filename: Option<String>,
    #[serde(default)]
    pub stream_sensitive: bool,
    pub created_at: DateTime<Utc>,
}

/// Named group of applications sharing a [`LockPolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppGroup {
    pub id: String,
    pub name: String,
    pub policy: LockPolicy,
    pub enabled: bool,
}

/// Context profile controlling which app groups are currently locked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    pub id: String,
    pub name: String,
    pub is_active: bool,
    pub lock_all_groups: bool,
    pub active_group_ids: Vec<String>,
}

/// Conditions under which an unlocked application session automatically re-locks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoRelockPolicy {
    pub on_app_close: bool,
    pub idle_timeout_secs: Option<u64>,
    pub on_minimize: bool,
    pub on_workstation_lock: bool,
}

impl Default for AutoRelockPolicy {
    fn default() -> Self {
        Self {
            on_app_close: true,
            idle_timeout_secs: None,
            on_minimize: false,
            on_workstation_lock: true,
        }
    }
}

/// Effective lock and unlock behavior for an app, group, or global default.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockPolicy {
    pub allowed_methods: Vec<AuthMethod>,
    pub require_totp_2fa: bool,
    pub auto_relock: AutoRelockPolicy,
    /// `0` = prompt on every new launch (once closed); `> 0` = cache unlock for N seconds.
    pub session_ttl_secs: u64,
    pub terminate_on_wrong_attempt: bool,
}

impl Default for LockPolicy {
    fn default() -> Self {
        Self {
            allowed_methods: vec![
                AuthMethod::Password,
                AuthMethod::Pin,
                AuthMethod::Pattern,
                AuthMethod::WindowsHello,
            ],
            require_totp_2fa: false,
            auto_relock: AutoRelockPolicy::default(),
            session_ttl_secs: 0,
            terminate_on_wrong_attempt: true,
        }
    }
}

/// Configuration for Auto-Arm Stream Guard (screen-share & streaming privacy shield).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamGuardConfig {
    pub enabled: bool,
    pub auto_arm_triggers: Vec<String>,
    pub hide_windows_on_arm: bool,
    pub suppress_notifications: bool,
    pub panic_hotkey: String,
}

impl Default for StreamGuardConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            auto_arm_triggers: vec![
                "obs64.exe".to_string(),
                "obs32.exe".to_string(),
                "zoom.exe".to_string(),
                "ms-teams.exe".to_string(),
                "teams.exe".to_string(),
                "discord.exe".to_string(),
                "slack.exe".to_string(),
                "streamlabs obs.exe".to_string(),
            ],
            hide_windows_on_arm: true,
            suppress_notifications: true,
            panic_hotkey: "Ctrl+Shift+H".to_string(),
        }
    }
}

/// Built-in allowlist preset for 1-click Repair / Lend My PC Mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepairModePreset {
    RepairDiagnostic,
    GuestLend,
    Custom,
}

impl RepairModePreset {
    /// Default allowed executable filenames for each preset.
    #[must_use]
    pub fn default_allowed_exes(self) -> Vec<String> {
        match self {
            Self::RepairDiagnostic => vec![
                "notepad.exe".to_string(),
                "calc.exe".to_string(),
                "calculatorapp.exe".to_string(),
                "dxdiag.exe".to_string(),
                "msinfo32.exe".to_string(),
                "snippingtool.exe".to_string(),
            ],
            Self::GuestLend => vec![
                "msedge.exe".to_string(),
                "chrome.exe".to_string(),
                "calc.exe".to_string(),
                "calculatorapp.exe".to_string(),
                "notepad.exe".to_string(),
            ],
            Self::Custom => vec!["notepad.exe".to_string()],
        }
    }
}

/// Strict allowlist configuration for 1-click Repair / Lend My PC Mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepairModeConfig {
    pub preset: RepairModePreset,
    pub allowed_exe_names: Vec<String>,
    pub block_system_tools: bool,
}

impl Default for RepairModeConfig {
    fn default() -> Self {
        Self {
            preset: RepairModePreset::RepairDiagnostic,
            allowed_exe_names: RepairModePreset::RepairDiagnostic.default_allowed_exes(),
            block_system_tools: true,
        }
    }
}

/// Single blocked launch attempt recorded during an active Repair / Lend session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepairBlockedAttempt {
    pub timestamp: DateTime<Utc>,
    pub exe_name: String,
    pub image_path: Option<String>,
}

/// Post-session activity summary shown to the owner when exiting Repair / Lend Mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepairSessionReport {
    pub preset: RepairModePreset,
    pub started_at: DateTime<Utc>,
    pub ended_at: DateTime<Utc>,
    pub blocked_attempts: Vec<RepairBlockedAttempt>,
}

/// Shared UI preferences and global security settings persisted in `app_settings`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiAndSecuritySettings {
    pub language: String,
    pub theme: String,
    pub pin_scramble: bool,
    pub pattern_stealth: bool,
    pub pattern_grid: PatternGridSize,
    pub prompt_timeout_secs: u64,
    pub global_policy: LockPolicy,
    #[serde(default)]
    pub stream_guard: StreamGuardConfig,
    #[serde(default)]
    pub repair_mode_defaults: RepairModeConfig,
    /// Persisted active Repair Mode flag so lockdown survives Windows reboots / service restarts.
    #[serde(default)]
    pub repair_mode_active: bool,
    #[serde(default)]
    pub repair_mode_started_at: Option<DateTime<Utc>>,
}

impl Default for UiAndSecuritySettings {
    fn default() -> Self {
        Self {
            language: "en".to_string(),
            theme: "system".to_string(),
            pin_scramble: false,
            pattern_stealth: false,
            pattern_grid: PatternGridSize::Grid3x3,
            prompt_timeout_secs: 120,
            global_policy: LockPolicy::default(),
            stream_guard: StreamGuardConfig::default(),
            repair_mode_defaults: RepairModeConfig::default(),
            repair_mode_active: false,
            repair_mode_started_at: None,
        }
    }
}

/// Exponential backoff anti-brute-force state machine.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BruteForceGuard {
    consecutive_failures: u32,
    locked_until: Option<DateTime<Utc>>,
}

impl BruteForceGuard {
    /// Create a fresh guard with zero recorded failures.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Map consecutive failure count to lockout duration in seconds:
    /// - `0..=2` -> `0s`
    /// - `3..=4` -> `30s`
    /// - `5..=6` -> `300s` (5 min)
    /// - `7..`   -> `900s` (15 min)
    #[must_use]
    pub const fn backoff_secs_for_failures(consecutive_failures: u32) -> u64 {
        match consecutive_failures {
            0..=2 => 0,
            3..=4 => 30,
            5..=6 => 300,
            _ => 900,
        }
    }

    /// Verify whether an authentication attempt is currently allowed at `now`.
    pub fn check_allowed(&self, now: DateTime<Utc>) -> CoreResult<()> {
        let remaining = self.remaining_lockout_secs(now);
        if remaining > 0 {
            return Err(CoreError::LockedOut {
                remaining_secs: remaining,
            });
        }
        Ok(())
    }

    /// Remaining lockout duration in seconds at `now` (`0` if not locked out).
    #[must_use]
    pub fn remaining_lockout_secs(&self, now: DateTime<Utc>) -> u64 {
        match self.locked_until {
            Some(until) if until > now => {
                let secs = (until - now).num_seconds();
                u64::try_from(secs.max(1)).unwrap_or(1)
            }
            _ => 0,
        }
    }

    /// Record a failed verification attempt and return the newly activated lockout seconds (`0` if none).
    pub fn record_failure(&mut self, now: DateTime<Utc>) -> u64 {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        let backoff = Self::backoff_secs_for_failures(self.consecutive_failures);
        if backoff > 0 {
            let secs_i64 = i64::try_from(backoff).unwrap_or(900);
            self.locked_until = Some(now + Duration::seconds(secs_i64));
        }
        backoff
    }

    /// Reset failure counter and clear any lockout after a valid verification.
    pub fn record_success(&mut self) {
        self.consecutive_failures = 0;
        self.locked_until = None;
    }

    /// Current count of consecutive authentication failures.
    #[must_use]
    pub const fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures
    }

    /// Timestamp when the current lockout expires, if any.
    #[must_use]
    pub const fn locked_until(&self) -> Option<DateTime<Utc>> {
        self.locked_until
    }

    /// Remaining attempts before the initial 3-failure lockout triggers (`0` once threshold reached).
    #[must_use]
    pub const fn remaining_attempts_before_lockout(&self) -> u32 {
        3_u32.saturating_sub(self.consecutive_failures)
    }
}

/// Active unlock authorization ticket for an application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionTicket {
    pub app_id: String,
    pub exe_name: String,
    pub unlocked_at: DateTime<Utc>,
    pub last_activity_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub policy: LockPolicy,
}

/// Events that can invalidate active [`SessionTicket`] entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RelockTrigger {
    AppClosed(String),
    AppMinimized(String),
    WorkstationLockedOrSleep,
    IdleElapsed(DateTime<Utc>),
    LockAllNow,
}

/// In-memory store of unlocked application session tickets.
#[derive(Debug, Clone, Default)]
pub struct SessionStore {
    tickets: HashMap<String, SessionTicket>,
}

impl SessionStore {
    /// Create an empty session store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record an unlock grant for `app_id` under `policy` at `now`.
    pub fn grant_unlock(
        &mut self,
        app_id: impl Into<String>,
        exe_name: impl Into<String>,
        policy: LockPolicy,
        now: DateTime<Utc>,
    ) {
        let app_id = app_id.into();
        let expires_at = if policy.session_ttl_secs > 0 {
            let ttl_i64 = i64::try_from(policy.session_ttl_secs).unwrap_or(i64::MAX / 2);
            Some(now + Duration::seconds(ttl_i64))
        } else {
            None
        };
        let ticket = SessionTicket {
            app_id: app_id.clone(),
            exe_name: exe_name.into(),
            unlocked_at: now,
            last_activity_at: now,
            expires_at,
            policy,
        };
        self.tickets.insert(app_id, ticket);
    }

    /// Check whether `app_id` currently holds an unexpired unlock ticket at `now`.
    #[must_use]
    pub fn is_unlocked(&self, app_id: &str, now: DateTime<Utc>) -> bool {
        let Some(ticket) = self.tickets.get(app_id) else {
            return false;
        };
        match ticket.expires_at {
            Some(exp) => now < exp,
            None => true,
        }
    }

    /// Get a reference to an active ticket if present and unexpired.
    #[must_use]
    pub fn get_active(&self, app_id: &str, now: DateTime<Utc>) -> Option<&SessionTicket> {
        if self.is_unlocked(app_id, now) {
            self.tickets.get(app_id)
        } else {
            None
        }
    }

    /// Update `last_activity_at` on all currently stored tickets.
    pub fn touch_activity(&mut self, at: DateTime<Utc>) {
        for ticket in self.tickets.values_mut() {
            if at > ticket.last_activity_at {
                ticket.last_activity_at = at;
            }
        }
    }

    /// Remove all tickets whose TTL has expired at `now`, returning removed `app_id`s.
    pub fn prune_expired(&mut self, now: DateTime<Utc>) -> Vec<String> {
        let expired: Vec<String> = self
            .tickets
            .iter()
            .filter_map(|(id, t)| match t.expires_at {
                Some(exp) if now >= exp => Some(id.clone()),
                _ => None,
            })
            .collect();
        for id in &expired {
            self.tickets.remove(id);
        }
        expired
    }

    /// Apply a [`RelockTrigger`] and return the `app_id`s whose sessions were invalidated.
    pub fn apply_trigger(&mut self, trigger: RelockTrigger) -> Vec<String> {
        match trigger {
            RelockTrigger::AppClosed(app_id) => {
                let should_remove = self.tickets.get(&app_id).is_some_and(|t| {
                    t.policy.auto_relock.on_app_close || t.policy.session_ttl_secs == 0
                });
                if should_remove {
                    self.tickets.remove(&app_id);
                    vec![app_id]
                } else {
                    Vec::new()
                }
            }
            RelockTrigger::AppMinimized(app_id) => {
                let should_remove = self
                    .tickets
                    .get(&app_id)
                    .is_some_and(|t| t.policy.auto_relock.on_minimize);
                if should_remove {
                    self.tickets.remove(&app_id);
                    vec![app_id]
                } else {
                    Vec::new()
                }
            }
            RelockTrigger::WorkstationLockedOrSleep => {
                let relocked: Vec<String> = self
                    .tickets
                    .iter()
                    .filter_map(|(id, t)| {
                        if t.policy.auto_relock.on_workstation_lock {
                            Some(id.clone())
                        } else {
                            None
                        }
                    })
                    .collect();
                for id in &relocked {
                    self.tickets.remove(id);
                }
                relocked
            }
            RelockTrigger::IdleElapsed(now) => {
                let relocked: Vec<String> = self
                    .tickets
                    .iter()
                    .filter_map(|(id, t)| {
                        t.policy.auto_relock.idle_timeout_secs.and_then(|limit| {
                            let elapsed = (now - t.last_activity_at).num_seconds();
                            if elapsed >= 0 && u64::try_from(elapsed).unwrap_or(0) >= limit {
                                Some(id.clone())
                            } else {
                                None
                            }
                        })
                    })
                    .collect();
                for id in &relocked {
                    self.tickets.remove(id);
                }
                relocked
            }
            RelockTrigger::LockAllNow => {
                let relocked: Vec<String> = self.tickets.keys().cloned().collect();
                self.tickets.clear();
                relocked
            }
        }
    }

    /// Expire sessions whose `idle_timeout_secs` is `<= idle_secs`.
    pub fn expire_idle_for_duration(&mut self, idle_secs: u64) -> Vec<String> {
        let relocked: Vec<String> = self
            .tickets
            .iter()
            .filter_map(|(id, t)| {
                t.policy
                    .auto_relock
                    .idle_timeout_secs
                    .filter(|&limit| idle_secs >= limit)
                    .map(|_| id.clone())
            })
            .collect();
        for id in &relocked {
            self.tickets.remove(id);
        }
        relocked
    }

    /// Count currently active (unexpired) session tickets at `now`.
    #[must_use]
    pub fn active_count(&self, now: DateTime<Utc>) -> usize {
        self.tickets
            .values()
            .filter(|t| t.expires_at.is_none_or(|exp| now < exp))
            .count()
    }
}

/// Stateless policy resolution and process-matching evaluator.
pub struct PolicyEvaluator;

impl PolicyEvaluator {
    /// Resolve effective policy using precedence: `app.custom_policy > group.policy > global`.
    #[must_use]
    pub fn resolve_effective_policy(
        app: &LockedApp,
        group: Option<&AppGroup>,
        global: &LockPolicy,
    ) -> LockPolicy {
        if let Some(custom) = &app.custom_policy {
            return custom.clone();
        }
        if let Some(grp) = group {
            return grp.policy.clone();
        }
        global.clone()
    }

    /// Determine whether `app` should currently be enforced under `group` and `active_profile`.
    #[must_use]
    pub fn is_app_active(
        app: &LockedApp,
        group: Option<&AppGroup>,
        active_profile: Option<&Profile>,
    ) -> bool {
        if !app.enabled {
            return false;
        }
        if let Some(grp) = group {
            if !grp.enabled {
                return false;
            }
        }
        if let Some(profile) = active_profile {
            if profile.lock_all_groups {
                return true;
            }
            return app
                .group_id
                .as_ref()
                .is_some_and(|gid| profile.active_group_ids.iter().any(|id| id == gid));
        }
        true
    }

    /// Generic runtime / launcher PE `OriginalFilename` values shared by many unrelated
    /// Windows apps (Electron, Chromium forks, Squirrel updaters, JVM/Python/Unity runtimes)
    /// that must NEVER match solely by `OriginalFilename`.
    const GENERIC_PE_ORIGINAL_FILENAMES: &'static [&'static str] = &[
        "electron.exe",
        "chrome.exe",
        "msedge.exe",
        "msedgewebview2.exe",
        "update.exe",
        "launcher.exe",
        "javaw.exe",
        "java.exe",
        "python.exe",
        "pythonw.exe",
        "dotnet.exe",
        "unityplayer.exe",
        "nw.exe",
        "node.exe",
        "apphost.exe",
    ];

    /// Check whether a running/launched process matches a [`LockedApp`] rule,
    /// including cryptographic SHA-256 and PE `OriginalFilename` anti-rename checks.
    #[must_use]
    pub fn matches_process_with_identity(
        app: &LockedApp,
        exe_name: &str,
        image_path: Option<&str>,
        package_family_name: Option<&str>,
        proc_sha256: Option<&str>,
        proc_pe_original_filename: Option<&str>,
    ) -> bool {
        if Self::matches_process(app, exe_name, image_path, package_family_name) {
            return true;
        }
        if app.kind == AppKind::Win32 {
            if let (Some(app_hash), Some(p_hash)) = (&app.sha256, proc_sha256) {
                if !app_hash.is_empty() && app_hash.eq_ignore_ascii_case(p_hash) {
                    return true;
                }
            }
            if let (Some(app_orig), Some(p_orig)) =
                (&app.pe_original_filename, proc_pe_original_filename)
            {
                let norm_app_orig = app_orig.trim().to_ascii_lowercase();
                let norm_p_orig = p_orig.trim().to_ascii_lowercase();
                if !norm_app_orig.is_empty()
                    && !Self::GENERIC_PE_ORIGINAL_FILENAMES.contains(&norm_app_orig.as_str())
                    && norm_app_orig == norm_p_orig
                {
                    return true;
                }
            }
        }
        false
    }

    /// Administrative Windows tools blocked by Repair Mode when `block_system_tools` is enabled.
    /// Note: `conhost.exe` is intentionally excluded because Windows `csrss.exe` auto-spawns it
    /// for legitimate background services and scheduled tasks; all interactive shells (`cmd.exe`,
    /// `powershell.exe`, `pwsh.exe`, `wt.exe`, etc.) remain blocked directly.
    const BLOCKED_SYSTEM_TOOLS: &'static [&'static str] = &[
        "taskmgr.exe",
        "regedit.exe",
        "cmd.exe",
        "powershell.exe",
        "powershell_ise.exe",
        "pwsh.exe",
        "wt.exe",
        "mmc.exe",
        "control.exe",
        "systemsettings.exe",
        "msconfig.exe",
        "perfmon.exe",
        "wscript.exe",
        "cscript.exe",
        "mshta.exe",
        "rundll32.exe",
        "msiexec.exe",
        "certutil.exe",
        "bitsadmin.exe",
        "wmic.exe",
        "net.exe",
        "net1.exe",
        "sc.exe",
        "taskkill.exe",
        "reg.exe",
        "bcdedit.exe",
        "diskpart.exe",
    ];

    /// Returns `true` if `exe_name` or its PE `OriginalFilename` matches a restricted Windows
    /// administrative tool.
    #[must_use]
    pub fn is_blocked_system_tool(exe_name: &str, pe_original_filename: Option<&str>) -> bool {
        let lower = exe_name.trim().to_ascii_lowercase();
        if Self::BLOCKED_SYSTEM_TOOLS.contains(&lower.as_str()) {
            return true;
        }
        if let Some(orig) = pe_original_filename {
            let norm = orig.trim().to_ascii_lowercase();
            let stripped = norm.strip_suffix(".mui").unwrap_or(&norm);
            if Self::BLOCKED_SYSTEM_TOOLS.contains(&stripped) {
                return true;
            }
        }
        false
    }

    /// Evaluates whether `exe_name` is permitted to launch while Repair / Lend Allowlist Mode is active,
    /// cross-checking PE `OriginalFilename` so renamed system tools (`cmd.exe` -> `notepad.exe`) or
    /// renamed personal apps (`chrome.exe` -> `notepad.exe`) cannot bypass the allowlist.
    #[must_use]
    pub fn is_allowed_in_repair_mode_with_identity(
        config: &RepairModeConfig,
        exe_name: &str,
        pe_original_filename: Option<&str>,
    ) -> bool {
        let lower = exe_name.trim().to_ascii_lowercase();
        if lower.is_empty() {
            return false;
        }
        // Windows 11 system binaries often store `OriginalFilename` with a `.mui` suffix
        // (e.g. `NOTEPAD.EXE.MUI`, `CMD.EXE.MUI`). Normalize by stripping trailing `.mui`.
        let orig_lower = pe_original_filename
            .map(|s| {
                let norm = s.trim().to_ascii_lowercase();
                norm.strip_suffix(".mui").unwrap_or(&norm).to_string()
            })
            .filter(|s| !s.is_empty());

        if config.block_system_tools && Self::is_blocked_system_tool(&lower, orig_lower.as_deref())
        {
            return false;
        }

        let name_allowed = config
            .allowed_exe_names
            .iter()
            .any(|allowed| allowed.trim().eq_ignore_ascii_case(&lower));
        if !name_allowed {
            return false;
        }

        // Anti-rename check: block renamed administrative tools (`cmd.exe` copied as `notepad.exe`)
        // and renamed third-party apps whose PE `OriginalFilename` is clearly a different known
        // browser/chat/personal executable, while permitting legitimate Windows/64-bit apps whose
        // PE `OriginalFilename` differs from their filename (e.g., `SnippingTool.exe` -> `ScreenSketch.exe`,
        // `CalculatorApp.exe` -> `Calculator.exe`, `cpuz_x64.exe` -> `cpuz.exe`).
        if let Some(ref orig) = orig_lower {
            let orig_is_known_alias = matches!(
                (lower.as_str(), orig.as_str()),
                ("snippingtool.exe", "screensketch.exe")
                    | ("calculatorapp.exe", "calculator.exe")
                    | ("notepad.exe", "notepad.exe")
                    | ("msedge.exe", "msedge.exe")
                    | ("chrome.exe", "chrome.exe")
            ) || orig.strip_suffix(".dll").is_some();

            if !orig_is_known_alias {
                let orig_allowed = config
                    .allowed_exe_names
                    .iter()
                    .any(|allowed| allowed.trim().eq_ignore_ascii_case(orig));
                let shares_stem = lower
                    .strip_suffix(".exe")
                    .zip(orig.strip_suffix(".exe"))
                    .is_some_and(|(a, b)| a.starts_with(b) || b.starts_with(a));
                if !orig_allowed && !shares_stem {
                    return false;
                }
            }
        }

        true
    }

    /// Evaluates whether `exe_name` is permitted to launch while Repair / Lend Allowlist Mode is active.
    #[must_use]
    pub fn is_allowed_in_repair_mode(config: &RepairModeConfig, exe_name: &str) -> bool {
        Self::is_allowed_in_repair_mode_with_identity(config, exe_name, None)
    }

    /// Check whether a running/launched process matches a [`LockedApp`] rule.
    #[must_use]
    pub fn matches_process(
        app: &LockedApp,
        exe_name: &str,
        image_path: Option<&str>,
        package_family_name: Option<&str>,
    ) -> bool {
        let norm_exe_matches =
            !app.exe_name.is_empty() && app.exe_name.trim().eq_ignore_ascii_case(exe_name.trim());

        match app.kind {
            AppKind::UwpMsix => {
                if let (Some(app_pfn), Some(proc_pfn)) =
                    (&app.package_family_name, package_family_name)
                {
                    return app_pfn.eq_ignore_ascii_case(proc_pfn);
                }
                norm_exe_matches
            }
            AppKind::Win32 => {
                if let (Some(app_path), Some(proc_path)) = (&app.exe_path, image_path) {
                    let norm_app = app_path.trim().replace('/', "\\");
                    let norm_proc = proc_path.trim().replace('/', "\\");
                    if !norm_app.is_empty() && !norm_proc.is_empty() {
                        if is_nt_device_path(&norm_app) != is_nt_device_path(&norm_proc) {
                            return norm_exe_matches;
                        }
                        return norm_app.eq_ignore_ascii_case(&norm_proc);
                    }
                }
                norm_exe_matches
            }
        }
    }
}

fn is_nt_device_path(normalized_path: &str) -> bool {
    normalized_path
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(r"\Device\"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_app(group_id: Option<&str>, custom_policy: Option<LockPolicy>) -> LockedApp {
        LockedApp {
            id: "app-1".into(),
            display_name: "Notepad".into(),
            kind: AppKind::Win32,
            exe_path: Some(r"C:\Windows\System32\notepad.exe".into()),
            exe_name: "notepad.exe".into(),
            package_family_name: None,
            aumid: None,
            group_id: group_id.map(str::to_string),
            enabled: true,
            custom_policy,
            icon_data_uri: None,
            sha256: None,
            pe_original_filename: None,
            stream_sensitive: false,
            created_at: Utc::now(),
        }
    }

    #[test]
    fn pe_identity_matching_defeats_exe_rename_and_repair_allowlist_blocks_tools() {
        let mut app = sample_app(None, None);
        app.exe_name = "telegram.exe".into();
        app.exe_path = Some(r"C:\Users\Alice\AppData\Roaming\Telegram Desktop\Telegram.exe".into());
        app.sha256 = Some("deadbeef".repeat(8));
        app.pe_original_filename = Some("telegram.exe".into());

        // Renamed executable with matching SHA-256 must match!
        assert!(PolicyEvaluator::matches_process_with_identity(
            &app,
            "totally_innocent.exe",
            Some(r"C:\Temp\totally_innocent.exe"),
            None,
            Some(&"DEADBEEF".repeat(8)),
            None,
        ));
        // Renamed & updated executable with matching PE OriginalFilename must match!
        assert!(PolicyEvaluator::matches_process_with_identity(
            &app,
            "renamed.exe",
            Some(r"D:\renamed.exe"),
            None,
            Some(&"00000000".repeat(8)),
            Some("Telegram.exe"),
        ));

        // Repair mode allowlist checks (including anti-rename PE OriginalFilename bypass prevention)
        let cfg = RepairModeConfig::default();
        assert!(PolicyEvaluator::is_allowed_in_repair_mode(
            &cfg,
            "notepad.exe"
        ));
        assert!(PolicyEvaluator::is_allowed_in_repair_mode_with_identity(
            &cfg,
            "notepad.exe",
            Some("NOTEPAD.EXE.MUI")
        ));
        assert!(!PolicyEvaluator::is_allowed_in_repair_mode(
            &cfg,
            "chrome.exe"
        ));
        assert!(!PolicyEvaluator::is_allowed_in_repair_mode(
            &cfg,
            "taskmgr.exe"
        ));
        assert!(!PolicyEvaluator::is_allowed_in_repair_mode(
            &cfg,
            "regedit.exe"
        ));
        assert!(!PolicyEvaluator::is_allowed_in_repair_mode(
            &cfg,
            "taskkill.exe"
        ));
        // Pentest SEC-01: cmd.exe (including CMD.EXE.MUI) or chrome.exe renamed to notepad.exe MUST be denied!
        assert!(!PolicyEvaluator::is_allowed_in_repair_mode_with_identity(
            &cfg,
            "notepad.exe",
            Some("CMD.EXE.MUI")
        ));
        assert!(!PolicyEvaluator::is_allowed_in_repair_mode_with_identity(
            &cfg,
            "notepad.exe",
            Some("chrome.exe")
        ));
    }

    #[test]
    fn brute_force_backoff_schedule_and_reset() {
        let mut guard = BruteForceGuard::new();
        let t0 = Utc::now();

        assert!(guard.check_allowed(t0).is_ok());
        assert_eq!(guard.record_failure(t0), 0); // 1
        assert_eq!(guard.record_failure(t0), 0); // 2
        assert!(guard.check_allowed(t0).is_ok());

        // 3rd & 4th failure -> 30s
        assert_eq!(guard.record_failure(t0), 30);
        assert!(matches!(
            guard.check_allowed(t0 + Duration::seconds(10)),
            Err(CoreError::LockedOut { remaining_secs }) if remaining_secs == 20
        ));
        assert!(guard.check_allowed(t0 + Duration::seconds(31)).is_ok());
        assert_eq!(guard.record_failure(t0 + Duration::seconds(31)), 30); // 4

        // 5th & 6th failure -> 300s
        let t5 = t0 + Duration::seconds(70);
        assert_eq!(guard.record_failure(t5), 300); // 5
        assert_eq!(guard.record_failure(t5), 300); // 6

        // 7th+ failure -> 900s
        assert_eq!(guard.record_failure(t5), 900); // 7
        assert_eq!(guard.record_failure(t5), 900); // 8

        guard.record_success();
        assert_eq!(guard.consecutive_failures(), 0);
        assert!(guard.check_allowed(t5).is_ok());
    }

    #[test]
    fn policy_resolution_precedence_app_over_group_over_global() {
        let global = LockPolicy {
            session_ttl_secs: 60,
            ..LockPolicy::default()
        };

        let group_policy = LockPolicy {
            session_ttl_secs: 300,
            require_totp_2fa: true,
            ..LockPolicy::default()
        };
        let group = AppGroup {
            id: "grp-1".into(),
            name: "Work".into(),
            policy: group_policy,
            enabled: true,
        };

        let custom = LockPolicy {
            session_ttl_secs: 900,
            allowed_methods: vec![AuthMethod::Password],
            ..LockPolicy::default()
        };

        let app_no_group = sample_app(None, None);
        assert_eq!(
            PolicyEvaluator::resolve_effective_policy(&app_no_group, None, &global)
                .session_ttl_secs,
            60
        );

        let app_with_group = sample_app(Some("grp-1"), None);
        let eff_group =
            PolicyEvaluator::resolve_effective_policy(&app_with_group, Some(&group), &global);
        assert_eq!(eff_group.session_ttl_secs, 300);
        assert!(eff_group.require_totp_2fa);

        let app_with_custom = sample_app(Some("grp-1"), Some(custom));
        let eff_custom =
            PolicyEvaluator::resolve_effective_policy(&app_with_custom, Some(&group), &global);
        assert_eq!(eff_custom.session_ttl_secs, 900);
        assert_eq!(eff_custom.allowed_methods, vec![AuthMethod::Password]);
    }

    #[test]
    fn profile_filtering_and_process_matching() {
        let app = sample_app(Some("grp-work"), None);
        let group = AppGroup {
            id: "grp-work".into(),
            name: "Work".into(),
            policy: LockPolicy::default(),
            enabled: true,
        };
        let profile_all = Profile {
            id: "p1".into(),
            name: "All".into(),
            is_active: true,
            lock_all_groups: true,
            active_group_ids: vec![],
        };
        let profile_other = Profile {
            id: "p2".into(),
            name: "Gaming".into(),
            is_active: true,
            lock_all_groups: false,
            active_group_ids: vec!["grp-games".into()],
        };

        assert!(PolicyEvaluator::is_app_active(
            &app,
            Some(&group),
            Some(&profile_all)
        ));
        assert!(!PolicyEvaluator::is_app_active(
            &app,
            Some(&group),
            Some(&profile_other)
        ));
        assert!(PolicyEvaluator::matches_process(
            &app,
            "NOTEPAD.EXE",
            Some(r"c:\windows\system32\notepad.exe"),
            None
        ));
        assert!(!PolicyEvaluator::matches_process(
            &app,
            "notepad.exe",
            Some(r"C:\Temp\notepad.exe"),
            None
        ));
        // NT kernel device path falls back to normalized exe_name matching
        assert!(PolicyEvaluator::matches_process(
            &app,
            "NOTEPAD.EXE",
            Some(r"\Device\HarddiskVolume3\Windows\System32\notepad.exe"),
            None
        ));
        assert!(PolicyEvaluator::matches_process(
            &app,
            "notepad.exe",
            Some(r"\device\harddiskvolume1\Custom\notepad.exe"),
            None
        ));
        assert!(!PolicyEvaluator::matches_process(
            &app,
            "calc.exe",
            Some(r"\Device\HarddiskVolume3\Windows\System32\calc.exe"),
            None
        ));
    }

    #[test]
    fn session_store_ttl_and_auto_relock_triggers() {
        let mut store = SessionStore::new();
        let t0 = Utc::now();

        let policy = LockPolicy {
            session_ttl_secs: 120,
            auto_relock: AutoRelockPolicy {
                on_app_close: true,
                idle_timeout_secs: Some(60),
                on_minimize: true,
                on_workstation_lock: true,
            },
            ..LockPolicy::default()
        };

        store.grant_unlock("app-a", "a.exe", policy.clone(), t0);
        assert!(store.is_unlocked("app-a", t0 + Duration::seconds(30)));
        assert!(!store.is_unlocked("app-a", t0 + Duration::seconds(120)));

        // Re-grant and test minimize trigger
        store.grant_unlock("app-a", "a.exe", policy.clone(), t0);
        assert_eq!(
            store.apply_trigger(RelockTrigger::AppMinimized("app-a".into())),
            vec!["app-a"]
        );
        assert!(!store.is_unlocked("app-a", t0));

        // Re-grant and test idle trigger
        store.grant_unlock("app-a", "a.exe", policy.clone(), t0);
        assert!(store
            .apply_trigger(RelockTrigger::IdleElapsed(t0 + Duration::seconds(59)))
            .is_empty());
        assert_eq!(
            store.apply_trigger(RelockTrigger::IdleElapsed(t0 + Duration::seconds(60))),
            vec!["app-a"]
        );

        // Re-grant and test workstation lock + lock all
        store.grant_unlock("app-a", "a.exe", policy.clone(), t0);
        assert_eq!(
            store.apply_trigger(RelockTrigger::WorkstationLockedOrSleep),
            vec!["app-a"]
        );
        store.grant_unlock("app-a", "a.exe", policy, t0);
        assert_eq!(
            store.apply_trigger(RelockTrigger::LockAllNow),
            vec!["app-a"]
        );
    }
}
