//! Guard engine, process monitor integration, orphan-process safety,
//! 2FA state machine, idle/session/minimize auto-relock, and full IPC request dispatcher.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use chrono::Utc;
use tokio::io::{split, AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, watch, Mutex, Notify};
use tracing::{debug, warn};

use winlock_core::{
    generate_totp_secret, verify_totp_code, AuditEventKind, AuditOutcome, AuditQuery, AuthMethod,
    CoreError, CoreResult, CredentialInput, DpapiScope, InitializeParams, LockPolicy, MasterKey,
    PolicyEvaluator, PrimaryTotpStatus, RelockTrigger, RepairBlockedAttempt, RepairModeConfig,
    RepairSessionReport, TotpConfig, VAULT_DPAPI_ENTROPY,
};
use winlock_ipc::{
    read_frame, write_frame, AuthProof, AuthResult, ClientPeerInfo, IpcEnvelope, IpcError,
    IpcEvent, IpcRequest, IpcResponse, UnlockOutcome,
};
use winlock_windows::{
    exe_name_from_path, get_process_session_id, get_user_idle_duration_secs,
    hide_process_windows_cross_session, inspect_pe_identity, inspect_pe_version_only,
    is_process_minimized_cross_session, list_running_processes_fast,
    list_visible_window_pids_cross_session, protect_bytes, restore_process_windows_cross_session,
    restore_windows_toasts, resume_process, set_windows_toasts_suppressed, suspend_process,
    terminate_process, ProcessEvent, RunningProcess, WinResult,
};

use crate::state::{
    is_excluded_process, is_excluded_process_with_path, is_repair_mode_background_plumbing,
    PendingChallenge, RuntimeState,
};

const DEFAULT_ORPHAN_GRACE_MS: u64 = 1_500;
const DEFAULT_FOLLOWUP_HIDE_MS: u64 = 75;
const REPAIR_MODE_AUDIT_DEDUP_SECS: i64 = 5;

/// Session lock / power suspend events forwarded from Windows SCM or the dev message window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionPowerEvent {
    WorkstationLocked,
    SystemSuspend,
}

/// Abstraction over OS process suspension, termination, window hiding, and inspection
/// so the guard engine can be deterministically unit-tested without killing host processes.
pub trait ProcessControl: Send + Sync + 'static {
    fn suspend(&self, pid: u32) -> WinResult<()>;
    fn resume(&self, pid: u32) -> WinResult<()>;
    fn terminate(&self, pid: u32, exit_code: u32) -> WinResult<()>;
    fn hide_windows(&self, pid: u32) -> Vec<isize>;
    fn restore_windows(&self, hwnds: &[isize]);
    fn list_running_processes(&self) -> WinResult<Vec<RunningProcess>>;
    fn user_idle_secs(&self) -> u64;
    fn is_minimized(&self, pid: u32) -> bool;
    fn process_session_id(&self, _pid: u32) -> Option<u32> {
        Some(1)
    }
    fn list_visible_window_pids(&self) -> Vec<u32> {
        Vec::new()
    }
}

/// Production [`ProcessControl`] backed by `winlock-windows`.
#[derive(Debug, Default)]
pub struct RealProcessControl;

impl ProcessControl for RealProcessControl {
    fn suspend(&self, pid: u32) -> WinResult<()> {
        suspend_process(pid)
    }

    fn resume(&self, pid: u32) -> WinResult<()> {
        resume_process(pid)
    }

    fn terminate(&self, pid: u32, exit_code: u32) -> WinResult<()> {
        terminate_process(pid, exit_code)
    }

    fn hide_windows(&self, pid: u32) -> Vec<isize> {
        hide_process_windows_cross_session(pid)
    }

    fn restore_windows(&self, hwnds: &[isize]) {
        restore_process_windows_cross_session(hwnds);
    }

    fn list_running_processes(&self) -> WinResult<Vec<RunningProcess>> {
        list_running_processes_fast()
    }

    fn user_idle_secs(&self) -> u64 {
        get_user_idle_duration_secs()
    }

    fn is_minimized(&self, pid: u32) -> bool {
        is_process_minimized_cross_session(pid)
    }

    fn process_session_id(&self, pid: u32) -> Option<u32> {
        get_process_session_id(pid)
    }

    fn list_visible_window_pids(&self) -> Vec<u32> {
        list_visible_window_pids_cross_session()
    }
}

/// Core runtime engine coordinating process events, IPC requests, auto-relock ticks,
/// and challenge lifecycles.
pub struct ServiceEngine {
    pub state: Mutex<RuntimeState>,
    proc_ctrl: Arc<dyn ProcessControl>,
    subscriber_notify: Notify,
    orphan_grace_ms: u64,
    followup_hide_ms: u64,
}

impl ServiceEngine {
    /// Construct a production [`ServiceEngine`] backed by [`RealProcessControl`].
    #[must_use]
    pub fn new(state: RuntimeState) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(state),
            proc_ctrl: Arc::new(RealProcessControl),
            subscriber_notify: Notify::new(),
            orphan_grace_ms: DEFAULT_ORPHAN_GRACE_MS,
            followup_hide_ms: DEFAULT_FOLLOWUP_HIDE_MS,
        })
    }

    /// Construct a [`ServiceEngine`] with custom process controls and timers (used in tests).
    #[cfg(test)]
    #[must_use]
    pub fn with_process_control(
        state: RuntimeState,
        proc_ctrl: Arc<dyn ProcessControl>,
        orphan_grace_ms: u64,
        followup_hide_ms: u64,
    ) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(state),
            proc_ctrl,
            subscriber_notify: Notify::new(),
            orphan_grace_ms,
            followup_hide_ms,
        })
    }

    /// Handle a connected Named Pipe client (either persistent `SubscribeEvents` or RPC loop).
    pub async fn handle_pipe_connection<S>(self: Arc<Self>, stream: S, peer: ClientPeerInfo)
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let (mut reader, mut writer) = split(stream);

        loop {
            let envelope = match read_frame(&mut reader).await {
                Ok(env) => env,
                Err(IpcError::PipeClosed) => break,
                Err(err) => {
                    debug!(pid = peer.pid, error = %err, "IPC pipe read ended");
                    break;
                }
            };

            let (req_id, request) = match envelope {
                IpcEnvelope::Request { id, payload } => (id, payload),
                other => {
                    let resp = IpcEnvelope::Response {
                        id: 0,
                        payload: IpcResponse::Error {
                            code: "protocol_error".into(),
                            message: format!("expected request envelope, got {other:?}"),
                        },
                    };
                    if write_frame(&mut writer, &resp).await.is_err() {
                        break;
                    }
                    continue;
                }
            };

            if matches!(request, IpcRequest::SubscribeEvents) {
                let (ev_tx, mut ev_rx) = mpsc::channel::<IpcEvent>(256);
                let (session_nonce, pending_prompts) = {
                    let mut st = self.state.lock().await;
                    let nonce = st.register_subscriber(peer.clone(), ev_tx);
                    let mut prompts = Vec::new();
                    let challenge_ids: Vec<String> =
                        st.pending_challenges.keys().cloned().collect();
                    for cid in challenge_ids {
                        if let Some(ch) = st.pending_challenges.get_mut(&cid) {
                            ch.prompt_sent = true;
                        }
                        if let Some(ch) = st.pending_challenges.get(&cid) {
                            if let Ok(payload) = st.build_lock_prompt_payload(ch) {
                                prompts.push(IpcEvent::LockPrompt(payload));
                            }
                        }
                    }
                    (nonce, prompts)
                };
                self.subscriber_notify.notify_waiters();

                let ack = IpcEnvelope::Response {
                    id: req_id,
                    payload: IpcResponse::Subscribed {
                        session_nonce: session_nonce.clone(),
                    },
                };
                if write_frame(&mut writer, &ack).await.is_err() {
                    let mut st = self.state.lock().await;
                    st.unregister_subscriber(&session_nonce);
                    break;
                }

                // Deliver any active pending lock prompts immediately to the newly connected UI.
                for ev in pending_prompts {
                    if write_frame(&mut writer, &IpcEnvelope::Event { event: ev })
                        .await
                        .is_err()
                    {
                        let mut st = self.state.lock().await;
                        st.unregister_subscriber(&session_nonce);
                        return;
                    }
                }

                loop {
                    tokio::select! {
                        maybe_ev = ev_rx.recv() => {
                            match maybe_ev {
                                Some(event) => {
                                    if write_frame(&mut writer, &IpcEnvelope::Event { event })
                                        .await
                                        .is_err()
                                    {
                                        break;
                                    }
                                }
                                None => break,
                            }
                        }
                        read_res = read_frame(&mut reader) => {
                            if read_res.is_err() {
                                break;
                            }
                        }
                    }
                }

                let mut st = self.state.lock().await;
                st.unregister_subscriber(&session_nonce);
                break;
            }

            let response = self.dispatch_request(request, &peer).await;
            let frame = IpcEnvelope::Response {
                id: req_id,
                payload: response,
            };
            if write_frame(&mut writer, &frame).await.is_err() {
                break;
            }
        }
    }

    /// Run background loops: real-time process monitor consumption, 1-second auto-relock/timeout
    /// tick, and workstation lock / power suspend event handling.
    pub async fn run_background_loops(
        self: Arc<Self>,
        monitor_rx: &mut mpsc::Receiver<ProcessEvent>,
        mut session_rx: mpsc::UnboundedReceiver<SessionPowerEvent>,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            if *shutdown.borrow() {
                break;
            }

            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                maybe_proc = monitor_rx.recv() => {
                    match maybe_proc {
                        Some(ProcessEvent::Started { pid, parent_pid: _, image_path, exe_name, package_family_name }) => {
                            self.clone().handle_process_started(pid, image_path, exe_name, package_family_name).await;
                        }
                        Some(ProcessEvent::Stopped { pid }) => {
                            self.handle_process_stopped(pid).await;
                        }
                        None => {
                            warn!("process monitor channel closed");
                            break;
                        }
                    }
                }
                maybe_sys = session_rx.recv() => {
                    if let Some(ev) = maybe_sys {
                        self.handle_session_or_power_event(ev).await;
                    }
                }
                _ = tick.tick() => {
                    self.run_tick_once().await;
                }
            }
        }
    }

    /// Process a newly started OS process event.
    pub async fn handle_process_started(
        self: Arc<Self>,
        pid: u32,
        image_path: Option<String>,
        exe_name: String,
        package_family_name: Option<String>,
    ) {
        let effective_exe_name = if exe_name.trim().is_empty() {
            image_path
                .as_deref()
                .map(exe_name_from_path)
                .unwrap_or_default()
        } else {
            exe_name.trim().to_ascii_lowercase()
        };

        let mut followup_target: Option<(String, u32)> = None;
        let mut orphan_target: Option<String> = None;
        let mut repair_block_pid: Option<(u32, String, Option<String>)> = None;

        // Fast-path check FIRST (no disk SHA-256 hashing before suspending a direct exe/path match!).
        // Only compute PE SHA-256 / OriginalFilename when needed for Repair Mode allowlist validation
        // or when fast-path didn't match and an enabled Win32 rule has a stored PE fingerprint.
        let (repair_active_and_name_allowed, needs_pe_anti_rename_check) = {
            let st = self.state.lock().await;
            if is_excluded_process_with_path(
                pid,
                &effective_exe_name,
                image_path.as_deref(),
                st.service_exe_dir.as_deref(),
                st.dev_mode,
                std::process::id(),
            ) || !st.is_protection_active()
            {
                return;
            }

            if st.repair_mode_active {
                let proc_session = self.proc_ctrl.process_session_id(pid);
                if is_repair_mode_background_plumbing(
                    &effective_exe_name,
                    image_path.as_deref(),
                    proc_session,
                ) {
                    return;
                }
                let name_allowed = PolicyEvaluator::is_allowed_in_repair_mode(
                    &st.repair_mode_config,
                    &effective_exe_name,
                );
                (name_allowed, false)
            } else {
                let apps = st.vault.list_locked_apps().unwrap_or_default();
                let groups = st.vault.list_groups().unwrap_or_default();
                let active_profile = st.vault.get_active_profile().ok().flatten();

                let fast_matched = apps.iter().any(|app| {
                    let group = app
                        .group_id
                        .as_deref()
                        .and_then(|gid| groups.iter().find(|g| g.id == gid));
                    PolicyEvaluator::is_app_active(app, group, active_profile.as_ref())
                        && PolicyEvaluator::matches_process(
                            app,
                            &effective_exe_name,
                            image_path.as_deref(),
                            package_family_name.as_deref(),
                        )
                });
                let has_pe_rules = !fast_matched
                    && apps.iter().any(|app| {
                        app.enabled
                            && app.kind == winlock_core::AppKind::Win32
                            && (app.sha256.is_some() || app.pe_original_filename.is_some())
                    });
                (false, has_pe_rules)
            }
        };

        let pe_id = if repair_active_and_name_allowed {
            image_path
                .as_deref()
                .map(inspect_pe_version_only)
                .unwrap_or_default()
        } else if needs_pe_anti_rename_check {
            if let Some(ref p) = image_path {
                let lower_p = p.to_ascii_lowercase();
                if lower_p.starts_with(r"c:\windows\") {
                    inspect_pe_version_only(p)
                } else {
                    let path_owned = p.clone();
                    tokio::task::spawn_blocking(move || inspect_pe_identity(&path_owned))
                        .await
                        .unwrap_or_default()
                }
            } else {
                Default::default()
            }
        } else {
            Default::default()
        };

        {
            let mut st = self.state.lock().await;
            if !st.is_protection_active() {
                return;
            }

            // Priority 1: Repair / Lend My PC Strict Allowlist Mode (SEC-01: cross-checks PE OriginalFilename).
            if st.repair_mode_active
                && !PolicyEvaluator::is_allowed_in_repair_mode_with_identity(
                    &st.repair_mode_config,
                    &effective_exe_name,
                    pe_id.original_filename.as_deref(),
                )
            {
                let now = Utc::now();
                let should_log = st
                    .repair_mode_last_logged
                    .get(&effective_exe_name)
                    .is_none_or(|prev| (now - *prev).num_seconds() >= REPAIR_MODE_AUDIT_DEDUP_SECS);
                if should_log {
                    st.repair_mode_last_logged
                        .insert(effective_exe_name.clone(), now);
                    st.repair_mode_blocked_attempts.push(RepairBlockedAttempt {
                        timestamp: now,
                        exe_name: effective_exe_name.clone(),
                        image_path: image_path.clone(),
                    });
                    let _ = st.record_and_broadcast_audit(
                        AuditEventKind::AppLocked,
                        &effective_exe_name,
                        AuditOutcome::Denied,
                        serde_json::json!({
                            "reason": "repair_mode_allowlist",
                            "pid": pid,
                            "image_path": image_path,
                        }),
                    );
                    let repair_status = st.build_repair_mode_status();
                    st.broadcast_event(IpcEvent::RepairModeChanged(repair_status));
                    st.broadcast_status_changed();
                }
                // Always terminate every disallowed process immediately even if its burst log was deduplicated.
                repair_block_pid = Some((pid, effective_exe_name.clone(), image_path.clone()));
            }

            if repair_block_pid.is_none() {
                let Ok(apps) = st.vault.list_locked_apps() else {
                    return;
                };
                let Ok(groups) = st.vault.list_groups() else {
                    return;
                };
                let Ok(active_profile) = st.vault.get_active_profile() else {
                    return;
                };
                let Ok(settings) = st.vault.get_settings() else {
                    return;
                };

                let matched = apps.into_iter().find_map(|app| {
                    let group = app
                        .group_id
                        .as_deref()
                        .and_then(|gid| groups.iter().find(|g| g.id == gid))
                        .cloned();
                    if !PolicyEvaluator::is_app_active(
                        &app,
                        group.as_ref(),
                        active_profile.as_ref(),
                    ) {
                        return None;
                    }
                    if PolicyEvaluator::matches_process_with_identity(
                        &app,
                        &effective_exe_name,
                        image_path.as_deref(),
                        package_family_name.as_deref(),
                        pe_id.sha256.as_deref(),
                        pe_id.original_filename.as_deref(),
                    ) {
                        Some((app, group))
                    } else {
                        None
                    }
                });

                let Some((app, group)) = matched else {
                    return;
                };

                let now = Utc::now();
                let expired = st.sessions.prune_expired(now);
                if !expired.is_empty() {
                    st.broadcast_status_changed();
                }

                if st.sessions.is_unlocked(&app.id, now) {
                    st.track_app_pid(&app.id, pid);
                    return;
                }

                // Atomic guard: never double-suspend a PID already suspended (prevents suspend_count >= 2).
                if st.suspended_pids.contains(&pid) {
                    return;
                }

                let policy = PolicyEvaluator::resolve_effective_policy(
                    &app,
                    group.as_ref(),
                    &settings.global_policy,
                );

                // Suspend and hide windows immediately before updating/creating challenge state.
                if let Err(err) = self.proc_ctrl.suspend(pid) {
                    if err.is_access_denied() {
                        warn!(
                            pid,
                            exe = %effective_exe_name,
                            "suspend_process denied (target process is elevated/Admin while winlock-service is in non-elevated --dev mode; install WinLockService as LocalSystem to lock elevated apps)"
                        );
                        let _ = st.record_and_broadcast_audit(
                            AuditEventKind::AppLocked,
                            &app.exe_name,
                            AuditOutcome::Denied,
                            serde_json::json!({
                                "app_id": app.id,
                                "pid": pid,
                                "reason": "elevation_required_dev_mode",
                            }),
                        );
                    } else {
                        debug!(pid, exe = %effective_exe_name, error = %err, "suspend_process failed (process may have exited)");
                    }
                    return;
                }
                st.suspended_pids.insert(pid);
                st.track_app_pid(&app.id, pid);
                let hwnds = self.proc_ctrl.hide_windows(pid);

                if let Some(existing_cid) = st.app_to_challenge.get(&app.id).cloned() {
                    if let Some(ch) = st.pending_challenges.get_mut(&existing_cid) {
                        if !ch.pids.contains(&pid) {
                            ch.pids.push(pid);
                        }
                        for h in hwnds {
                            if !ch.hidden_hwnds.contains(&h) {
                                ch.hidden_hwnds.push(h);
                            }
                        }
                        followup_target = Some((existing_cid, pid));
                    }
                } else {
                    let challenge_id = uuid::Uuid::new_v4().to_string();
                    let timeout_secs = settings.prompt_timeout_secs.max(10);
                    let has_subscribers = !st.active_subscribers.is_empty();

                    let challenge = PendingChallenge {
                        challenge_id: challenge_id.clone(),
                        app_id: app.id.clone(),
                        app_name: app.display_name.clone(),
                        exe_name: app.exe_name.clone(),
                        icon_data_uri: app.icon_data_uri.clone(),
                        pids: vec![pid],
                        hidden_hwnds: hwnds,
                        policy,
                        primary_verified: false,
                        created_at: now,
                        timeout_secs,
                        prompt_sent: has_subscribers,
                        is_already_running: false,
                    };

                    let prompt_payload = st.build_lock_prompt_payload(&challenge);
                    st.app_to_challenge
                        .insert(app.id.clone(), challenge_id.clone());
                    st.pending_challenges
                        .insert(challenge_id.clone(), challenge);

                    let _ = st.record_and_broadcast_audit(
                        AuditEventKind::AppLocked,
                        &app.exe_name,
                        AuditOutcome::Info,
                        serde_json::json!({
                            "app_id": app.id,
                            "pid": pid,
                            "challenge_id": challenge_id,
                        }),
                    );

                    if has_subscribers {
                        if let Ok(payload) = prompt_payload {
                            st.broadcast_event(IpcEvent::LockPrompt(payload));
                        }
                        st.broadcast_status_changed();
                    } else {
                        orphan_target = Some(challenge_id.clone());
                    }

                    followup_target = Some((challenge_id, pid));
                }
            }
        }

        if let Some((blocked_pid, _exe, _path)) = repair_block_pid {
            let _ = self.proc_ctrl.hide_windows(blocked_pid);
            let _ = self.proc_ctrl.terminate(blocked_pid, 1);
            return;
        }

        if let Some((cid, target_pid)) = followup_target {
            let engine = Arc::clone(&self);
            let delay_ms = self.followup_hide_ms;
            tokio::spawn(async move {
                // Multi-stage follow-up sweep catches splash screens & delayed GUI windows
                // created right as NtSuspendProcess was executing.
                let stages: &[u64] = if delay_ms == 0 {
                    &[0]
                } else {
                    &[30, delay_ms.max(75), 220]
                };
                for &wait_ms in stages {
                    if wait_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(wait_ms)).await;
                    }
                    let still_pending = {
                        let st = engine.state.lock().await;
                        st.pending_challenges
                            .get(&cid)
                            .is_some_and(|ch| ch.pids.contains(&target_pid))
                    };
                    if !still_pending {
                        break;
                    }
                    let extra_hwnds = engine.proc_ctrl.hide_windows(target_pid);
                    if !extra_hwnds.is_empty() {
                        let restore_if_unlocked = {
                            let mut st = engine.state.lock().await;
                            if let Some(ch) = st.pending_challenges.get_mut(&cid) {
                                for h in extra_hwnds {
                                    if !ch.hidden_hwnds.contains(&h) {
                                        ch.hidden_hwnds.push(h);
                                    }
                                }
                                None
                            } else if st.suspended_pids.contains(&target_pid) {
                                None
                            } else {
                                Some(extra_hwnds)
                            }
                        };
                        if let Some(hwnds_to_restore) = restore_if_unlocked {
                            engine.proc_ctrl.restore_windows(&hwnds_to_restore);
                        }
                    }
                }
            });
        }

        if let Some(cid) = orphan_target {
            let engine = Arc::clone(&self);
            tokio::spawn(async move {
                engine.wait_or_terminate_orphan_challenge(cid).await;
            });
        }
    }

    /// Wait up to `orphan_grace_ms` (default 1500ms) for a UI subscriber to connect;
    /// if still empty, terminate all grouped PIDs and audit-log `ProcessTerminated`.
    pub async fn wait_or_terminate_orphan_challenge(&self, challenge_id: String) {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(self.orphan_grace_ms);

        loop {
            {
                let mut st = self.state.lock().await;
                let Some(ch) = st.pending_challenges.get(&challenge_id) else {
                    return;
                };
                if !st.active_subscribers.is_empty() {
                    if !ch.prompt_sent {
                        let payload = st.build_lock_prompt_payload(ch);
                        if let Some(ch_mut) = st.pending_challenges.get_mut(&challenge_id) {
                            ch_mut.prompt_sent = true;
                        }
                        if let Ok(p) = payload {
                            st.broadcast_event(IpcEvent::LockPrompt(p));
                        }
                        st.broadcast_status_changed();
                    }
                    return;
                }
            }

            let now = tokio::time::Instant::now();
            if now >= deadline {
                break;
            }
            let remaining = deadline - now;
            let _ = tokio::time::timeout(remaining, self.subscriber_notify.notified()).await;
        }

        let removed = {
            let mut st = self.state.lock().await;
            if !st.active_subscribers.is_empty() {
                if let Some(ch) = st.pending_challenges.get(&challenge_id) {
                    if !ch.prompt_sent {
                        let payload = st.build_lock_prompt_payload(ch);
                        if let Some(ch_mut) = st.pending_challenges.get_mut(&challenge_id) {
                            ch_mut.prompt_sent = true;
                        }
                        if let Ok(p) = payload {
                            st.broadcast_event(IpcEvent::LockPrompt(p));
                        }
                        st.broadcast_status_changed();
                    }
                }
                return;
            }
            let Some(ch) = st.pending_challenges.remove(&challenge_id) else {
                return;
            };
            st.app_to_challenge.remove(&ch.app_id);
            if ch.is_already_running {
                let entry = st
                    .parked_locked_apps
                    .entry(ch.app_id.clone())
                    .or_insert_with(|| (Vec::new(), Vec::new()));
                for &pid in &ch.pids {
                    if !entry.0.contains(&pid) {
                        entry.0.push(pid);
                    }
                }
                for &h in &ch.hidden_hwnds {
                    if !entry.1.contains(&h) {
                        entry.1.push(h);
                    }
                }
                st.broadcast_status_changed();
                return;
            }
            for &pid in &ch.pids {
                st.suspended_pids.remove(&pid);
            }
            ch
        };

        for &pid in &removed.pids {
            let _ = self.proc_ctrl.terminate(pid, 1);
        }

        let mut st = self.state.lock().await;
        let _ = st.record_and_broadcast_audit(
            AuditEventKind::ProcessTerminated,
            &removed.exe_name,
            AuditOutcome::Info,
            serde_json::json!({
                "reason": "no_ui_subscriber",
                "app_id": removed.app_id,
                "pids": removed.pids,
                "challenge_id": challenge_id,
            }),
        );
        st.broadcast_status_changed();
    }

    /// Process an OS process exit event.
    pub async fn handle_process_stopped(&self, pid: u32) {
        let mut st = self.state.lock().await;
        let mut status_changed = false;
        st.suspended_pids.remove(&pid);
        st.parked_locked_apps.retain(|_, (pids, _)| {
            pids.retain(|&p| p != pid);
            !pids.is_empty()
        });

        let affected_cids: Vec<String> = st
            .pending_challenges
            .iter()
            .filter_map(|(cid, ch)| ch.pids.contains(&pid).then_some(cid.clone()))
            .collect();

        for cid in affected_cids {
            let mut empty = false;
            if let Some(ch) = st.pending_challenges.get_mut(&cid) {
                ch.pids.retain(|&p| p != pid);
                empty = ch.pids.is_empty();
            }
            if empty {
                if let Some(removed) = st.pending_challenges.remove(&cid) {
                    st.app_to_challenge.remove(&removed.app_id);
                    st.broadcast_event(IpcEvent::LockDismissed {
                        challenge_id: cid,
                        reason: "process_exited".into(),
                    });
                    status_changed = true;
                }
            }
        }

        if let Some(app_id) = st.untrack_stopped_pid(pid) {
            let relocked = st.sessions.apply_trigger(RelockTrigger::AppClosed(app_id));
            if !relocked.is_empty() {
                status_changed = true;
            }
        }

        if status_changed {
            st.broadcast_status_changed();
        }
    }

    /// Handle workstation lock (`WTS_SESSION_LOCK`) or system suspend (`PBT_APMSUSPEND`).
    pub async fn handle_session_or_power_event(self: &Arc<Self>, event: SessionPowerEvent) {
        let relocked = {
            let mut st = self.state.lock().await;
            // SEC-05: revoke all cached admin tokens on workstation lock / sleep.
            st.admin_tokens.clear();
            let relocked = st
                .sessions
                .apply_trigger(RelockTrigger::WorkstationLockedOrSleep);
            if !relocked.is_empty() {
                debug!(
                    ?event,
                    count = relocked.len(),
                    "expired session tickets on lock/sleep"
                );
                st.broadcast_status_changed();
            }
            relocked
        };

        if !relocked.is_empty() {
            self.lock_tracked_pids_for_apps(&relocked, "workstation_lock_or_sleep")
                .await;
        }
    }

    /// Periodic 1-second maintenance tick: prompt timeouts, pause expiration, TTL pruning,
    /// idle timeout, and minimize relock checks.
    pub async fn run_tick_once(self: &Arc<Self>) {
        let now = Utc::now();
        let mut timed_out_challenges: Vec<PendingChallenge> = Vec::new();
        let mut minimized_candidates: Vec<(String, Vec<u32>)> = Vec::new();
        let mut has_idle_tickets = false;

        {
            let mut st = self.state.lock().await;
            let mut status_changed = false;

            // 1. Check paused_until expiration.
            if st.protection_paused {
                if let Some(until) = st.paused_until {
                    if now >= until {
                        st.protection_paused = false;
                        st.paused_until = None;
                        let _ = st.record_and_broadcast_audit(
                            AuditEventKind::ProtectionResumed,
                            "protection",
                            AuditOutcome::Info,
                            serde_json::json!({"reason": "pause_expired"}),
                        );
                        status_changed = true;
                    }
                }
            }

            // 2. Prune expired session tickets.
            if !st.sessions.prune_expired(now).is_empty() {
                status_changed = true;
            }

            // 3. Identify timed-out pending challenges.
            let expired_cids: Vec<String> = st
                .pending_challenges
                .iter()
                .filter_map(|(cid, ch)| {
                    let elapsed = (now - ch.created_at).num_seconds();
                    if elapsed >= 0 && u64::try_from(elapsed).unwrap_or(0) >= ch.timeout_secs {
                        Some(cid.clone())
                    } else {
                        None
                    }
                })
                .collect();

            for cid in expired_cids {
                if let Some(ch) = st.pending_challenges.remove(&cid) {
                    st.app_to_challenge.remove(&ch.app_id);
                    if ch.is_already_running {
                        let entry = st
                            .parked_locked_apps
                            .entry(ch.app_id.clone())
                            .or_insert_with(|| (Vec::new(), Vec::new()));
                        for &pid in &ch.pids {
                            if !entry.0.contains(&pid) {
                                entry.0.push(pid);
                            }
                        }
                        for &h in &ch.hidden_hwnds {
                            if !entry.1.contains(&h) {
                                entry.1.push(h);
                            }
                        }
                        st.broadcast_event(IpcEvent::LockDismissed {
                            challenge_id: ch.challenge_id,
                            reason: "parked_timeout".into(),
                        });
                        status_changed = true;
                    } else {
                        for &pid in &ch.pids {
                            st.suspended_pids.remove(&pid);
                        }
                        timed_out_challenges.push(ch);
                    }
                }
            }

            // 4. Collect candidates for idle / minimize relock checks.
            let tracked: Vec<(String, Vec<u32>)> = st
                .app_to_pids
                .iter()
                .map(|(app_id, pids)| (app_id.clone(), pids.iter().copied().collect()))
                .collect();

            for (app_id, pids) in tracked {
                if let Some(ticket) = st.sessions.get_active(&app_id, now) {
                    if ticket.policy.auto_relock.idle_timeout_secs.is_some() {
                        has_idle_tickets = true;
                    }
                    if ticket.policy.auto_relock.on_minimize && !pids.is_empty() {
                        minimized_candidates.push((app_id, pids));
                    }
                }
            }

            if status_changed {
                st.broadcast_status_changed();
            }
        }

        // Terminate timed-out challenges outside lock.
        if !timed_out_challenges.is_empty() {
            for ch in &timed_out_challenges {
                for &pid in &ch.pids {
                    let _ = self.proc_ctrl.terminate(pid, 1);
                }
            }
            let mut st = self.state.lock().await;
            for ch in timed_out_challenges {
                let _ = st.record_and_broadcast_audit(
                    AuditEventKind::ProcessTerminated,
                    &ch.exe_name,
                    AuditOutcome::Info,
                    serde_json::json!({
                        "reason": "timeout",
                        "app_id": ch.app_id,
                        "pids": ch.pids,
                        "challenge_id": ch.challenge_id,
                    }),
                );
                st.broadcast_event(IpcEvent::LockDismissed {
                    challenge_id: ch.challenge_id,
                    reason: "timeout".into(),
                });
            }
            st.broadcast_status_changed();
        }

        // Query idle / minimized state without holding state lock.
        let idle_secs = if has_idle_tickets {
            Some(self.proc_ctrl.user_idle_secs())
        } else {
            None
        };

        let mut minimized_apps = Vec::new();
        if !minimized_candidates.is_empty() {
            let visible_set: std::collections::HashSet<u32> = self
                .proc_ctrl
                .list_visible_window_pids()
                .into_iter()
                .collect();
            for (app_id, pids) in minimized_candidates {
                let window_pids: Vec<u32> = if visible_set.is_empty() {
                    pids.clone()
                } else {
                    pids.iter()
                        .copied()
                        .filter(|p| visible_set.contains(p))
                        .collect()
                };
                if !window_pids.is_empty()
                    && window_pids
                        .iter()
                        .all(|&pid| self.proc_ctrl.is_minimized(pid))
                {
                    minimized_apps.push(app_id);
                }
            }
        }

        if idle_secs.is_some() || !minimized_apps.is_empty() {
            let relocked_app_ids = {
                let mut st = self.state.lock().await;
                let mut relocked_ids = Vec::new();
                if let Some(secs) = idle_secs {
                    relocked_ids.extend(st.sessions.expire_idle_for_duration(secs));
                }
                for app_id in minimized_apps {
                    relocked_ids.extend(
                        st.sessions
                            .apply_trigger(RelockTrigger::AppMinimized(app_id)),
                    );
                }
                if !relocked_ids.is_empty() {
                    st.broadcast_status_changed();
                }
                relocked_ids
            };

            if !relocked_app_ids.is_empty() {
                self.lock_tracked_pids_for_apps(&relocked_app_ids, "auto_relock")
                    .await;
            }
        }

        // 5. Auto-Arm Stream Guard trigger check.
        self.evaluate_stream_guard_tick().await;
    }

    async fn evaluate_stream_guard_tick(self: &Arc<Self>) {
        let maybe_cfg = {
            let st = self.state.lock().await;
            if !st.is_protection_active() {
                return;
            }
            st.vault.get_settings().ok().map(|s| s.stream_guard)
        };
        let Some(cfg) = maybe_cfg else {
            return;
        };

        let detected = if cfg.enabled && !cfg.auto_arm_triggers.is_empty() {
            let procs = self.proc_ctrl.list_running_processes().unwrap_or_default();
            let normalized: Vec<String> = cfg
                .auto_arm_triggers
                .iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect();
            let mut found = Vec::new();
            for p in procs {
                let lower = p.name.to_ascii_lowercase();
                if normalized.iter().any(|t| t == &lower) && !found.contains(&lower) {
                    found.push(lower);
                }
            }
            found.sort();
            found
        } else {
            Vec::new()
        };

        let (just_armed, just_disarmed, should_suppress, prev_toast, changed) = {
            let mut st = self.state.lock().await;
            let was_armed = st.is_stream_guard_armed();
            let triggers_changed = st.stream_guard_detected_triggers != detected;
            st.stream_guard_detected_triggers = detected;
            let now_armed = st.is_stream_guard_armed();
            let just_armed = !was_armed && now_armed;
            let just_disarmed = was_armed && !now_armed;
            let prev = if just_disarmed {
                st.stream_guard_notifications_suppressed = false;
                st.stream_guard_prev_toast_value.take()
            } else {
                None
            };
            (
                just_armed,
                just_disarmed,
                cfg.suppress_notifications,
                prev,
                triggers_changed || just_armed || just_disarmed,
            )
        };

        if just_armed {
            if should_suppress {
                let prev = set_windows_toasts_suppressed(true);
                let mut st = self.state.lock().await;
                st.stream_guard_notifications_suppressed = prev.is_some();
                if st.stream_guard_prev_toast_value.is_none() {
                    st.stream_guard_prev_toast_value = prev;
                }
            }
            if cfg.hide_windows_on_arm {
                self.engage_stream_guard_lock("stream_guard_auto_arm").await;
            }
        } else if just_disarmed {
            if let Some(prev) = prev_toast {
                restore_windows_toasts(prev);
            }
        }

        if changed {
            let mut st = self.state.lock().await;
            if let Ok(sg) = st.build_stream_guard_status() {
                st.broadcast_event(IpcEvent::StreamGuardChanged(sg));
            }
            st.broadcast_status_changed();
        }
    }

    async fn engage_stream_guard_lock(self: &Arc<Self>, reason: &str) {
        let running = self.proc_ctrl.list_running_processes().unwrap_or_default();
        let target_app_ids = {
            let mut st = self.state.lock().await;
            let Ok(apps) = st.vault.list_locked_apps() else {
                return;
            };
            let any_tagged = apps.iter().any(|a| a.enabled && a.stream_sensitive);
            let mut ids = Vec::new();
            for app in apps.iter().filter(|a| a.enabled) {
                if any_tagged && !app.stream_sensitive {
                    continue;
                }
                if st
                    .stream_guard_detected_triggers
                    .iter()
                    .any(|tr| tr.eq_ignore_ascii_case(&app.exe_name))
                {
                    continue;
                }
                ids.push(app.id.clone());
                for proc in &running {
                    if PolicyEvaluator::matches_process(
                        app,
                        &proc.name,
                        proc.exe_path.as_deref(),
                        proc.package_family_name.as_deref(),
                    ) {
                        st.track_app_pid(&app.id, proc.pid);
                    }
                }
            }
            for app_id in &ids {
                st.sessions
                    .apply_trigger(RelockTrigger::AppClosed(app_id.clone()));
            }
            ids
        };

        if !target_app_ids.is_empty() {
            self.lock_tracked_pids_for_apps(&target_app_ids, reason)
                .await;
        }
    }

    async fn handle_set_stream_guard_manual(
        self: &Arc<Self>,
        auth: Option<AuthProof>,
        armed: bool,
        peer: &ClientPeerInfo,
    ) -> IpcResponse {
        let (suppress_cfg, hide_cfg, prev_toast) = {
            let mut st = self.state.lock().await;
            if let Err(err) = st.ensure_vault_ready() {
                return core_err_to_ipc(err);
            }
            if !armed && st.is_stream_guard_armed() {
                let Some(proof) = auth else {
                    return IpcResponse::Error {
                        code: "unauthenticated".into(),
                        message: "authentication required to disarm Stream Guard".into(),
                    };
                };
                if let Err(resp) = verify_auth_proof(&mut st, &proof, peer) {
                    return resp;
                }
            }

            let cfg = st
                .vault
                .get_settings()
                .map(|s| s.stream_guard)
                .unwrap_or_default();
            st.stream_guard_manual_armed = armed;
            let prev = if !armed && !st.is_stream_guard_armed() {
                st.stream_guard_notifications_suppressed = false;
                st.stream_guard_prev_toast_value.take()
            } else {
                None
            };
            (cfg.suppress_notifications, cfg.hide_windows_on_arm, prev)
        };

        if armed {
            if suppress_cfg {
                let prev = set_windows_toasts_suppressed(true);
                let mut st = self.state.lock().await;
                st.stream_guard_notifications_suppressed = prev.is_some();
                if st.stream_guard_prev_toast_value.is_none() {
                    st.stream_guard_prev_toast_value = prev;
                }
            }
            if hide_cfg {
                self.engage_stream_guard_lock("stream_guard_manual").await;
            }
        } else if let Some(prev) = prev_toast {
            restore_windows_toasts(prev);
        }

        let mut st = self.state.lock().await;
        let _ = st.record_and_broadcast_audit(
            AuditEventKind::PolicyUpdated,
            "stream_guard",
            AuditOutcome::Info,
            serde_json::json!({ "armed": armed }),
        );
        match st.build_stream_guard_status() {
            Ok(status) => {
                st.broadcast_event(IpcEvent::StreamGuardChanged(status.clone()));
                st.broadcast_status_changed();
                IpcResponse::StreamGuardStatus(status)
            }
            Err(err) => core_err_to_ipc(err),
        }
    }

    async fn handle_trigger_panic_veil(self: &Arc<Self>) -> IpcResponse {
        let suppress_cfg = {
            let mut st = self.state.lock().await;
            if let Err(err) = st.ensure_vault_ready() {
                return core_err_to_ipc(err);
            }
            st.stream_guard_manual_armed = true;
            st.vault
                .get_settings()
                .map(|s| s.stream_guard.suppress_notifications)
                .unwrap_or(true)
        };

        if suppress_cfg {
            let prev = set_windows_toasts_suppressed(true);
            let mut st = self.state.lock().await;
            st.stream_guard_notifications_suppressed = prev.is_some();
            if st.stream_guard_prev_toast_value.is_none() {
                st.stream_guard_prev_toast_value = prev;
            }
        }

        self.engage_stream_guard_lock("panic_veil_hotkey").await;

        let mut st = self.state.lock().await;
        let _ = st.record_and_broadcast_audit(
            AuditEventKind::PolicyUpdated,
            "panic_veil",
            AuditOutcome::Info,
            serde_json::json!({ "action": "triggered" }),
        );
        match st.build_stream_guard_status() {
            Ok(status) => {
                st.broadcast_event(IpcEvent::StreamGuardChanged(status.clone()));
                st.broadcast_status_changed();
                IpcResponse::StreamGuardStatus(status)
            }
            Err(err) => core_err_to_ipc(err),
        }
    }

    async fn handle_enable_repair_mode(
        self: &Arc<Self>,
        auth: AuthProof,
        config: RepairModeConfig,
        peer: &ClientPeerInfo,
    ) -> IpcResponse {
        let status = {
            let mut st = self.state.lock().await;
            if let Err(resp) = verify_auth_proof(&mut st, &auth, peer) {
                return resp;
            }
            st.repair_mode_active = true;
            st.repair_mode_config = config.clone();
            st.repair_mode_started_at = Some(Utc::now());
            st.repair_mode_blocked_attempts.clear();
            st.repair_mode_last_logged.clear();
            st.sessions.apply_trigger(RelockTrigger::LockAllNow);

            if let Ok(mut settings) = st.vault.get_settings() {
                settings.repair_mode_defaults = config.clone();
                settings.repair_mode_active = true;
                settings.repair_mode_started_at = st.repair_mode_started_at;
                let _ = st.vault.update_settings(&settings);
            }

            let _ = st.record_and_broadcast_audit(
                AuditEventKind::PolicyUpdated,
                "repair_mode",
                AuditOutcome::Info,
                serde_json::json!({
                    "action": "enabled",
                    "preset": config.preset,
                    "allowed_count": config.allowed_exe_names.len(),
                    "block_system_tools": config.block_system_tools,
                }),
            );
            let status = st.build_repair_mode_status();
            st.broadcast_event(IpcEvent::RepairModeChanged(status.clone()));
            st.broadcast_status_changed();
            status
        };

        // Close all already-open disallowed user apps, locked tray apps, and open admin tools
        // without flashing phantom LockPrompts for apps about to be closed.
        #[cfg(test)]
        let skip_close_open = self
            .state
            .lock()
            .await
            .skip_close_open_apps_on_repair_enable;
        #[cfg(not(test))]
        let skip_close_open = false;
        if !skip_close_open {
            self.close_disallowed_running_apps_for_repair_mode().await;
        }
        IpcResponse::RepairModeStatus(status)
    }

    /// Closes already-running disallowed user applications (processes with visible desktop windows,
    /// configured locked apps including tray apps, and open restricted admin tools) when Repair Mode
    /// is activated, while preserving Windows OS plumbing, Session 0 services, and WinLock itself.
    async fn close_disallowed_running_apps_for_repair_mode(self: &Arc<Self>) {
        let running = self.proc_ctrl.list_running_processes().unwrap_or_default();
        let visible_pids: std::collections::HashSet<u32> = self
            .proc_ctrl
            .list_visible_window_pids()
            .into_iter()
            .collect();
        let current_pid = std::process::id();

        let (config, locked_apps, dev_mode, service_exe_dir) = {
            let st = self.state.lock().await;
            if !st.repair_mode_active {
                return;
            }
            let apps = st.vault.list_locked_apps().unwrap_or_default();
            (
                st.repair_mode_config.clone(),
                apps,
                st.dev_mode,
                st.service_exe_dir.clone(),
            )
        };

        // Pass 1: identify every disallowed exe_name that currently has a visible window on desktop,
        // is a configured locked app (e.g. open in System Tray), or is a blocked admin tool.
        let mut target_exe_names: std::collections::HashSet<String> =
            std::collections::HashSet::new();
        for proc in &running {
            let lower_name = proc.name.trim().to_ascii_lowercase();
            if lower_name.is_empty() {
                continue;
            }
            if is_excluded_process_with_path(
                proc.pid,
                &lower_name,
                proc.exe_path.as_deref(),
                service_exe_dir.as_deref(),
                dev_mode,
                current_pid,
            ) {
                continue;
            }
            let proc_session = self.proc_ctrl.process_session_id(proc.pid);
            if is_repair_mode_background_plumbing(
                &lower_name,
                proc.exe_path.as_deref(),
                proc_session,
            ) {
                continue;
            }

            let has_visible_window = visible_pids.contains(&proc.pid);
            let is_locked_rule = locked_apps.iter().any(|app| {
                app.enabled
                    && PolicyEvaluator::matches_process(
                        app,
                        &lower_name,
                        proc.exe_path.as_deref(),
                        proc.package_family_name.as_deref(),
                    )
            });
            let is_admin_tool = config.block_system_tools
                && PolicyEvaluator::is_blocked_system_tool(&lower_name, None);

            if has_visible_window || is_locked_rule || is_admin_tool {
                target_exe_names.insert(lower_name);
            }
        }

        if target_exe_names.is_empty() {
            return;
        }

        // Pass 2: hide & terminate all interactive processes belonging to those disallowed exe_names
        // (including multi-process browser/Electron child processes of the same exe_name).
        let mut closed_apps: Vec<String> = Vec::new();
        let mut closed_pids: Vec<u32> = Vec::new();
        for proc in &running {
            let lower_name = proc.name.trim().to_ascii_lowercase();
            if !target_exe_names.contains(&lower_name) {
                continue;
            }
            if is_excluded_process_with_path(
                proc.pid,
                &lower_name,
                proc.exe_path.as_deref(),
                service_exe_dir.as_deref(),
                dev_mode,
                current_pid,
            ) {
                continue;
            }
            let proc_session = self.proc_ctrl.process_session_id(proc.pid);
            if is_repair_mode_background_plumbing(
                &lower_name,
                proc.exe_path.as_deref(),
                proc_session,
            ) {
                continue;
            }

            let pe_orig = if PolicyEvaluator::is_allowed_in_repair_mode(&config, &lower_name) {
                proc.exe_path
                    .as_deref()
                    .and_then(|p| inspect_pe_version_only(p).original_filename)
            } else {
                None
            };

            if !PolicyEvaluator::is_allowed_in_repair_mode_with_identity(
                &config,
                &lower_name,
                pe_orig.as_deref(),
            ) {
                let _ = self.proc_ctrl.hide_windows(proc.pid);
                if self.proc_ctrl.terminate(proc.pid, 0).is_ok() {
                    closed_pids.push(proc.pid);
                    if !closed_apps.contains(&lower_name) {
                        closed_apps.push(lower_name);
                    }
                }
            }
        }

        if !closed_pids.is_empty() {
            let mut st = self.state.lock().await;
            let _ = st.record_and_broadcast_audit(
                AuditEventKind::PolicyUpdated,
                "repair_mode",
                AuditOutcome::Info,
                serde_json::json!({
                    "action": "closed_open_apps",
                    "apps": closed_apps,
                    "closed_pid_count": closed_pids.len(),
                }),
            );
        }
    }

    async fn handle_disable_repair_mode(
        self: &Arc<Self>,
        auth: AuthProof,
        peer: &ClientPeerInfo,
    ) -> IpcResponse {
        let mut st = self.state.lock().await;
        if let Err(resp) = verify_auth_proof(&mut st, &auth, peer) {
            return resp;
        }
        let now = Utc::now();
        if st.repair_mode_active {
            let started_at = st.repair_mode_started_at.unwrap_or(now);
            let blocked_attempts = std::mem::take(&mut st.repair_mode_blocked_attempts);
            st.repair_mode_last_logged.clear();
            let blocked_count = blocked_attempts.len();
            st.repair_mode_last_report = Some(RepairSessionReport {
                preset: st.repair_mode_config.preset,
                started_at,
                ended_at: now,
                blocked_attempts,
            });
            st.repair_mode_active = false;
            st.repair_mode_started_at = None;
            if let Ok(mut settings) = st.vault.get_settings() {
                settings.repair_mode_active = false;
                settings.repair_mode_started_at = None;
                let _ = st.vault.update_settings(&settings);
            }
            let _ = st.record_and_broadcast_audit(
                AuditEventKind::PolicyUpdated,
                "repair_mode",
                AuditOutcome::Success,
                serde_json::json!({
                    "action": "disabled",
                    "blocked_attempts": blocked_count,
                }),
            );
        }
        let status = st.build_repair_mode_status();
        st.broadcast_event(IpcEvent::RepairModeChanged(status.clone()));
        st.broadcast_status_changed();
        IpcResponse::RepairModeStatus(status)
    }

    /// Immediately suspend & hide any currently running (including System Tray) instances of
    /// `app_id` when a user adds/enables a lock rule, preventing continued use before unlocking.
    async fn park_running_instances_for_app(self: &Arc<Self>, app_id: &str) {
        let running = self.proc_ctrl.list_running_processes().unwrap_or_default();
        let current_pid = std::process::id();

        let (app, dev_mode, service_exe_dir) = {
            let st = self.state.lock().await;
            if !st.is_protection_active() || st.sessions.is_unlocked(app_id, Utc::now()) {
                return;
            }
            let Ok(apps) = st.vault.list_locked_apps() else {
                return;
            };
            let Ok(groups) = st.vault.list_groups() else {
                return;
            };
            let Ok(active_profile) = st.vault.get_active_profile() else {
                return;
            };
            let Some(app) = apps.into_iter().find(|a| a.id == app_id) else {
                return;
            };
            let group = app
                .group_id
                .as_deref()
                .and_then(|gid| groups.iter().find(|g| g.id == gid));
            if !PolicyEvaluator::is_app_active(&app, group, active_profile.as_ref()) {
                return;
            }
            (app, st.dev_mode, st.service_exe_dir.clone())
        };

        let target_file_size = app
            .exe_path
            .as_deref()
            .and_then(|p| std::fs::metadata(p).ok())
            .map(|m| m.len());

        let mut matched_pids = Vec::new();
        for proc in running {
            if is_excluded_process_with_path(
                proc.pid,
                &proc.name,
                proc.exe_path.as_deref(),
                service_exe_dir.as_deref(),
                dev_mode,
                current_pid,
            ) {
                continue;
            }
            let direct = PolicyEvaluator::matches_process(
                &app,
                &proc.name,
                proc.exe_path.as_deref(),
                proc.package_family_name.as_deref(),
            );
            let matched = if direct {
                true
            } else if app.kind == winlock_core::AppKind::Win32
                && (app.sha256.is_some() || app.pe_original_filename.is_some())
            {
                if let Some(path) = proc.exe_path.as_deref() {
                    let lower_path = path.to_ascii_lowercase();
                    if lower_path.starts_with(r"c:\windows\") {
                        false
                    } else {
                        // Fast metadata-only check first; only compute SHA-256 when byte length matches
                        // the locked executable (prevents hashing hundreds of MBs of unrelated processes).
                        let size_matches = target_file_size.is_some()
                            && std::fs::metadata(path).ok().map(|m| m.len()) == target_file_size;
                        let pe = if size_matches {
                            inspect_pe_identity(path)
                        } else if app.pe_original_filename.is_some() {
                            inspect_pe_version_only(path)
                        } else {
                            Default::default()
                        };
                        PolicyEvaluator::matches_process_with_identity(
                            &app,
                            &proc.name,
                            Some(path),
                            proc.package_family_name.as_deref(),
                            pe.sha256.as_deref(),
                            pe.original_filename.as_deref(),
                        )
                    }
                } else {
                    false
                }
            } else {
                false
            };

            if matched {
                matched_pids.push(proc.pid);
            }
        }

        if matched_pids.is_empty() {
            return;
        }

        let mut newly_suspended = Vec::new();
        let mut newly_hidden = Vec::new();
        for pid in matched_pids {
            let already_suspended = {
                let st = self.state.lock().await;
                st.suspended_pids.contains(&pid)
            };
            if already_suspended {
                continue;
            }
            let hidden = self.proc_ctrl.hide_windows(pid);
            if self.proc_ctrl.suspend(pid).is_ok() {
                newly_suspended.push(pid);
                for h in hidden {
                    if !newly_hidden.contains(&h) {
                        newly_hidden.push(h);
                    }
                }
            } else if !hidden.is_empty() {
                self.proc_ctrl.restore_windows(&hidden);
            }
        }

        if newly_suspended.is_empty() {
            return;
        }

        let mut st = self.state.lock().await;
        for &pid in &newly_suspended {
            st.suspended_pids.insert(pid);
            st.track_app_pid(&app.id, pid);
        }
        let entry = st
            .parked_locked_apps
            .entry(app.id.clone())
            .or_insert_with(|| (Vec::new(), Vec::new()));
        for &pid in &newly_suspended {
            if !entry.0.contains(&pid) {
                entry.0.push(pid);
            }
        }
        for &h in &newly_hidden {
            if !entry.1.contains(&h) {
                entry.1.push(h);
            }
        }
        let _ = st.record_and_broadcast_audit(
            AuditEventKind::AppLocked,
            &app.exe_name,
            AuditOutcome::Info,
            serde_json::json!({
                "app_id": app.id,
                "pids": newly_suspended,
                "reason": "locked_while_running",
            }),
        );
        st.broadcast_status_changed();
    }

    /// Resume & restore any parked PIDs/windows and active challenges for `app_id` (on disable/removal).
    async fn unpark_app_instances(self: &Arc<Self>, app_id: &str) {
        let (parked, pending_ch) = {
            let mut st = self.state.lock().await;
            let parked = st.parked_locked_apps.remove(app_id);
            let pending_ch = st
                .app_to_challenge
                .remove(app_id)
                .and_then(|cid| st.pending_challenges.remove(&cid));
            if let Some((ref pids, _)) = parked {
                for &pid in pids {
                    st.suspended_pids.remove(&pid);
                }
            }
            if let Some(ref ch) = pending_ch {
                for &pid in &ch.pids {
                    st.suspended_pids.remove(&pid);
                }
                st.broadcast_event(IpcEvent::LockDismissed {
                    challenge_id: ch.challenge_id.clone(),
                    reason: "rule_disabled".into(),
                });
                st.broadcast_status_changed();
            }
            (parked, pending_ch)
        };
        if let Some((pids, hwnds)) = parked {
            for pid in pids {
                let _ = self.proc_ctrl.resume(pid);
            }
            self.proc_ctrl.restore_windows(&hwnds);
        }
        if let Some(ch) = pending_ch {
            for pid in ch.pids {
                let _ = self.proc_ctrl.resume(pid);
            }
            self.proc_ctrl.restore_windows(&ch.hidden_hwnds);
        }
    }

    /// Resume & restore all parked PIDs/windows and dismiss active challenges (when protection is paused).
    async fn unpark_all_instances(self: &Arc<Self>) {
        let (all_parked, all_pending, prev_toast) = {
            let mut st = self.state.lock().await;
            let parked: Vec<(Vec<u32>, Vec<isize>)> =
                st.parked_locked_apps.drain().map(|(_, v)| v).collect();
            st.app_to_challenge.clear();
            let pending: Vec<PendingChallenge> =
                st.pending_challenges.drain().map(|(_, v)| v).collect();
            for ch in &pending {
                st.broadcast_event(IpcEvent::LockDismissed {
                    challenge_id: ch.challenge_id.clone(),
                    reason: "protection_paused".into(),
                });
            }
            st.suspended_pids.clear();
            let toast = if st.stream_guard_notifications_suppressed {
                st.stream_guard_notifications_suppressed = false;
                st.stream_guard_prev_toast_value.take()
            } else {
                None
            };
            (parked, pending, toast)
        };
        for (pids, hwnds) in all_parked {
            for pid in pids {
                let _ = self.proc_ctrl.resume(pid);
            }
            self.proc_ctrl.restore_windows(&hwnds);
        }
        for ch in all_pending {
            for pid in ch.pids {
                let _ = self.proc_ctrl.resume(pid);
            }
            self.proc_ctrl.restore_windows(&ch.hidden_hwnds);
        }
        if let Some(prev) = prev_toast {
            restore_windows_toasts(prev);
        }
    }

    /// Reconcile parked apps and pending challenges after profile switch, group edit, or backup import
    /// so apps no longer active are immediately resumed and restored.
    async fn reconcile_inactive_locked_apps(self: &Arc<Self>) {
        let inactive_ids: Vec<String> = {
            let st = self.state.lock().await;
            let Ok(apps) = st.vault.list_locked_apps() else {
                return;
            };
            let Ok(groups) = st.vault.list_groups() else {
                return;
            };
            let Ok(active_profile) = st.vault.get_active_profile() else {
                return;
            };
            let mut candidate_ids: Vec<String> = st.parked_locked_apps.keys().cloned().collect();
            for id in st.app_to_challenge.keys() {
                if !candidate_ids.contains(id) {
                    candidate_ids.push(id.clone());
                }
            }
            candidate_ids
                .into_iter()
                .filter(|app_id| {
                    let Some(app) = apps.iter().find(|a| a.id == *app_id) else {
                        return true;
                    };
                    let group = app
                        .group_id
                        .as_deref()
                        .and_then(|gid| groups.iter().find(|g| g.id == gid));
                    !PolicyEvaluator::is_app_active(app, group, active_profile.as_ref())
                })
                .collect()
        };
        for app_id in inactive_ids {
            self.unpark_app_instances(&app_id).await;
        }
    }

    /// Gracefully resume & restore all parked apps, pending challenges, and Windows Toast settings
    /// before service stop so stopping or upgrading WinLockService never strands user processes.
    pub async fn resume_all_on_shutdown(self: &Arc<Self>) {
        self.unpark_all_instances().await;
    }

    /// Actively suspend, hide windows, and emit `LockPrompt` (with orphan-safety) for any
    /// currently tracked running PIDs belonging to `app_ids` invalidated by auto-relock.
    async fn lock_tracked_pids_for_apps(self: &Arc<Self>, app_ids: &[String], trigger: &str) {
        let now = Utc::now();
        let mut orphan_cids = Vec::new();

        {
            let mut st = self.state.lock().await;
            if !st.is_protection_active() {
                return;
            }
            let Ok(apps) = st.vault.list_locked_apps() else {
                return;
            };
            let Ok(groups) = st.vault.list_groups() else {
                return;
            };
            let Ok(active_profile) = st.vault.get_active_profile() else {
                return;
            };
            let Ok(settings) = st.vault.get_settings() else {
                return;
            };

            let current_pid = std::process::id();
            let mut unique_ids = Vec::new();
            for id in app_ids {
                if !unique_ids.contains(id) {
                    unique_ids.push(id.clone());
                }
            }

            let mut created_any = false;
            for app_id in unique_ids {
                if st.app_to_challenge.contains_key(&app_id)
                    || st.sessions.is_unlocked(&app_id, now)
                {
                    continue;
                }
                let Some(app) = apps.iter().find(|a| a.id == app_id) else {
                    continue;
                };
                let group = app
                    .group_id
                    .as_deref()
                    .and_then(|gid| groups.iter().find(|g| g.id == gid));
                if !PolicyEvaluator::is_app_active(app, group, active_profile.as_ref()) {
                    continue;
                }
                let Some(tracked_pids) = st.app_to_pids.get(&app_id).cloned() else {
                    continue;
                };

                let mut suspended_pids = Vec::new();
                let mut hidden_hwnds = Vec::new();
                for pid in tracked_pids {
                    if is_excluded_process(pid, &app.exe_name, current_pid)
                        || st.suspended_pids.contains(&pid)
                    {
                        continue;
                    }
                    let hidden = self.proc_ctrl.hide_windows(pid);
                    if self.proc_ctrl.suspend(pid).is_ok() {
                        st.suspended_pids.insert(pid);
                        suspended_pids.push(pid);
                        for h in hidden {
                            if !hidden_hwnds.contains(&h) {
                                hidden_hwnds.push(h);
                            }
                        }
                    } else {
                        if !hidden.is_empty() {
                            self.proc_ctrl.restore_windows(&hidden);
                        }
                        st.untrack_stopped_pid(pid);
                    }
                }

                if suspended_pids.is_empty() {
                    continue;
                }

                let policy =
                    PolicyEvaluator::resolve_effective_policy(app, group, &settings.global_policy);
                let challenge_id = uuid::Uuid::new_v4().to_string();
                let has_subscribers = !st.active_subscribers.is_empty();
                let challenge = PendingChallenge {
                    challenge_id: challenge_id.clone(),
                    app_id: app.id.clone(),
                    app_name: app.display_name.clone(),
                    exe_name: app.exe_name.clone(),
                    icon_data_uri: app.icon_data_uri.clone(),
                    pids: suspended_pids.clone(),
                    hidden_hwnds,
                    policy,
                    primary_verified: false,
                    created_at: now,
                    timeout_secs: settings.prompt_timeout_secs.max(10),
                    prompt_sent: has_subscribers,
                    is_already_running: true,
                };

                let prompt_payload = st.build_lock_prompt_payload(&challenge);
                st.app_to_challenge
                    .insert(app.id.clone(), challenge_id.clone());
                st.pending_challenges
                    .insert(challenge_id.clone(), challenge);

                let _ = st.record_and_broadcast_audit(
                    AuditEventKind::AppLocked,
                    &app.exe_name,
                    AuditOutcome::Info,
                    serde_json::json!({
                        "app_id": app.id,
                        "pids": suspended_pids,
                        "challenge_id": challenge_id,
                        "trigger": trigger,
                    }),
                );

                if has_subscribers {
                    if let Ok(payload) = prompt_payload {
                        st.broadcast_event(IpcEvent::LockPrompt(payload));
                    }
                } else {
                    orphan_cids.push(challenge_id);
                }
                created_any = true;
            }

            if created_any {
                st.broadcast_status_changed();
            }
        }

        for cid in orphan_cids {
            let engine = Arc::clone(self);
            tokio::spawn(async move {
                engine.wait_or_terminate_orphan_challenge(cid).await;
            });
        }
    }

    /// Dispatch any non-streaming [`IpcRequest`] and return its typed [`IpcResponse`].
    pub async fn dispatch_request(
        self: &Arc<Self>,
        request: IpcRequest,
        peer: &ClientPeerInfo,
    ) -> IpcResponse {
        match request {
            IpcRequest::Ping => {
                let st = self.state.lock().await;
                IpcResponse::Pong {
                    version: env!("CARGO_PKG_VERSION").to_string(),
                    dev_mode: st.dev_mode,
                }
            }
            IpcRequest::GetStatus => {
                let st = self.state.lock().await;
                match st.build_status() {
                    Ok(status) => IpcResponse::Status(status),
                    Err(err) => core_err_to_ipc(err),
                }
            }
            IpcRequest::InitializeVault {
                master_password,
                pin,
                pattern,
                language,
                theme,
            } => {
                self.handle_initialize_vault(master_password, pin, pattern, language, theme)
                    .await
            }
            IpcRequest::VerifyAuth {
                credential,
                totp_code,
            } => self.handle_verify_auth(credential, totp_code, peer).await,
            IpcRequest::SubmitUnlock {
                challenge_id,
                credential,
                totp_code,
            } => {
                self.handle_submit_unlock(challenge_id, credential, totp_code, peer)
                    .await
            }
            IpcRequest::CancelUnlock { challenge_id } => {
                self.handle_cancel_unlock(challenge_id).await
            }
            IpcRequest::ResetCredentialsWithRecoveryKey {
                recovery_key,
                new_master_password,
                clear_pin,
                clear_pattern,
            } => {
                let mut st = self.state.lock().await;
                if let Err(err) = st.ensure_vault_ready() {
                    return core_err_to_ipc(err);
                }
                let argon2_params = st.argon2_params;
                match st.vault.reset_credentials_with_recovery_key(
                    &recovery_key,
                    &new_master_password,
                    clear_pin,
                    clear_pattern,
                    argon2_params,
                ) {
                    Ok(()) => {
                        // SEC-05: revoke all prior admin tokens after credential reset.
                        st.admin_tokens.clear();
                        if let Ok((entries, _)) = st.vault.query_audit_logs(&AuditQuery {
                            limit: 1,
                            offset: 0,
                            event_kind: Some(AuditEventKind::RecoveryKeyUsed),
                            search: None,
                        }) {
                            if let Some(entry) = entries.into_iter().next() {
                                st.broadcast_event(IpcEvent::AuditRecorded(entry));
                            }
                        }
                        st.broadcast_status_changed();
                        IpcResponse::Ok
                    }
                    Err(CoreError::LockedOut { remaining_secs }) => {
                        let _ = st.record_and_broadcast_audit(
                            AuditEventKind::BruteForceLockout,
                            "recovery_key",
                            AuditOutcome::Denied,
                            serde_json::json!({
                                "operation": "reset_credentials_with_recovery_key",
                                "remaining_secs": remaining_secs,
                            }),
                        );
                        st.broadcast_status_changed();
                        core_err_to_ipc(CoreError::LockedOut { remaining_secs })
                    }
                    Err(err) => {
                        let _ = st.record_and_broadcast_audit(
                            AuditEventKind::UnlockFailed,
                            "recovery_key",
                            AuditOutcome::Failure,
                            serde_json::json!({
                                "operation": "reset_credentials_with_recovery_key",
                                "error": err.to_string(),
                            }),
                        );
                        let rem = st.vault.brute_force().remaining_lockout_secs(Utc::now());
                        if rem > 0 {
                            let _ = st.record_and_broadcast_audit(
                                AuditEventKind::BruteForceLockout,
                                "recovery_key",
                                AuditOutcome::Denied,
                                serde_json::json!({
                                    "operation": "reset_credentials_with_recovery_key",
                                    "remaining_secs": rem,
                                }),
                            );
                            st.broadcast_status_changed();
                        }
                        core_err_to_ipc(err)
                    }
                }
            }
            IpcRequest::ListLockedApps => {
                let st = self.state.lock().await;
                if let Err(err) = st.ensure_vault_ready() {
                    return core_err_to_ipc(err);
                }
                match st.vault.list_locked_apps() {
                    Ok(apps) => IpcResponse::LockedApps(apps),
                    Err(err) => core_err_to_ipc(err),
                }
            }
            IpcRequest::UpsertLockedApp { auth, mut app } => {
                // Enrich Win32 app with SHA-256 + PE OriginalFilename anti-rename fingerprint off the async executor.
                if app.kind == winlock_core::AppKind::Win32
                    && (app.sha256.is_none() || app.pe_original_filename.is_none())
                {
                    if let Some(path) = app.exe_path.clone() {
                        let pe = tokio::task::spawn_blocking(move || inspect_pe_identity(&path))
                            .await
                            .unwrap_or_default();
                        if app.sha256.is_none() {
                            app.sha256 = pe.sha256;
                        }
                        if app.pe_original_filename.is_none() {
                            app.pe_original_filename = pe.original_filename;
                        }
                    }
                }
                let app_id = app.id.clone();
                let app_enabled = app.enabled;
                let upsert_res = {
                    let mut st = self.state.lock().await;
                    if let Err(resp) = verify_auth_proof(&mut st, &auth, peer) {
                        return resp;
                    }
                    let r = st.vault.upsert_locked_app(&app);
                    if r.is_ok() {
                        st.broadcast_status_changed();
                    }
                    r
                };
                match upsert_res {
                    Ok(()) => {
                        if app_enabled {
                            // Immediately suspend & hide any already-running / System-Tray instances
                            // of this app so it cannot continue to be used after locking!
                            self.park_running_instances_for_app(&app_id).await;
                        } else {
                            self.unpark_app_instances(&app_id).await;
                        }
                        IpcResponse::Ok
                    }
                    Err(err) => core_err_to_ipc(err),
                }
            }
            IpcRequest::RemoveLockedApp { auth, app_id } => {
                let remove_res = {
                    let mut st = self.state.lock().await;
                    if let Err(resp) = verify_auth_proof(&mut st, &auth, peer) {
                        return resp;
                    }
                    let r = st.vault.remove_locked_app(&app_id);
                    if r.is_ok() {
                        st.broadcast_status_changed();
                    }
                    r
                };
                match remove_res {
                    Ok(_) => {
                        self.unpark_app_instances(&app_id).await;
                        IpcResponse::Ok
                    }
                    Err(err) => core_err_to_ipc(err),
                }
            }
            IpcRequest::ListGroups => {
                let st = self.state.lock().await;
                if let Err(err) = st.ensure_vault_ready() {
                    return core_err_to_ipc(err);
                }
                match st.vault.list_groups() {
                    Ok(groups) => IpcResponse::Groups(groups),
                    Err(err) => core_err_to_ipc(err),
                }
            }
            IpcRequest::UpsertGroup { auth, group } => {
                let res = {
                    let mut st = self.state.lock().await;
                    if let Err(resp) = verify_auth_proof(&mut st, &auth, peer) {
                        return resp;
                    }
                    st.vault.upsert_group(&group)
                };
                match res {
                    Ok(()) => {
                        self.reconcile_inactive_locked_apps().await;
                        IpcResponse::Ok
                    }
                    Err(err) => core_err_to_ipc(err),
                }
            }
            IpcRequest::RemoveGroup { auth, group_id } => {
                let res = {
                    let mut st = self.state.lock().await;
                    if let Err(resp) = verify_auth_proof(&mut st, &auth, peer) {
                        return resp;
                    }
                    st.vault.remove_group(&group_id)
                };
                match res {
                    Ok(_) => {
                        self.reconcile_inactive_locked_apps().await;
                        IpcResponse::Ok
                    }
                    Err(err) => core_err_to_ipc(err),
                }
            }
            IpcRequest::ListProfiles => {
                let st = self.state.lock().await;
                if let Err(err) = st.ensure_vault_ready() {
                    return core_err_to_ipc(err);
                }
                match st.vault.list_profiles() {
                    Ok(profiles) => IpcResponse::Profiles(profiles),
                    Err(err) => core_err_to_ipc(err),
                }
            }
            IpcRequest::SetActiveProfile { auth, profile_id } => {
                let res = {
                    let mut st = self.state.lock().await;
                    if let Err(resp) = verify_auth_proof(&mut st, &auth, peer) {
                        return resp;
                    }
                    let r = st.vault.set_active_profile(&profile_id);
                    if r.is_ok() {
                        st.broadcast_status_changed();
                    }
                    r
                };
                match res {
                    Ok(()) => {
                        self.reconcile_inactive_locked_apps().await;
                        IpcResponse::Ok
                    }
                    Err(err) => core_err_to_ipc(err),
                }
            }
            IpcRequest::UpsertProfile { auth, profile } => {
                let res = {
                    let mut st = self.state.lock().await;
                    if let Err(resp) = verify_auth_proof(&mut st, &auth, peer) {
                        return resp;
                    }
                    let r = st.vault.upsert_profile(&profile);
                    if r.is_ok() {
                        st.broadcast_status_changed();
                    }
                    r
                };
                match res {
                    Ok(()) => {
                        self.reconcile_inactive_locked_apps().await;
                        IpcResponse::Ok
                    }
                    Err(err) => core_err_to_ipc(err),
                }
            }
            IpcRequest::RemoveProfile { auth, profile_id } => {
                let res = {
                    let mut st = self.state.lock().await;
                    if let Err(resp) = verify_auth_proof(&mut st, &auth, peer) {
                        return resp;
                    }
                    let r = st.vault.remove_profile(&profile_id);
                    if r.is_ok() {
                        st.broadcast_status_changed();
                    }
                    r
                };
                match res {
                    Ok(_) => {
                        self.reconcile_inactive_locked_apps().await;
                        IpcResponse::Ok
                    }
                    Err(err) => core_err_to_ipc(err),
                }
            }
            IpcRequest::GetSecurityConfig => {
                let st = self.state.lock().await;
                if let Err(err) = st.ensure_vault_ready() {
                    return core_err_to_ipc(err);
                }
                match st.vault.get_security_config() {
                    Ok(cfg) => IpcResponse::SecurityConfig(cfg),
                    Err(err) => core_err_to_ipc(err),
                }
            }
            IpcRequest::UpdateAuthMethod { auth, credential } => {
                let mut st = self.state.lock().await;
                if let Err(resp) = verify_auth_proof(&mut st, &auth, peer) {
                    return resp;
                }
                let argon2_params = st.argon2_params;
                match st.vault.update_credential(&credential, argon2_params) {
                    Ok(()) => {
                        // SEC-05: invalidate prior admin tokens on credential update.
                        st.admin_tokens.clear();
                        IpcResponse::Ok
                    }
                    Err(err) => core_err_to_ipc(err),
                }
            }
            IpcRequest::BeginTotpSetup {
                auth,
                account_label,
            } => {
                let mut st = self.state.lock().await;
                if let Err(resp) = verify_auth_proof(&mut st, &auth, peer) {
                    return resp;
                }
                match generate_totp_secret(&account_label) {
                    Ok(enroll) => IpcResponse::TotpEnrollment {
                        secret_base32: enroll.secret_base32,
                        otpauth_uri: enroll.otpauth_uri,
                        qr_svg: enroll.qr_svg,
                    },
                    Err(err) => core_err_to_ipc(err),
                }
            }
            IpcRequest::ConfirmTotpSetup {
                auth,
                secret_base32,
                code,
            } => {
                let mut st = self.state.lock().await;
                if let Err(resp) = verify_auth_proof(&mut st, &auth, peer) {
                    return resp;
                }
                let unix_secs = u64::try_from(Utc::now().timestamp().max(0)).unwrap_or(0);
                match verify_totp_code(&secret_base32, &code, unix_secs, 1) {
                    Ok(true) => {
                        let cfg = TotpConfig {
                            secret_base32,
                            ..TotpConfig::default()
                        };
                        match st.vault.enable_totp(&cfg) {
                            Ok(()) => {
                                // Automatically enable global 2FA requirement so TOTP immediately
                                // protects app unlocks as soon as the user completes enrollment.
                                if let Ok(mut settings) = st.vault.get_settings() {
                                    if !settings.global_policy.require_totp_2fa {
                                        settings.global_policy.require_totp_2fa = true;
                                        let _ = st.vault.update_settings(&settings);
                                    }
                                }
                                st.admin_tokens.clear();
                                IpcResponse::Ok
                            }
                            Err(err) => core_err_to_ipc(err),
                        }
                    }
                    Ok(false) => IpcResponse::Error {
                        code: "invalid_totp".into(),
                        message: "TOTP confirmation code did not match".into(),
                    },
                    Err(err) => core_err_to_ipc(err),
                }
            }
            IpcRequest::DisableAuthMethod { auth, method } => {
                let mut st = self.state.lock().await;
                if let Err(resp) = verify_auth_proof(&mut st, &auth, peer) {
                    return resp;
                }
                match st.vault.disable_auth_method(method) {
                    Ok(()) => {
                        if method == AuthMethod::Totp {
                            if let Ok(mut settings) = st.vault.get_settings() {
                                if settings.global_policy.require_totp_2fa {
                                    settings.global_policy.require_totp_2fa = false;
                                    let _ = st.vault.update_settings(&settings);
                                }
                            }
                        }
                        // SEC-05: invalidate prior admin tokens on auth method change.
                        st.admin_tokens.clear();
                        IpcResponse::Ok
                    }
                    Err(err) => core_err_to_ipc(err),
                }
            }
            IpcRequest::RegenerateRecoveryKeys { auth } => {
                let mut st = self.state.lock().await;
                if let Err(resp) = verify_auth_proof(&mut st, &auth, peer) {
                    return resp;
                }
                let argon2_params = st.argon2_params;
                match st.vault.regenerate_recovery_keys(argon2_params) {
                    Ok(keys) => IpcResponse::RecoveryKeys(keys),
                    Err(err) => core_err_to_ipc(err),
                }
            }
            IpcRequest::GetSettings => {
                let st = self.state.lock().await;
                if let Err(err) = st.ensure_vault_ready() {
                    return core_err_to_ipc(err);
                }
                match st.vault.get_settings() {
                    Ok(settings) => IpcResponse::Settings(settings),
                    Err(err) => core_err_to_ipc(err),
                }
            }
            IpcRequest::UpdateSettings { auth, settings } => {
                let prev_toast_to_restore = {
                    let mut st = self.state.lock().await;
                    if let Err(resp) = verify_auth_proof(&mut st, &auth, peer) {
                        return resp;
                    }
                    match st.vault.update_settings(&settings) {
                        Ok(()) => {
                            if !settings.stream_guard.suppress_notifications
                                && st.stream_guard_notifications_suppressed
                            {
                                st.stream_guard_notifications_suppressed = false;
                                st.stream_guard_prev_toast_value.take()
                            } else {
                                None
                            }
                        }
                        Err(err) => return core_err_to_ipc(err),
                    }
                };
                if let Some(prev) = prev_toast_to_restore {
                    restore_windows_toasts(prev);
                }
                IpcResponse::Ok
            }
            IpcRequest::LockAllNow => self.handle_lock_all_now().await,
            IpcRequest::PauseProtection {
                auth,
                duration_secs,
            } => {
                {
                    let mut st = self.state.lock().await;
                    if let Err(resp) = verify_auth_proof(&mut st, &auth, peer) {
                        return resp;
                    }
                    let now = Utc::now();
                    st.protection_paused = true;
                    st.paused_until = duration_secs.map(|secs| {
                        let clamped = i64::try_from(secs.max(1)).unwrap_or(3600);
                        now + chrono::Duration::seconds(clamped)
                    });
                    let _ = st.record_and_broadcast_audit(
                        AuditEventKind::ProtectionPaused,
                        "protection",
                        AuditOutcome::Info,
                        serde_json::json!({ "duration_secs": duration_secs }),
                    );
                    st.broadcast_status_changed();
                }
                self.unpark_all_instances().await;
                IpcResponse::Ok
            }
            IpcRequest::ResumeProtection { auth } => {
                let mut st = self.state.lock().await;
                if let Err(resp) = verify_auth_proof(&mut st, &auth, peer) {
                    return resp;
                }
                st.protection_paused = false;
                st.paused_until = None;
                let _ = st.record_and_broadcast_audit(
                    AuditEventKind::ProtectionResumed,
                    "protection",
                    AuditOutcome::Info,
                    serde_json::json!({ "reason": "manual" }),
                );
                st.broadcast_status_changed();
                IpcResponse::Ok
            }
            IpcRequest::QueryAuditLogs {
                limit,
                offset,
                event_kind,
                search,
            } => {
                let st = self.state.lock().await;
                if let Err(err) = st.ensure_vault_ready() {
                    return core_err_to_ipc(err);
                }
                match st.vault.query_audit_logs(&AuditQuery {
                    limit,
                    offset,
                    event_kind,
                    search,
                }) {
                    Ok((entries, total)) => IpcResponse::AuditLogs { entries, total },
                    Err(err) => core_err_to_ipc(err),
                }
            }
            IpcRequest::VerifyAuditChain => {
                let st = self.state.lock().await;
                if let Err(err) = st.ensure_vault_ready() {
                    return core_err_to_ipc(err);
                }
                match st.vault.verify_audit_chain() {
                    Ok(checked_count) => IpcResponse::AuditChainStatus {
                        valid: true,
                        checked_count,
                        error: None,
                    },
                    Err(CoreError::AuditTampered { seq, reason }) => {
                        IpcResponse::AuditChainStatus {
                            valid: false,
                            checked_count: 0,
                            error: Some(format!("seq {seq}: {reason}")),
                        }
                    }
                    Err(err) => core_err_to_ipc(err),
                }
            }
            IpcRequest::ExportEncryptedBackup { auth, passphrase } => {
                // SEC-06: require minimum 8-character passphrase for offline WLBK1 backup.
                if passphrase.chars().count() < 8 {
                    return IpcResponse::Error {
                        code: "weak_passphrase".into(),
                        message: "Backup passphrase must be at least 8 characters long".into(),
                    };
                }
                let mut st = self.state.lock().await;
                if let Err(resp) = verify_auth_proof(&mut st, &auth, peer) {
                    return resp;
                }
                let params = st.argon2_params;
                match st
                    .vault
                    .export_encrypted_backup_with_params(&passphrase, params)
                {
                    Ok(bytes) => {
                        let backup_bytes_b64 =
                            base64::engine::general_purpose::STANDARD.encode(&bytes);
                        let _ = st.record_and_broadcast_audit(
                            AuditEventKind::BackupExported,
                            "vault",
                            AuditOutcome::Success,
                            serde_json::json!({ "bytes": bytes.len() }),
                        );
                        IpcResponse::BackupData { backup_bytes_b64 }
                    }
                    Err(err) => core_err_to_ipc(err),
                }
            }
            IpcRequest::ImportEncryptedBackup {
                auth,
                backup_bytes_b64,
                passphrase,
            } => {
                let mut st = self.state.lock().await;
                if let Err(resp) = verify_auth_proof(&mut st, &auth, peer) {
                    return resp;
                }
                let bytes =
                    match base64::engine::general_purpose::STANDARD.decode(&backup_bytes_b64) {
                        Ok(b) => b,
                        Err(err) => {
                            return IpcResponse::Error {
                                code: "invalid_backup".into(),
                                message: format!("invalid base64 backup payload: {err}"),
                            };
                        }
                    };
                match st.vault.import_encrypted_backup(&bytes, &passphrase) {
                    Ok(()) => {
                        st.admin_tokens.clear();
                        st.sessions.apply_trigger(RelockTrigger::LockAllNow);
                        st.broadcast_status_changed();
                        IpcResponse::Ok
                    }
                    Err(err) => core_err_to_ipc(err),
                }
            }
            IpcRequest::GetStreamGuardStatus => {
                let st = self.state.lock().await;
                match st.build_stream_guard_status() {
                    Ok(status) => IpcResponse::StreamGuardStatus(status),
                    Err(err) => core_err_to_ipc(err),
                }
            }
            IpcRequest::SetStreamGuardManual { auth, armed } => {
                self.handle_set_stream_guard_manual(auth, armed, peer).await
            }
            IpcRequest::TriggerPanicVeil => self.handle_trigger_panic_veil().await,
            IpcRequest::GetRepairModeStatus => {
                let st = self.state.lock().await;
                IpcResponse::RepairModeStatus(st.build_repair_mode_status())
            }
            IpcRequest::EnableRepairMode { auth, config } => {
                self.handle_enable_repair_mode(auth, config, peer).await
            }
            IpcRequest::DisableRepairMode { auth } => {
                self.handle_disable_repair_mode(auth, peer).await
            }
            IpcRequest::SubscribeEvents => IpcResponse::Error {
                code: "protocol_error".into(),
                message: "SubscribeEvents must be issued as the initial stream handshake".into(),
            },
        }
    }

    async fn handle_initialize_vault(
        &self,
        master_password: String,
        pin: Option<String>,
        pattern: Option<(winlock_core::PatternGridSize, Vec<u8>)>,
        language: String,
        theme: String,
    ) -> IpcResponse {
        let mut st = self.state.lock().await;
        match st.vault.is_initialized() {
            Ok(true) => {
                return IpcResponse::Error {
                    code: "already_initialized".into(),
                    message: "vault is already initialized".into(),
                };
            }
            Ok(false) => {}
            Err(err) => return core_err_to_ipc(err),
        }

        let master_key = MasterKey::generate();
        let win_scope = to_win_dpapi_scope(st.dpapi_scope);
        let wrapped_master_key =
            match protect_bytes(master_key.as_bytes(), VAULT_DPAPI_ENTROPY, win_scope) {
                Ok(blob) => blob,
                Err(err) => {
                    return IpcResponse::Error {
                        code: "dpapi_error".into(),
                        message: format!("failed to DPAPI-wrap master key: {err}"),
                    };
                }
            };

        let dpapi_scope = st.dpapi_scope;
        let argon2_params = st.argon2_params;
        let pattern_ref = pattern.as_ref().map(|(g, n)| (*g, n.as_slice()));

        match st.vault.initialize(InitializeParams {
            master_password: &master_password,
            pin: pin.as_deref(),
            pattern: pattern_ref,
            language: &language,
            theme: &theme,
            dpapi_scope,
            master_key,
            wrapped_master_key,
            argon2_params,
        }) {
            Ok(recovery_keys) => {
                let admin_token = st.issue_admin_token(Utc::now());
                st.broadcast_status_changed();
                IpcResponse::VaultInitialized {
                    recovery_keys,
                    admin_token,
                }
            }
            Err(err) => core_err_to_ipc(err),
        }
    }

    async fn handle_verify_auth(
        &self,
        credential: CredentialInput,
        totp_code: Option<String>,
        peer: &ClientPeerInfo,
    ) -> IpcResponse {
        let mut st = self.state.lock().await;
        if let Err(err) = st.ensure_vault_ready() {
            return core_err_to_ipc(err);
        }

        match verify_credential_and_optional_totp(&mut st, &credential, totp_code.as_deref(), peer)
        {
            Ok(AuthVerifyOutcome::Verified) => {
                let token = st.issue_admin_token(Utc::now());
                IpcResponse::AuthResult(AuthResult {
                    verified: true,
                    admin_token: Some(token),
                    locked_out_secs: None,
                    remaining_attempts: None,
                })
            }
            Ok(AuthVerifyOutcome::TotpRequired) => IpcResponse::Error {
                code: "totp_required".into(),
                message: "totp_required: TOTP verification code is required".into(),
            },
            Ok(AuthVerifyOutcome::WrongCredential) => {
                let now = Utc::now();
                let rem = st.vault.brute_force().remaining_lockout_secs(now);
                let attempts = st.vault.brute_force().remaining_attempts_before_lockout();
                // SEC-06: audit-log failed admin/app-gate verification attempts.
                let _ = st.record_and_broadcast_audit(
                    AuditEventKind::UnlockFailed,
                    "admin_auth",
                    AuditOutcome::Failure,
                    serde_json::json!({
                        "method": credential.method().as_str(),
                        "remaining_attempts": attempts,
                    }),
                );
                if rem > 0 {
                    let _ = st.record_and_broadcast_audit(
                        AuditEventKind::BruteForceLockout,
                        "auth",
                        AuditOutcome::Denied,
                        serde_json::json!({ "remaining_secs": rem }),
                    );
                    st.broadcast_status_changed();
                }
                IpcResponse::AuthResult(AuthResult {
                    verified: false,
                    admin_token: None,
                    locked_out_secs: (rem > 0).then_some(rem),
                    remaining_attempts: Some(attempts),
                })
            }
            Err(CoreError::LockedOut { remaining_secs }) => IpcResponse::AuthResult(AuthResult {
                verified: false,
                admin_token: None,
                locked_out_secs: Some(remaining_secs),
                remaining_attempts: Some(0),
            }),
            Err(err) => core_err_to_ipc(err),
        }
    }

    async fn handle_submit_unlock(
        &self,
        challenge_id: String,
        credential: CredentialInput,
        totp_code: Option<String>,
        peer: &ClientPeerInfo,
    ) -> IpcResponse {
        enum UnlockAction {
            ResumeAndGrant {
                challenge: PendingChallenge,
            },
            TerminateAndFail {
                challenge: PendingChallenge,
                locked_out_secs: Option<u64>,
            },
            ReturnOutcome(UnlockOutcome),
        }

        let action = {
            let mut st = self.state.lock().await;
            if let Err(err) = st.ensure_vault_ready() {
                return core_err_to_ipc(err);
            }

            let Some(challenge_snapshot) = st.pending_challenges.get(&challenge_id).cloned() else {
                return IpcResponse::UnlockOutcome(UnlockOutcome {
                    challenge_id,
                    granted: false,
                    terminated: false,
                    require_totp_step: false,
                    locked_out_secs: None,
                    error: Some("challenge not found or already resolved".into()),
                });
            };

            if let CredentialInput::WindowsHello { ui_session_nonce } = &credential {
                if !st.is_trusted_hello_peer(ui_session_nonce, peer) {
                    let _ = st.record_and_broadcast_audit(
                        AuditEventKind::UnlockFailed,
                        &challenge_snapshot.exe_name,
                        AuditOutcome::Denied,
                        serde_json::json!({
                            "reason": "untrusted_windows_hello_peer",
                            "app_id": challenge_snapshot.app_id,
                            "peer_pid": peer.pid,
                            "peer_exe": peer.exe_path,
                        }),
                    );
                    return IpcResponse::UnlockOutcome(UnlockOutcome {
                        challenge_id,
                        granted: false,
                        terminated: false,
                        require_totp_step: challenge_snapshot.primary_verified,
                        locked_out_secs: None,
                        error: Some("unauthorized Windows Hello peer".into()),
                    });
                }
            }

            let now = Utc::now();
            if let Err(CoreError::LockedOut { remaining_secs }) =
                st.vault.brute_force().check_allowed(now)
            {
                return IpcResponse::UnlockOutcome(UnlockOutcome {
                    challenge_id,
                    granted: false,
                    terminated: false,
                    require_totp_step: challenge_snapshot.primary_verified,
                    locked_out_secs: Some(remaining_secs),
                    error: Some(format!("brute-force lockout active for {remaining_secs}s")),
                });
            }

            let totp_configured = st.vault.get_totp_config().ok().flatten().is_some();
            let is_recovery = matches!(credential, CredentialInput::RecoveryKey { .. });
            let require_totp_2fa =
                challenge_snapshot.policy.require_totp_2fa && totp_configured && !is_recovery;

            let verify_res: CoreResult<Result<(), UnlockOutcome>> = if require_totp_2fa {
                if challenge_snapshot.primary_verified {
                    // Step 2: awaiting TOTP code.
                    let totp_input = match &credential {
                        CredentialInput::Totp { code } => Some(code.as_str()),
                        _ => totp_code.as_deref(),
                    };
                    if let Some(code) = totp_input.map(str::trim).filter(|s| !s.is_empty()) {
                        match st.vault.verify_credential(&CredentialInput::Totp {
                            code: code.to_string(),
                        }) {
                            Ok(true) => Ok(Ok(())),
                            Ok(false) => Ok(Err(UnlockOutcome {
                                challenge_id: challenge_id.clone(),
                                granted: false,
                                terminated: false,
                                require_totp_step: true,
                                locked_out_secs: None,
                                error: Some("invalid_totp_code".into()),
                            })),
                            Err(e) => Err(e),
                        }
                    } else {
                        return IpcResponse::UnlockOutcome(UnlockOutcome {
                            challenge_id,
                            granted: false,
                            terminated: false,
                            require_totp_step: true,
                            locked_out_secs: None,
                            error: Some("totp_required".into()),
                        });
                    }
                } else {
                    // Step 1: validate primary credential (must not be a standalone TOTP input).
                    if matches!(credential, CredentialInput::Totp { .. })
                        || !is_method_allowed_for_primary(
                            &challenge_snapshot.policy,
                            credential.method(),
                        )
                    {
                        return IpcResponse::UnlockOutcome(UnlockOutcome {
                            challenge_id,
                            granted: false,
                            terminated: false,
                            require_totp_step: false,
                            locked_out_secs: None,
                            error: Some("authentication method not allowed by policy".into()),
                        });
                    }

                    let supplied_totp = totp_code
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    if let Some(code) = supplied_totp {
                        if challenge_snapshot.policy.terminate_on_wrong_attempt {
                            match st
                                .vault
                                .verify_primary_and_totp(&credential, Some(code), true)
                            {
                                Ok(PrimaryTotpStatus::Verified) => Ok(Ok(())),
                                Ok(PrimaryTotpStatus::NeedsTotp) => Ok(Err(UnlockOutcome {
                                    challenge_id: challenge_id.clone(),
                                    granted: false,
                                    terminated: false,
                                    require_totp_step: true,
                                    locked_out_secs: None,
                                    error: Some("totp_required".into()),
                                })),
                                Ok(PrimaryTotpStatus::Failed) => Ok(Err(UnlockOutcome {
                                    challenge_id: challenge_id.clone(),
                                    granted: false,
                                    terminated: false,
                                    require_totp_step: false,
                                    locked_out_secs: None,
                                    error: Some("authentication failed".into()),
                                })),
                                Err(e) => Err(e),
                            }
                        } else {
                            // Non-terminating policy (MEDIUM #10): verify primary first without
                            // resetting BruteForceGuard, preserve primary_verified=true on match,
                            // then verify TOTP so Step-2 TOTP retries succeed without re-entering primary.
                            match st.vault.verify_credential_without_reset(&credential) {
                                Ok(false) => Ok(Err(UnlockOutcome {
                                    challenge_id: challenge_id.clone(),
                                    granted: false,
                                    terminated: false,
                                    require_totp_step: false,
                                    locked_out_secs: None,
                                    error: Some("authentication failed".into()),
                                })),
                                Ok(true) => {
                                    if let Some(ch) = st.pending_challenges.get_mut(&challenge_id) {
                                        ch.primary_verified = true;
                                    }
                                    match st.vault.verify_credential_without_reset(
                                        &CredentialInput::Totp {
                                            code: code.to_string(),
                                        },
                                    ) {
                                        Ok(true) => match st.vault.record_auth_success() {
                                            Ok(()) => Ok(Ok(())),
                                            Err(e) => Err(e),
                                        },
                                        Ok(false) => Ok(Err(UnlockOutcome {
                                            challenge_id: challenge_id.clone(),
                                            granted: false,
                                            terminated: false,
                                            require_totp_step: true,
                                            locked_out_secs: None,
                                            error: Some("invalid_totp_code".into()),
                                        })),
                                        Err(e) => Err(e),
                                    }
                                }
                                Err(e) => Err(e),
                            }
                        }
                    } else {
                        match st.vault.verify_primary_and_totp(&credential, None, true) {
                            Ok(PrimaryTotpStatus::Verified) => Ok(Ok(())),
                            Ok(PrimaryTotpStatus::NeedsTotp) => {
                                if let Some(ch) = st.pending_challenges.get_mut(&challenge_id) {
                                    ch.primary_verified = true;
                                }
                                return IpcResponse::UnlockOutcome(UnlockOutcome {
                                    challenge_id,
                                    granted: false,
                                    terminated: false,
                                    require_totp_step: true,
                                    locked_out_secs: None,
                                    error: None,
                                });
                            }
                            Ok(PrimaryTotpStatus::Failed) => Ok(Err(UnlockOutcome {
                                challenge_id: challenge_id.clone(),
                                granted: false,
                                terminated: false,
                                require_totp_step: false,
                                locked_out_secs: None,
                                error: Some("authentication failed".into()),
                            })),
                            Err(e) => Err(e),
                        }
                    }
                }
            } else {
                // Single-step unlock (no TOTP 2FA required, or RecoveryKey emergency bypass).
                if !is_method_allowed_for_single_step(
                    &challenge_snapshot.policy,
                    credential.method(),
                ) {
                    return IpcResponse::UnlockOutcome(UnlockOutcome {
                        challenge_id,
                        granted: false,
                        terminated: false,
                        require_totp_step: false,
                        locked_out_secs: None,
                        error: Some("authentication method not allowed by policy".into()),
                    });
                }

                if matches!(credential, CredentialInput::Totp { .. }) {
                    match st.vault.verify_credential(&credential) {
                        Ok(true) => Ok(Ok(())),
                        Ok(false) => Ok(Err(UnlockOutcome {
                            challenge_id: challenge_id.clone(),
                            granted: false,
                            terminated: false,
                            require_totp_step: false,
                            locked_out_secs: None,
                            error: Some("authentication failed".into()),
                        })),
                        Err(e) => Err(e),
                    }
                } else {
                    match st.vault.verify_primary_and_totp(&credential, None, false) {
                        Ok(PrimaryTotpStatus::Verified) => Ok(Ok(())),
                        Ok(PrimaryTotpStatus::Failed | PrimaryTotpStatus::NeedsTotp) => {
                            Ok(Err(UnlockOutcome {
                                challenge_id: challenge_id.clone(),
                                granted: false,
                                terminated: false,
                                require_totp_step: false,
                                locked_out_secs: None,
                                error: Some("authentication failed".into()),
                            }))
                        }
                        Err(e) => Err(e),
                    }
                }
            };

            match verify_res {
                Ok(Ok(())) => {
                    let mut removed = st
                        .pending_challenges
                        .remove(&challenge_id)
                        .unwrap_or(challenge_snapshot);
                    st.app_to_challenge.remove(&removed.app_id);
                    // Also resume & restore any already-running/tray instances parked when this app was locked.
                    if let Some((parked_pids, parked_hwnds)) =
                        st.parked_locked_apps.remove(&removed.app_id)
                    {
                        for pid in parked_pids {
                            if !removed.pids.contains(&pid) {
                                removed.pids.push(pid);
                            }
                        }
                        for hwnd in parked_hwnds {
                            if !removed.hidden_hwnds.contains(&hwnd) {
                                removed.hidden_hwnds.push(hwnd);
                            }
                        }
                    }
                    st.sessions.grant_unlock(
                        &removed.app_id,
                        &removed.exe_name,
                        removed.policy.clone(),
                        now,
                    );
                    for &pid in &removed.pids {
                        st.suspended_pids.remove(&pid);
                        st.track_app_pid(&removed.app_id, pid);
                    }
                    let _ = st.record_and_broadcast_audit(
                        AuditEventKind::AppUnlocked,
                        &removed.exe_name,
                        AuditOutcome::Success,
                        serde_json::json!({
                            "app_id": removed.app_id,
                            "pids": removed.pids,
                            "method": credential.method().as_str(),
                            "challenge_id": challenge_id,
                        }),
                    );
                    st.broadcast_event(IpcEvent::LockDismissed {
                        challenge_id: challenge_id.clone(),
                        reason: "unlocked".into(),
                    });
                    st.broadcast_status_changed();
                    UnlockAction::ResumeAndGrant { challenge: removed }
                }
                Ok(Err(mut outcome)) => {
                    let rem = st.vault.brute_force().remaining_lockout_secs(now);
                    let _ = st.record_and_broadcast_audit(
                        AuditEventKind::UnlockFailed,
                        &challenge_snapshot.exe_name,
                        AuditOutcome::Failure,
                        serde_json::json!({
                            "app_id": challenge_snapshot.app_id,
                            "method": credential.method().as_str(),
                            "challenge_id": challenge_id,
                        }),
                    );
                    if rem > 0 {
                        let _ = st.record_and_broadcast_audit(
                            AuditEventKind::BruteForceLockout,
                            &challenge_snapshot.exe_name,
                            AuditOutcome::Denied,
                            serde_json::json!({ "remaining_secs": rem }),
                        );
                        st.broadcast_status_changed();
                    }

                    if challenge_snapshot.policy.terminate_on_wrong_attempt
                        && !challenge_snapshot.is_already_running
                    {
                        let removed = st
                            .pending_challenges
                            .remove(&challenge_id)
                            .unwrap_or(challenge_snapshot);
                        st.app_to_challenge.remove(&removed.app_id);
                        for &pid in &removed.pids {
                            st.suspended_pids.remove(&pid);
                        }
                        UnlockAction::TerminateAndFail {
                            challenge: removed,
                            locked_out_secs: (rem > 0).then_some(rem),
                        }
                    } else {
                        outcome.locked_out_secs = (rem > 0).then_some(rem);
                        UnlockAction::ReturnOutcome(outcome)
                    }
                }
                Err(CoreError::LockedOut { remaining_secs }) => {
                    UnlockAction::ReturnOutcome(UnlockOutcome {
                        challenge_id,
                        granted: false,
                        terminated: false,
                        require_totp_step: challenge_snapshot.primary_verified,
                        locked_out_secs: Some(remaining_secs),
                        error: Some(format!("brute-force lockout active for {remaining_secs}s")),
                    })
                }
                Err(CoreError::NotFound(msg)) => UnlockAction::ReturnOutcome(UnlockOutcome {
                    challenge_id,
                    granted: false,
                    terminated: false,
                    require_totp_step: challenge_snapshot.primary_verified,
                    locked_out_secs: None,
                    error: Some(msg),
                }),
                Err(err) => return core_err_to_ipc(err),
            }
        };

        match action {
            UnlockAction::ResumeAndGrant { challenge } => {
                self.proc_ctrl.restore_windows(&challenge.hidden_hwnds);
                for &pid in &challenge.pids {
                    if let Err(err) = self.proc_ctrl.resume(pid) {
                        warn!(pid, error = %err, "resume_process failed after unlock");
                    }
                }
                IpcResponse::UnlockOutcome(UnlockOutcome {
                    challenge_id: challenge.challenge_id,
                    granted: true,
                    terminated: false,
                    require_totp_step: false,
                    locked_out_secs: None,
                    error: None,
                })
            }
            UnlockAction::TerminateAndFail {
                challenge,
                locked_out_secs,
            } => {
                for &pid in &challenge.pids {
                    let _ = self.proc_ctrl.terminate(pid, 1);
                }
                let mut st = self.state.lock().await;
                let _ = st.record_and_broadcast_audit(
                    AuditEventKind::ProcessTerminated,
                    &challenge.exe_name,
                    AuditOutcome::Info,
                    serde_json::json!({
                        "reason": "wrong_attempt",
                        "app_id": challenge.app_id,
                        "pids": challenge.pids,
                        "challenge_id": challenge.challenge_id,
                    }),
                );
                st.broadcast_event(IpcEvent::LockDismissed {
                    challenge_id: challenge.challenge_id.clone(),
                    reason: "wrong_attempt".into(),
                });
                st.broadcast_status_changed();
                IpcResponse::UnlockOutcome(UnlockOutcome {
                    challenge_id: challenge.challenge_id,
                    granted: false,
                    terminated: true,
                    require_totp_step: false,
                    locked_out_secs,
                    error: Some("authentication failed; process terminated".into()),
                })
            }
            UnlockAction::ReturnOutcome(outcome) => IpcResponse::UnlockOutcome(outcome),
        }
    }

    async fn handle_cancel_unlock(&self, challenge_id: String) -> IpcResponse {
        let removed = {
            let mut st = self.state.lock().await;
            let Some(ch) = st.pending_challenges.remove(&challenge_id) else {
                return IpcResponse::Ok;
            };
            st.app_to_challenge.remove(&ch.app_id);
            if ch.is_already_running {
                let entry = st
                    .parked_locked_apps
                    .entry(ch.app_id.clone())
                    .or_insert_with(|| (Vec::new(), Vec::new()));
                for &pid in &ch.pids {
                    if !entry.0.contains(&pid) {
                        entry.0.push(pid);
                    }
                }
                for &h in &ch.hidden_hwnds {
                    if !entry.1.contains(&h) {
                        entry.1.push(h);
                    }
                }
                st.broadcast_event(IpcEvent::LockDismissed {
                    challenge_id: ch.challenge_id,
                    reason: "canceled".into(),
                });
                st.broadcast_status_changed();
                return IpcResponse::Ok;
            }
            for &pid in &ch.pids {
                st.suspended_pids.remove(&pid);
            }
            ch
        };

        for &pid in &removed.pids {
            let _ = self.proc_ctrl.terminate(pid, 1);
        }

        let mut st = self.state.lock().await;
        let _ = st.record_and_broadcast_audit(
            AuditEventKind::LockCanceled,
            &removed.exe_name,
            AuditOutcome::Info,
            serde_json::json!({
                "app_id": removed.app_id,
                "pids": removed.pids,
                "challenge_id": removed.challenge_id,
            }),
        );
        let _ = st.record_and_broadcast_audit(
            AuditEventKind::ProcessTerminated,
            &removed.exe_name,
            AuditOutcome::Info,
            serde_json::json!({
                "reason": "canceled",
                "app_id": removed.app_id,
                "pids": removed.pids,
                "challenge_id": removed.challenge_id,
            }),
        );
        st.broadcast_event(IpcEvent::LockDismissed {
            challenge_id: removed.challenge_id,
            reason: "canceled".into(),
        });
        st.broadcast_status_changed();
        IpcResponse::Ok
    }

    async fn handle_lock_all_now(self: &Arc<Self>) -> IpcResponse {
        {
            let mut st = self.state.lock().await;
            if let Err(err) = st.ensure_vault_ready() {
                return core_err_to_ipc(err);
            }
            // SEC-05: revoke all cached admin tokens on LockAllNow.
            st.admin_tokens.clear();
            st.sessions.apply_trigger(RelockTrigger::LockAllNow);
        }

        let proc_ctrl = Arc::clone(&self.proc_ctrl);
        let running =
            match tokio::task::spawn_blocking(move || proc_ctrl.list_running_processes()).await {
                Ok(Ok(procs)) => procs,
                Ok(Err(err)) => {
                    return IpcResponse::Error {
                        code: "process_enum_failed".into(),
                        message: err.to_string(),
                    };
                }
                Err(err) => {
                    return IpcResponse::Error {
                        code: "internal_error".into(),
                        message: format!("process enumeration task failed: {err}"),
                    };
                }
            };

        let current_pid = std::process::id();
        let mut st = self.state.lock().await;
        if let Err(err) = st.ensure_vault_ready() {
            return core_err_to_ipc(err);
        }
        let Ok(apps) = st.vault.list_locked_apps() else {
            return IpcResponse::Error {
                code: "internal_error".into(),
                message: "failed to read locked apps".into(),
            };
        };
        let Ok(groups) = st.vault.list_groups() else {
            return IpcResponse::Error {
                code: "internal_error".into(),
                message: "failed to read groups".into(),
            };
        };
        let Ok(active_profile) = st.vault.get_active_profile() else {
            return IpcResponse::Error {
                code: "internal_error".into(),
                message: "failed to read active profile".into(),
            };
        };
        let Ok(settings) = st.vault.get_settings() else {
            return IpcResponse::Error {
                code: "internal_error".into(),
                message: "failed to read settings".into(),
            };
        };

        let mut newly_created_cids = Vec::new();
        let now = Utc::now();

        for proc_info in running {
            let exe_lower = if proc_info.name.trim().is_empty() {
                proc_info
                    .exe_path
                    .as_deref()
                    .map(exe_name_from_path)
                    .unwrap_or_default()
            } else {
                proc_info.name.trim().to_ascii_lowercase()
            };

            if is_excluded_process_with_path(
                proc_info.pid,
                &exe_lower,
                proc_info.exe_path.as_deref(),
                st.service_exe_dir.as_deref(),
                st.dev_mode,
                current_pid,
            ) {
                continue;
            }

            let matched = apps.iter().find_map(|app| {
                let group = app
                    .group_id
                    .as_deref()
                    .and_then(|gid| groups.iter().find(|g| g.id == gid));
                if !PolicyEvaluator::is_app_active(app, group, active_profile.as_ref()) {
                    return None;
                }
                if PolicyEvaluator::matches_process(
                    app,
                    &exe_lower,
                    proc_info.exe_path.as_deref(),
                    proc_info.package_family_name.as_deref(),
                ) {
                    Some((app, group))
                } else {
                    None
                }
            });

            let Some((app, group)) = matched else {
                continue;
            };

            if st.suspended_pids.contains(&proc_info.pid)
                || st
                    .pending_challenges
                    .values()
                    .any(|ch| ch.pids.contains(&proc_info.pid))
            {
                continue;
            }

            let hwnds = self.proc_ctrl.hide_windows(proc_info.pid);
            if self.proc_ctrl.suspend(proc_info.pid).is_err() {
                if !hwnds.is_empty() {
                    self.proc_ctrl.restore_windows(&hwnds);
                }
                continue;
            }
            st.suspended_pids.insert(proc_info.pid);
            st.track_app_pid(&app.id, proc_info.pid);

            if let Some(existing_cid) = st.app_to_challenge.get(&app.id).cloned() {
                if let Some(ch) = st.pending_challenges.get_mut(&existing_cid) {
                    ch.pids.push(proc_info.pid);
                    for h in hwnds {
                        if !ch.hidden_hwnds.contains(&h) {
                            ch.hidden_hwnds.push(h);
                        }
                    }
                }
            } else {
                let policy =
                    PolicyEvaluator::resolve_effective_policy(app, group, &settings.global_policy);
                let challenge_id = uuid::Uuid::new_v4().to_string();
                let has_subscribers = !st.active_subscribers.is_empty();
                let challenge = PendingChallenge {
                    challenge_id: challenge_id.clone(),
                    app_id: app.id.clone(),
                    app_name: app.display_name.clone(),
                    exe_name: app.exe_name.clone(),
                    icon_data_uri: app.icon_data_uri.clone(),
                    pids: vec![proc_info.pid],
                    hidden_hwnds: hwnds,
                    policy,
                    primary_verified: false,
                    created_at: now,
                    timeout_secs: settings.prompt_timeout_secs.max(10),
                    prompt_sent: has_subscribers,
                    is_already_running: true,
                };
                st.app_to_challenge
                    .insert(app.id.clone(), challenge_id.clone());
                st.pending_challenges
                    .insert(challenge_id.clone(), challenge);
                let _ = st.record_and_broadcast_audit(
                    AuditEventKind::AppLocked,
                    &app.exe_name,
                    AuditOutcome::Info,
                    serde_json::json!({
                        "app_id": app.id,
                        "pid": proc_info.pid,
                        "challenge_id": challenge_id,
                        "trigger": "lock_all_now",
                    }),
                );
                newly_created_cids.push(challenge_id);
            }
        }

        let mut prompts = Vec::new();
        let mut orphan_cids = Vec::new();
        for cid in &newly_created_cids {
            if let Some(ch) = st.pending_challenges.get(cid) {
                if ch.prompt_sent {
                    if let Ok(payload) = st.build_lock_prompt_payload(ch) {
                        prompts.push(IpcEvent::LockPrompt(payload));
                    }
                } else {
                    orphan_cids.push(cid.clone());
                }
            }
        }
        for ev in prompts {
            st.broadcast_event(ev);
        }
        st.broadcast_status_changed();
        drop(st);

        for cid in orphan_cids {
            let engine = Arc::clone(self);
            tokio::spawn(async move {
                engine.wait_or_terminate_orphan_challenge(cid).await;
            });
        }
        IpcResponse::Ok
    }
}

fn to_win_dpapi_scope(scope: DpapiScope) -> winlock_windows::DpapiScope {
    match scope {
        DpapiScope::CurrentUser => winlock_windows::DpapiScope::CurrentUser,
        DpapiScope::LocalMachine => winlock_windows::DpapiScope::LocalMachine,
    }
}

fn is_method_allowed_for_primary(policy: &LockPolicy, method: AuthMethod) -> bool {
    if matches!(method, AuthMethod::RecoveryKey) {
        return true;
    }
    if policy.allowed_methods.is_empty() {
        return method.is_primary();
    }
    policy.allowed_methods.contains(&method)
}

fn is_method_allowed_for_single_step(policy: &LockPolicy, method: AuthMethod) -> bool {
    if matches!(method, AuthMethod::RecoveryKey) {
        return true;
    }
    if policy.allowed_methods.is_empty() {
        return method.is_primary();
    }
    policy.allowed_methods.contains(&method)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthVerifyOutcome {
    Verified,
    WrongCredential,
    TotpRequired,
}

fn verify_credential_and_optional_totp(
    st: &mut RuntimeState,
    credential: &CredentialInput,
    totp_code: Option<&str>,
    peer: &ClientPeerInfo,
) -> CoreResult<AuthVerifyOutcome> {
    if let CredentialInput::WindowsHello { ui_session_nonce } = credential {
        if !st.is_trusted_hello_peer(ui_session_nonce, peer) {
            let _ = st.record_and_broadcast_audit(
                AuditEventKind::UnlockFailed,
                "windows_hello",
                AuditOutcome::Denied,
                serde_json::json!({
                    "reason": "untrusted_windows_hello_peer",
                    "peer_pid": peer.pid,
                    "peer_exe": peer.exe_path,
                }),
            );
            return Err(CoreError::AuthFailed);
        }
    }

    let totp_configured = st.vault.get_totp_config()?.is_some();
    let require_totp =
        totp_configured && !matches!(credential, CredentialInput::RecoveryKey { .. });
    let normalized_totp = totp_code.map(str::trim).filter(|s| !s.is_empty());

    match st
        .vault
        .verify_primary_and_totp(credential, normalized_totp, require_totp)?
    {
        PrimaryTotpStatus::Verified => Ok(AuthVerifyOutcome::Verified),
        PrimaryTotpStatus::NeedsTotp => Ok(AuthVerifyOutcome::TotpRequired),
        PrimaryTotpStatus::Failed => Ok(AuthVerifyOutcome::WrongCredential),
    }
}

#[allow(clippy::result_large_err)]
fn verify_auth_proof(
    st: &mut RuntimeState,
    auth: &AuthProof,
    peer: &ClientPeerInfo,
) -> Result<(), IpcResponse> {
    if let Err(err) = st.ensure_vault_ready() {
        return Err(core_err_to_ipc(err));
    }
    match auth {
        AuthProof::AdminToken { token } => {
            if st.validate_admin_token(token, Utc::now()) {
                Ok(())
            } else {
                Err(IpcResponse::Error {
                    code: "auth_failed".into(),
                    message: "invalid or expired admin verification token".into(),
                })
            }
        }
        AuthProof::Credential {
            credential,
            totp_code,
        } => {
            match verify_credential_and_optional_totp(st, credential, totp_code.as_deref(), peer) {
                Ok(AuthVerifyOutcome::Verified) => Ok(()),
                Ok(AuthVerifyOutcome::TotpRequired) => Err(IpcResponse::Error {
                    code: "totp_required".into(),
                    message: "totp_required: TOTP verification code is required".into(),
                }),
                Ok(AuthVerifyOutcome::WrongCredential) => {
                    let rem = st.vault.brute_force().remaining_lockout_secs(Utc::now());
                    if rem > 0 {
                        let _ = st.record_and_broadcast_audit(
                            AuditEventKind::BruteForceLockout,
                            "auth",
                            AuditOutcome::Denied,
                            serde_json::json!({ "remaining_secs": rem }),
                        );
                        st.broadcast_status_changed();
                        Err(IpcResponse::Error {
                            code: "locked_out".into(),
                            message: format!("brute-force lockout active for {rem}s"),
                        })
                    } else {
                        Err(IpcResponse::Error {
                            code: "auth_failed".into(),
                            message: "authentication failed".into(),
                        })
                    }
                }
                Err(err) => Err(core_err_to_ipc(err)),
            }
        }
    }
}

fn core_err_to_ipc(err: CoreError) -> IpcResponse {
    let code = match &err {
        CoreError::NotInitialized => "not_initialized",
        CoreError::AlreadyInitialized => "already_initialized",
        CoreError::AuthFailed => "auth_failed",
        CoreError::LockedOut { .. } => "locked_out",
        CoreError::CannotDisableLastAuthMethod => "cannot_disable_last_auth_method",
        CoreError::DpapiScopeMismatch { .. } => "dpapi_scope_mismatch",
        CoreError::InvalidFormat(_) => "invalid_format",
        CoreError::NotFound(_) => "not_found",
        CoreError::BackupInvalid => "invalid_backup",
        CoreError::AuditTampered { .. } => "audit_tampered",
        _ => "internal_error",
    };
    IpcResponse::Error {
        code: code.to_string(),
        message: err.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::path::PathBuf;
    use std::sync::Mutex as StdMutex;

    use tokio::sync::mpsc;
    use winlock_core::{
        compute_totp_code, AppKind, Argon2Params, LockPolicy, LockedApp, PatternGridSize,
        SecurityConfigSnapshot, Vault,
    };
    use winlock_ipc::ServiceStatus;

    use super::*;

    #[derive(Default)]
    struct MockProcessControl {
        suspended: StdMutex<Vec<u32>>,
        resumed: StdMutex<Vec<u32>>,
        terminated: StdMutex<Vec<u32>>,
        hidden: StdMutex<Vec<u32>>,
        restored: StdMutex<Vec<isize>>,
        running: StdMutex<Vec<RunningProcess>>,
        idle_secs: StdMutex<u64>,
        minimized_pids: StdMutex<HashSet<u32>>,
        visible_pids: StdMutex<Vec<u32>>,
        session_ids: StdMutex<std::collections::HashMap<u32, u32>>,
    }

    impl ProcessControl for MockProcessControl {
        fn suspend(&self, pid: u32) -> WinResult<()> {
            self.suspended.lock().expect("lock").push(pid);
            Ok(())
        }

        fn resume(&self, pid: u32) -> WinResult<()> {
            self.resumed.lock().expect("lock").push(pid);
            Ok(())
        }

        fn terminate(&self, pid: u32, _exit_code: u32) -> WinResult<()> {
            self.terminated.lock().expect("lock").push(pid);
            Ok(())
        }

        fn hide_windows(&self, pid: u32) -> Vec<isize> {
            self.hidden.lock().expect("lock").push(pid);
            vec![(pid as isize) * 100]
        }

        fn restore_windows(&self, hwnds: &[isize]) {
            self.restored.lock().expect("lock").extend_from_slice(hwnds);
        }

        fn list_running_processes(&self) -> WinResult<Vec<RunningProcess>> {
            Ok(self.running.lock().expect("lock").clone())
        }

        fn user_idle_secs(&self) -> u64 {
            *self.idle_secs.lock().expect("lock")
        }

        fn is_minimized(&self, pid: u32) -> bool {
            self.minimized_pids.lock().expect("lock").contains(&pid)
        }

        fn process_session_id(&self, pid: u32) -> Option<u32> {
            Some(
                self.session_ids
                    .lock()
                    .expect("lock")
                    .get(&pid)
                    .copied()
                    .unwrap_or(1),
            )
        }

        fn list_visible_window_pids(&self) -> Vec<u32> {
            self.visible_pids.lock().expect("lock").clone()
        }
    }

    fn setup_engine(
        require_totp_2fa: bool,
        terminate_on_wrong_attempt: bool,
    ) -> (
        Arc<ServiceEngine>,
        Arc<MockProcessControl>,
        Option<TotpConfig>,
        Vec<String>,
    ) {
        let mut vault = Vault::open_in_memory().expect("in-memory vault");
        let mk = MasterKey::generate();
        let wrapped = mk.as_bytes().to_vec();
        let keys = vault
            .initialize(InitializeParams {
                master_password: "MasterPassword#2026",
                pin: Some("4829"),
                pattern: Some((PatternGridSize::Grid3x3, &[0, 1, 2, 5])),
                language: "en",
                theme: "dark",
                dpapi_scope: DpapiScope::CurrentUser,
                master_key: mk,
                wrapped_master_key: wrapped,
                argon2_params: Argon2Params::fast_for_tests(),
            })
            .expect("init vault");

        vault
            .update_credential(
                &CredentialInput::WindowsHello {
                    ui_session_nonce: "init".into(),
                },
                Argon2Params::fast_for_tests(),
            )
            .expect("enable hello");

        let totp_cfg = if require_totp_2fa {
            let enroll = generate_totp_secret("admin@winlock").expect("totp");
            let cfg = TotpConfig {
                secret_base32: enroll.secret_base32,
                ..TotpConfig::default()
            };
            vault.enable_totp(&cfg).expect("enable totp");
            Some(cfg)
        } else {
            None
        };

        let policy = LockPolicy {
            require_totp_2fa,
            terminate_on_wrong_attempt,
            ..LockPolicy::default()
        };
        vault
            .upsert_locked_app(&LockedApp {
                id: "app-chrome".into(),
                display_name: "Chrome".into(),
                kind: AppKind::Win32,
                exe_path: Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe".into()),
                exe_name: "chrome.exe".into(),
                package_family_name: None,
                aumid: None,
                group_id: None,
                enabled: true,
                custom_policy: Some(policy),
                icon_data_uri: None,
                sha256: None,
                pe_original_filename: None,
                stream_sensitive: false,
                created_at: Utc::now(),
            })
            .expect("upsert chrome");

        let mut state = RuntimeState::new(
            true,
            DpapiScope::CurrentUser,
            vault,
            "dev_fallback_wmi_polling",
            true,
        );
        state.argon2_params = Argon2Params::fast_for_tests();
        state.service_exe_dir = Some(PathBuf::from(r"C:\Program Files\WinLock"));

        let mock = Arc::new(MockProcessControl::default());
        let engine = ServiceEngine::with_process_control(state, mock.clone(), 40, 0);
        (engine, mock, totp_cfg, keys)
    }

    fn trusted_ui_peer() -> ClientPeerInfo {
        ClientPeerInfo {
            pid: 7777,
            exe_path: Some(r"C:\Program Files\WinLock\winlock-ui.exe".into()),
        }
    }

    #[tokio::test]
    async fn multi_process_grouping_and_two_step_totp_unlock() {
        let (engine, mock, totp_cfg, _) = setup_engine(true, true);
        let totp_cfg = totp_cfg.expect("totp configured");
        let ui_peer = trusted_ui_peer();

        let (ev_tx, mut ev_rx) = mpsc::channel(32);
        let ui_nonce = {
            let mut st = engine.state.lock().await;
            st.register_subscriber(ui_peer.clone(), ev_tx)
        };

        // Launch primary + helper Chrome PIDs concurrently.
        engine
            .clone()
            .handle_process_started(
                1001,
                Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe".into()),
                "chrome.exe".into(),
                None,
            )
            .await;
        engine
            .clone()
            .handle_process_started(
                1002,
                Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe".into()),
                "chrome.exe".into(),
                None,
            )
            .await;

        // Yield once so followup hide sweep settles.
        tokio::task::yield_now().await;

        // Only ONE LockPrompt event should have been emitted, grouping both PIDs.
        let mut prompts = Vec::new();
        while let Ok(ev) = ev_rx.try_recv() {
            if let IpcEvent::LockPrompt(p) = ev {
                prompts.push(p);
            }
        }
        assert_eq!(prompts.len(), 1);
        let challenge_id = prompts[0].challenge_id.clone();
        assert!(prompts[0].require_totp_2fa);

        {
            let st = engine.state.lock().await;
            let ch = st
                .pending_challenges
                .get(&challenge_id)
                .expect("challenge exists");
            assert_eq!(ch.pids, vec![1001, 1002]);
        }

        // Step 1: Submit valid PIN -> require_totp_step: true, PIDs stay suspended!
        let step1 = engine
            .dispatch_request(
                IpcRequest::SubmitUnlock {
                    challenge_id: challenge_id.clone(),
                    credential: CredentialInput::Pin {
                        value: "4829".into(),
                    },
                    totp_code: None,
                },
                &ui_peer,
            )
            .await;
        assert!(matches!(
            step1,
            IpcResponse::UnlockOutcome(UnlockOutcome {
                granted: false,
                terminated: false,
                require_totp_step: true,
                ..
            })
        ));
        assert!(mock.resumed.lock().expect("lock").is_empty());

        // Step 2: Untrusted peer trying WindowsHello must be denied!
        let rogue_peer = ClientPeerInfo {
            pid: 8888,
            exe_path: Some(r"C:\Temp\evil.exe".into()),
        };
        let hello_denied = engine
            .dispatch_request(
                IpcRequest::SubmitUnlock {
                    challenge_id: challenge_id.clone(),
                    credential: CredentialInput::WindowsHello {
                        ui_session_nonce: ui_nonce.clone(),
                    },
                    totp_code: None,
                },
                &rogue_peer,
            )
            .await;
        assert!(matches!(
            hello_denied,
            IpcResponse::UnlockOutcome(UnlockOutcome {
                granted: false,
                error: Some(ref msg),
                ..
            }) if msg.contains("unauthorized Windows Hello peer")
        ));

        // Step 2: Valid TOTP code completes unlock and resumes ALL grouped PIDs + restores HWNDs.
        let now_unix = u64::try_from(Utc::now().timestamp().max(0)).unwrap_or(0);
        let code = compute_totp_code(&totp_cfg.secret_base32, now_unix, 30, 6).expect("totp code");
        let step2 = engine
            .dispatch_request(
                IpcRequest::SubmitUnlock {
                    challenge_id: challenge_id.clone(),
                    credential: CredentialInput::Totp { code },
                    totp_code: None,
                },
                &ui_peer,
            )
            .await;
        assert!(matches!(
            step2,
            IpcResponse::UnlockOutcome(UnlockOutcome {
                granted: true,
                terminated: false,
                require_totp_step: false,
                ..
            })
        ));

        let resumed = mock.resumed.lock().expect("lock").clone();
        assert_eq!(resumed, vec![1001, 1002]);
        let restored = mock.restored.lock().expect("lock").clone();
        assert!(restored.contains(&100_100));
        assert!(restored.contains(&100_200));
    }

    #[tokio::test]
    async fn orphan_process_terminated_when_no_ui_subscriber_connects() {
        let (engine, mock, _, _) = setup_engine(false, true);

        engine
            .clone()
            .handle_process_started(
                2001,
                Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe".into()),
                "chrome.exe".into(),
                None,
            )
            .await;

        // Wait past orphan_grace_ms (40ms in test).
        tokio::time::sleep(Duration::from_millis(120)).await;

        let terminated = mock.terminated.lock().expect("lock").clone();
        assert_eq!(terminated, vec![2001]);

        let st = engine.state.lock().await;
        assert!(st.pending_challenges.is_empty());
        let (logs, _) = st
            .vault
            .query_audit_logs(&AuditQuery {
                limit: 10,
                offset: 0,
                event_kind: Some(AuditEventKind::ProcessTerminated),
                search: Some("no_ui_subscriber".into()),
            })
            .expect("audit logs");
        assert_eq!(logs.len(), 1);
    }

    #[tokio::test]
    async fn prompt_timeout_and_cancel_terminate_grouped_pids() {
        let (engine, mock, _, _) = setup_engine(false, true);
        let ui_peer = trusted_ui_peer();
        let (ev_tx, _ev_rx) = mpsc::channel(16);
        {
            let mut st = engine.state.lock().await;
            st.register_subscriber(ui_peer.clone(), ev_tx);
        }

        engine
            .clone()
            .handle_process_started(
                3001,
                Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe".into()),
                "chrome.exe".into(),
                None,
            )
            .await;

        let cid = {
            let mut st = engine.state.lock().await;
            let cid = st.pending_challenges.keys().next().expect("cid").clone();
            // Backdate created_at so 1s tick detects timeout immediately.
            if let Some(ch) = st.pending_challenges.get_mut(&cid) {
                ch.created_at = Utc::now() - chrono::Duration::seconds(200);
            }
            cid
        };

        engine.run_tick_once().await;
        assert_eq!(mock.terminated.lock().expect("lock").clone(), vec![3001]);
        assert!(!engine
            .state
            .lock()
            .await
            .pending_challenges
            .contains_key(&cid));

        // Now test CancelUnlock on a fresh challenge.
        engine
            .clone()
            .handle_process_started(
                3002,
                Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe".into()),
                "chrome.exe".into(),
                None,
            )
            .await;
        let cid2 = engine
            .state
            .lock()
            .await
            .pending_challenges
            .keys()
            .next()
            .expect("cid2")
            .clone();

        let resp = engine
            .dispatch_request(IpcRequest::CancelUnlock { challenge_id: cid2 }, &ui_peer)
            .await;
        assert_eq!(resp, IpcResponse::Ok);
        assert_eq!(
            mock.terminated.lock().expect("lock").clone(),
            vec![3001, 3002]
        );
    }

    #[tokio::test]
    async fn auth_proof_enforced_and_admin_token_flow_works() {
        let (engine, _mock, _, _) = setup_engine(false, true);
        let ui_peer = trusted_ui_peer();

        // Wrong AdminToken rejected on privileged PauseProtection
        let denied = engine
            .dispatch_request(
                IpcRequest::PauseProtection {
                    auth: AuthProof::AdminToken {
                        token: "forged-token".into(),
                    },
                    duration_secs: Some(60),
                },
                &ui_peer,
            )
            .await;
        assert!(matches!(
            denied,
            IpcResponse::Error { code, .. } if code == "auth_failed"
        ));

        // VerifyAuth issues valid 300s admin token
        let auth_resp = engine
            .dispatch_request(
                IpcRequest::VerifyAuth {
                    credential: CredentialInput::Password {
                        value: "MasterPassword#2026".into(),
                    },
                    totp_code: None,
                },
                &ui_peer,
            )
            .await;
        let token = match auth_resp {
            IpcResponse::AuthResult(res) => {
                assert!(res.verified);
                res.admin_token.expect("admin token")
            }
            other => panic!("unexpected VerifyAuth response: {other:?}"),
        };

        // Valid token permits PauseProtection, and ResumeProtection enforces AuthProof
        let pause_resp = engine
            .dispatch_request(
                IpcRequest::PauseProtection {
                    auth: AuthProof::AdminToken {
                        token: token.clone(),
                    },
                    duration_secs: Some(120),
                },
                &ui_peer,
            )
            .await;
        assert_eq!(pause_resp, IpcResponse::Ok);
        assert!(!engine.state.lock().await.is_protection_active());

        let resume_denied = engine
            .dispatch_request(
                IpcRequest::ResumeProtection {
                    auth: AuthProof::AdminToken {
                        token: "forged-token".into(),
                    },
                },
                &ui_peer,
            )
            .await;
        assert!(matches!(
            resume_denied,
            IpcResponse::Error { code, .. } if code == "auth_failed"
        ));
        assert!(!engine.state.lock().await.is_protection_active());

        let resume_resp = engine
            .dispatch_request(
                IpcRequest::ResumeProtection {
                    auth: AuthProof::AdminToken {
                        token: token.clone(),
                    },
                },
                &ui_peer,
            )
            .await;
        assert_eq!(resume_resp, IpcResponse::Ok);
        assert!(engine.state.lock().await.is_protection_active());

        // Control-plane mutations (UpsertLockedApp, RemoveLockedApp, UpdateSettings) enforce AuthProof
        let mut settings = match engine
            .dispatch_request(IpcRequest::GetSettings, &ui_peer)
            .await
        {
            IpcResponse::Settings(s) => s,
            other => panic!("expected Settings, got {other:?}"),
        };
        settings.pin_scramble = true;

        assert!(matches!(
            engine
                .dispatch_request(
                    IpcRequest::UpdateSettings {
                        auth: AuthProof::AdminToken {
                            token: "bad".into(),
                        },
                        settings: settings.clone(),
                    },
                    &ui_peer,
                )
                .await,
            IpcResponse::Error { code, .. } if code == "auth_failed"
        ));
        assert_eq!(
            engine
                .dispatch_request(
                    IpcRequest::UpdateSettings {
                        auth: AuthProof::AdminToken {
                            token: token.clone(),
                        },
                        settings,
                    },
                    &ui_peer,
                )
                .await,
            IpcResponse::Ok
        );

        let extra_app = LockedApp {
            id: "app-notepad".into(),
            display_name: "Notepad".into(),
            kind: AppKind::Win32,
            exe_path: Some(r"C:\Windows\System32\notepad.exe".into()),
            exe_name: "notepad.exe".into(),
            package_family_name: None,
            aumid: None,
            group_id: None,
            enabled: true,
            custom_policy: None,
            icon_data_uri: None,
            sha256: None,
            pe_original_filename: None,
            stream_sensitive: false,
            created_at: Utc::now(),
        };
        assert!(matches!(
            engine
                .dispatch_request(
                    IpcRequest::UpsertLockedApp {
                        auth: AuthProof::AdminToken {
                            token: "bad".into(),
                        },
                        app: extra_app.clone(),
                    },
                    &ui_peer,
                )
                .await,
            IpcResponse::Error { code, .. } if code == "auth_failed"
        ));
        assert_eq!(
            engine
                .dispatch_request(
                    IpcRequest::UpsertLockedApp {
                        auth: AuthProof::AdminToken {
                            token: token.clone(),
                        },
                        app: extra_app,
                    },
                    &ui_peer,
                )
                .await,
            IpcResponse::Ok
        );

        assert!(matches!(
            engine
                .dispatch_request(
                    IpcRequest::RemoveLockedApp {
                        auth: AuthProof::AdminToken {
                            token: "bad".into(),
                        },
                        app_id: "app-notepad".into(),
                    },
                    &ui_peer,
                )
                .await,
            IpcResponse::Error { code, .. } if code == "auth_failed"
        ));
        assert_eq!(
            engine
                .dispatch_request(
                    IpcRequest::RemoveLockedApp {
                        auth: AuthProof::AdminToken { token },
                        app_id: "app-notepad".into(),
                    },
                    &ui_peer,
                )
                .await,
            IpcResponse::Ok
        );
    }

    #[tokio::test]
    async fn end_to_end_ipc_dispatch_crud_audit_and_backup() {
        let (engine, _mock, _, _) = setup_engine(false, true);
        let ui_peer = trusted_ui_peer();

        assert!(matches!(
            engine.dispatch_request(IpcRequest::Ping, &ui_peer).await,
            IpcResponse::Pong { dev_mode: true, .. }
        ));

        let status = engine
            .dispatch_request(IpcRequest::GetStatus, &ui_peer)
            .await;
        assert!(matches!(
            status,
            IpcResponse::Status(ServiceStatus {
                initialized: true,
                protection_active: true,
                locked_app_count: 1,
                ..
            })
        ));

        let apps = engine
            .dispatch_request(IpcRequest::ListLockedApps, &ui_peer)
            .await;
        assert!(matches!(apps, IpcResponse::LockedApps(ref v) if v.len() == 1));

        let chain = engine
            .dispatch_request(IpcRequest::VerifyAuditChain, &ui_peer)
            .await;
        assert!(matches!(
            chain,
            IpcResponse::AuditChainStatus { valid: true, .. }
        ));

        let export = engine
            .dispatch_request(
                IpcRequest::ExportEncryptedBackup {
                    auth: AuthProof::Credential {
                        credential: CredentialInput::Pin {
                            value: "4829".into(),
                        },
                        totp_code: None,
                    },
                    passphrase: "BackupSecret#2026".into(),
                },
                &ui_peer,
            )
            .await;
        let b64 = match export {
            IpcResponse::BackupData { backup_bytes_b64 } => backup_bytes_b64,
            other => panic!("unexpected backup response: {other:?}"),
        };

        let import = engine
            .dispatch_request(
                IpcRequest::ImportEncryptedBackup {
                    auth: AuthProof::Credential {
                        credential: CredentialInput::Pin {
                            value: "4829".into(),
                        },
                        totp_code: None,
                    },
                    backup_bytes_b64: b64,
                    passphrase: "BackupSecret#2026".into(),
                },
                &ui_peer,
            )
            .await;
        assert_eq!(import, IpcResponse::Ok);
    }

    #[tokio::test]
    async fn recovery_reset_totp_setup_lock_all_and_auto_relock_triggers() {
        let (engine, mock, _, keys) = setup_engine(false, true);
        let ui_peer = trusted_ui_peer();
        let (ev_tx, _ev_rx) = mpsc::channel(32);
        {
            let mut st = engine.state.lock().await;
            st.register_subscriber(ui_peer.clone(), ev_tx);
        }

        // 1. Recovery key resets Master Password and clears PIN
        let reset = engine
            .dispatch_request(
                IpcRequest::ResetCredentialsWithRecoveryKey {
                    recovery_key: keys[0].clone(),
                    new_master_password: "ResetPassword#2026".into(),
                    clear_pin: true,
                    clear_pattern: false,
                },
                &ui_peer,
            )
            .await;
        assert_eq!(reset, IpcResponse::Ok);

        let cfg = engine
            .dispatch_request(IpcRequest::GetSecurityConfig, &ui_peer)
            .await;
        assert!(matches!(
            cfg,
            IpcResponse::SecurityConfig(SecurityConfigSnapshot {
                password_configured: true,
                pin_configured: false,
                pattern_configured: true,
                unused_recovery_keys: 7,
                ..
            })
        ));

        // 2. BeginTotpSetup + ConfirmTotpSetup with new password proof
        let auth = AuthProof::Credential {
            credential: CredentialInput::Password {
                value: "ResetPassword#2026".into(),
            },
            totp_code: None,
        };
        let enroll = engine
            .dispatch_request(
                IpcRequest::BeginTotpSetup {
                    auth: auth.clone(),
                    account_label: "admin@winlock".into(),
                },
                &ui_peer,
            )
            .await;
        let secret_base32 = match enroll {
            IpcResponse::TotpEnrollment { secret_base32, .. } => secret_base32,
            other => panic!("expected TotpEnrollment, got {other:?}"),
        };
        let now_unix = u64::try_from(Utc::now().timestamp().max(0)).unwrap_or(0);
        let totp_code = compute_totp_code(&secret_base32, now_unix, 30, 6).expect("code");
        let confirm = engine
            .dispatch_request(
                IpcRequest::ConfirmTotpSetup {
                    auth,
                    secret_base32,
                    code: totp_code,
                },
                &ui_peer,
            )
            .await;
        assert_eq!(confirm, IpcResponse::Ok);

        // 3. LockAllNow suspends running locked processes and creates a pending challenge
        mock.running.lock().expect("lock").push(RunningProcess {
            pid: 4500,
            name: "chrome.exe".into(),
            exe_path: Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe".into()),
            package_family_name: None,
            icon_data_uri: None,
        });
        let lock_all = engine
            .dispatch_request(IpcRequest::LockAllNow, &ui_peer)
            .await;
        assert_eq!(lock_all, IpcResponse::Ok);
        assert_eq!(mock.suspended.lock().expect("lock").clone(), vec![4500]);
        assert_eq!(engine.state.lock().await.pending_challenges.len(), 1);

        // 4. Idle + Minimize relock triggers invalidate active session tickets AND actively suspend tracked PIDs
        {
            let mut st = engine.state.lock().await;
            st.pending_challenges.clear();
            st.app_to_challenge.clear();
            st.suspended_pids.clear();
            let policy = LockPolicy {
                session_ttl_secs: 600,
                auto_relock: winlock_core::AutoRelockPolicy {
                    on_app_close: true,
                    idle_timeout_secs: Some(30),
                    on_minimize: true,
                    on_workstation_lock: true,
                },
                ..LockPolicy::default()
            };
            st.sessions
                .grant_unlock("app-chrome", "chrome.exe", policy, Utc::now());
            st.track_app_pid("app-chrome", 4500);
        }
        mock.suspended.lock().expect("lock").clear();
        *mock.idle_secs.lock().expect("lock") = 45;
        engine.run_tick_once().await;
        {
            let st = engine.state.lock().await;
            assert!(!st.sessions.is_unlocked("app-chrome", Utc::now()));
            assert_eq!(st.pending_challenges.len(), 1);
        }
        assert_eq!(mock.suspended.lock().expect("lock").clone(), vec![4500]);

        // 5. WorkstationLockedOrSleep relock trigger also actively suspends tracked PIDs
        {
            let mut st = engine.state.lock().await;
            st.pending_challenges.clear();
            st.app_to_challenge.clear();
            st.pid_to_app.clear();
            st.app_to_pids.clear();
            st.suspended_pids.clear();
            let policy = LockPolicy {
                session_ttl_secs: 600,
                ..LockPolicy::default()
            };
            st.sessions
                .grant_unlock("app-chrome", "chrome.exe", policy, Utc::now());
            st.track_app_pid("app-chrome", 4501);
        }
        mock.running.lock().expect("lock").clear();
        mock.suspended.lock().expect("lock").clear();
        engine
            .handle_session_or_power_event(SessionPowerEvent::WorkstationLocked)
            .await;
        {
            let st = engine.state.lock().await;
            assert!(!st.sessions.is_unlocked("app-chrome", Utc::now()));
            assert_eq!(st.pending_challenges.len(), 1);
        }
        assert_eq!(mock.suspended.lock().expect("lock").clone(), vec![4501]);
    }

    #[tokio::test]
    async fn totp_bypass_rejected_brute_force_preserved_and_non_terminating_step2_retry_works() {
        let (engine, mock, totp_cfg, keys) = setup_engine(true, false);
        let totp_cfg = totp_cfg.expect("totp enabled");
        let ui_peer = trusted_ui_peer();
        let (ev_tx, mut ev_rx) = mpsc::channel(32);
        {
            let mut st = engine.state.lock().await;
            st.register_subscriber(ui_peer.clone(), ev_tx);
        }

        // Record 2 prior failures on BruteForceGuard (one shy of 30s lockout).
        for _ in 0..2 {
            let bad = engine
                .dispatch_request(
                    IpcRequest::VerifyAuth {
                        credential: CredentialInput::Password {
                            value: "WrongPassword#1".into(),
                        },
                        totp_code: Some("000000".into()),
                    },
                    &ui_peer,
                )
                .await;
            assert!(matches!(
                bad,
                IpcResponse::AuthResult(AuthResult {
                    verified: false,
                    ..
                })
            ));
        }

        // VerifyAuth with correct password but totp_code: None MUST fail with totp_required
        // and MUST NOT reset the 2-failure BruteForceGuard counter.
        let bypass_attempt = engine
            .dispatch_request(
                IpcRequest::VerifyAuth {
                    credential: CredentialInput::Password {
                        value: "MasterPassword#2026".into(),
                    },
                    totp_code: None,
                },
                &ui_peer,
            )
            .await;
        assert!(matches!(
            bypass_attempt,
            IpcResponse::Error { ref code, .. } if code == "totp_required"
        ));
        assert_eq!(
            engine
                .state
                .lock()
                .await
                .vault
                .brute_force()
                .consecutive_failures(),
            2
        );

        // AuthProof::Credential with totp_code: None is also rejected with totp_required.
        let mutation_bypass = engine
            .dispatch_request(
                IpcRequest::PauseProtection {
                    auth: AuthProof::Credential {
                        credential: CredentialInput::Password {
                            value: "MasterPassword#2026".into(),
                        },
                        totp_code: None,
                    },
                    duration_secs: Some(60),
                },
                &ui_peer,
            )
            .await;
        assert!(matches!(
            mutation_bypass,
            IpcResponse::Error { ref code, .. } if code == "totp_required"
        ));

        // Non-terminating SubmitUnlock Step 1 with valid PIN + wrong TOTP preserves primary_verified = true
        // so Step 2 TOTP succeeds on retry (after resetting brute-force with valid VerifyAuth + TOTP).
        let now_unix = u64::try_from(Utc::now().timestamp().max(0)).unwrap_or(0);
        let valid_code = compute_totp_code(&totp_cfg.secret_base32, now_unix, 30, 6).expect("code");
        let full_auth = engine
            .dispatch_request(
                IpcRequest::VerifyAuth {
                    credential: CredentialInput::Password {
                        value: "MasterPassword#2026".into(),
                    },
                    totp_code: Some(valid_code.clone()),
                },
                &ui_peer,
            )
            .await;
        assert!(matches!(
            full_auth,
            IpcResponse::AuthResult(AuthResult { verified: true, .. })
        ));

        engine
            .clone()
            .handle_process_started(
                5001,
                Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe".into()),
                "chrome.exe".into(),
                None,
            )
            .await;
        let mut cid = None;
        while let Ok(ev) = ev_rx.try_recv() {
            if let IpcEvent::LockPrompt(p) = ev {
                cid = Some(p.challenge_id);
            }
        }
        let cid = cid.expect("LockPrompt emitted");

        let wrong_totp_step1 = engine
            .dispatch_request(
                IpcRequest::SubmitUnlock {
                    challenge_id: cid.clone(),
                    credential: CredentialInput::Pin {
                        value: "4829".into(),
                    },
                    totp_code: Some("000000".into()),
                },
                &ui_peer,
            )
            .await;
        assert!(matches!(
            wrong_totp_step1,
            IpcResponse::UnlockOutcome(UnlockOutcome {
                granted: false,
                terminated: false,
                require_totp_step: true,
                error: Some(ref err),
                ..
            }) if err == "invalid_totp_code"
        ));

        // Retry Step 2 with valid TOTP only -> unlocks and resumes PID 5001!
        let step2_retry = engine
            .dispatch_request(
                IpcRequest::SubmitUnlock {
                    challenge_id: cid,
                    credential: CredentialInput::Totp { code: valid_code },
                    totp_code: None,
                },
                &ui_peer,
            )
            .await;
        assert!(matches!(
            step2_retry,
            IpcResponse::UnlockOutcome(UnlockOutcome {
                granted: true,
                terminated: false,
                ..
            })
        ));
        assert_eq!(mock.resumed.lock().expect("lock").clone(), vec![5001]);

        // RecoveryKey bypasses TOTP in VerifyAuth even when TOTP is configured.
        let rk_auth = engine
            .dispatch_request(
                IpcRequest::VerifyAuth {
                    credential: CredentialInput::RecoveryKey {
                        key: keys[0].clone(),
                    },
                    totp_code: None,
                },
                &ui_peer,
            )
            .await;
        assert!(matches!(
            rk_auth,
            IpcResponse::AuthResult(AuthResult { verified: true, .. })
        ));
    }

    #[tokio::test]
    async fn reset_credentials_with_recovery_key_logs_audit_failures_and_lockout() {
        let (engine, _mock, _, _) = setup_engine(false, true);
        let ui_peer = trusted_ui_peer();

        for _ in 0..3 {
            let err_resp = engine
                .dispatch_request(
                    IpcRequest::ResetCredentialsWithRecoveryKey {
                        recovery_key: "BAD0-BAD0-BAD0-BAD0".into(),
                        new_master_password: "ValidNewPassword#2026".into(),
                        clear_pin: false,
                        clear_pattern: false,
                    },
                    &ui_peer,
                )
                .await;
            assert!(matches!(
                err_resp,
                IpcResponse::Error { ref code, .. } if code == "auth_failed"
            ));
        }

        // 4th attempt hits brute-force lockout
        let locked_resp = engine
            .dispatch_request(
                IpcRequest::ResetCredentialsWithRecoveryKey {
                    recovery_key: "BAD0-BAD0-BAD0-BAD0".into(),
                    new_master_password: "ValidNewPassword#2026".into(),
                    clear_pin: false,
                    clear_pattern: false,
                },
                &ui_peer,
            )
            .await;
        assert!(matches!(
            locked_resp,
            IpcResponse::Error { ref code, .. } if code == "locked_out"
        ));

        let st = engine.state.lock().await;
        let (failures, _) = st
            .vault
            .query_audit_logs(&AuditQuery {
                limit: 10,
                offset: 0,
                event_kind: Some(AuditEventKind::UnlockFailed),
                search: Some("recovery_key".into()),
            })
            .expect("query UnlockFailed");
        assert_eq!(failures.len(), 3);

        let (lockouts, _) = st
            .vault
            .query_audit_logs(&AuditQuery {
                limit: 10,
                offset: 0,
                event_kind: Some(AuditEventKind::BruteForceLockout),
                search: Some("recovery_key".into()),
            })
            .expect("query BruteForceLockout");
        assert!(lockouts.len() >= 2);
    }

    #[tokio::test]
    async fn stream_guard_auto_arm_and_repair_mode_allowlist_report_work() {
        let (engine, mock, _, _) = setup_engine(false, false);
        let ui_peer = trusted_ui_peer();
        let (ev_tx, _ev_rx) = mpsc::channel(32);
        {
            let mut st = engine.state.lock().await;
            st.register_subscriber(ui_peer.clone(), ev_tx);
            let mut settings = st.vault.get_settings().expect("settings");
            settings.stream_guard.enabled = true;
            settings.stream_guard.suppress_notifications = false;
            st.vault
                .update_settings(&settings)
                .expect("update settings");
        }

        // 1. Stream Guard auto-arms when obs64.exe is running & locks sensitive app-chrome.
        mock.running.lock().expect("lock").push(RunningProcess {
            pid: 9001,
            name: "obs64.exe".into(),
            exe_path: Some(r"C:\Program Files\obs-studio\bin\64bit\obs64.exe".into()),
            package_family_name: None,
            icon_data_uri: None,
        });
        mock.running.lock().expect("lock").push(RunningProcess {
            pid: 9002,
            name: "chrome.exe".into(),
            exe_path: Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe".into()),
            package_family_name: None,
            icon_data_uri: None,
        });

        engine.run_tick_once().await;
        let sg_resp = engine
            .dispatch_request(IpcRequest::GetStreamGuardStatus, &ui_peer)
            .await;
        match sg_resp {
            IpcResponse::StreamGuardStatus(sg) => {
                assert!(sg.armed);
                assert_eq!(sg.detected_triggers, vec!["obs64.exe".to_string()]);
            }
            other => panic!("expected StreamGuardStatus, got {other:?}"),
        }
        assert!(mock.suspended.lock().expect("lock").contains(&9002));

        // 2. Repair / Lend Mode blocks disallowed apps & returns a post-session report on exit.
        let auth_resp = engine
            .dispatch_request(
                IpcRequest::VerifyAuth {
                    credential: CredentialInput::Password {
                        value: "MasterPassword#2026".into(),
                    },
                    totp_code: None,
                },
                &ui_peer,
            )
            .await;
        let token = match auth_resp {
            IpcResponse::AuthResult(r) => r.admin_token.expect("admin token"),
            other => panic!("expected AuthResult, got {other:?}"),
        };

        let enable_resp = engine
            .dispatch_request(
                IpcRequest::EnableRepairMode {
                    auth: AuthProof::AdminToken {
                        token: token.clone(),
                    },
                    config: RepairModeConfig::default(),
                },
                &ui_peer,
            )
            .await;
        assert!(matches!(
            enable_resp,
            IpcResponse::RepairModeStatus(ref s) if s.active
        ));

        // Launch a disallowed app (telegram.exe) -> terminated & logged in report.
        mock.terminated.lock().expect("lock").clear();
        engine
            .clone()
            .handle_process_started(
                9500,
                Some(r"C:\Users\Alice\Telegram.exe".into()),
                "telegram.exe".into(),
                None,
            )
            .await;
        assert!(mock.terminated.lock().expect("lock").contains(&9500));

        // Launch an allowed diagnostic app (notepad.exe) -> NOT terminated.
        mock.terminated.lock().expect("lock").clear();
        engine
            .clone()
            .handle_process_started(
                9501,
                Some(r"C:\Windows\System32\notepad.exe".into()),
                "notepad.exe".into(),
                None,
            )
            .await;
        assert!(!mock.terminated.lock().expect("lock").contains(&9501));

        // Enabling Repair Mode triggers LockAllNow which revokes cached admin_tokens (SEC-05),
        // so exiting Repair Mode requires fresh owner authentication.
        let disable_resp = engine
            .dispatch_request(
                IpcRequest::DisableRepairMode {
                    auth: AuthProof::Credential {
                        credential: CredentialInput::Password {
                            value: "MasterPassword#2026".into(),
                        },
                        totp_code: None,
                    },
                },
                &ui_peer,
            )
            .await;
        match disable_resp {
            IpcResponse::RepairModeStatus(status) => {
                assert!(!status.active);
                let report = status.last_report.expect("session report");
                assert_eq!(report.blocked_attempts.len(), 1);
                assert_eq!(report.blocked_attempts[0].exe_name, "telegram.exe");
            }
            other => panic!("expected RepairModeStatus, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn security_hardening_revokes_admin_tokens_and_rejects_weak_backup_passphrase() {
        let (engine, _mock, _, _) = setup_engine(false, false);
        let ui_peer = trusted_ui_peer();

        // Issue an admin token via VerifyAuth
        let token = match engine
            .dispatch_request(
                IpcRequest::VerifyAuth {
                    credential: CredentialInput::Password {
                        value: "MasterPassword#2026".into(),
                    },
                    totp_code: None,
                },
                &ui_peer,
            )
            .await
        {
            IpcResponse::AuthResult(res) => res.admin_token.expect("admin token"),
            other => panic!("expected AuthResult, got {other:?}"),
        };

        // SEC-06: weak < 8-char backup passphrase MUST be rejected!
        let weak_resp = engine
            .dispatch_request(
                IpcRequest::ExportEncryptedBackup {
                    auth: AuthProof::AdminToken {
                        token: token.clone(),
                    },
                    passphrase: "short".into(),
                },
                &ui_peer,
            )
            .await;
        assert!(matches!(
            weak_resp,
            IpcResponse::Error { ref code, .. } if code == "weak_passphrase"
        ));

        // SEC-05: LockAllNow MUST immediately revoke all active admin_tokens!
        let lock_resp = engine
            .dispatch_request(IpcRequest::LockAllNow, &ui_peer)
            .await;
        assert!(matches!(lock_resp, IpcResponse::Ok));

        let reused_after_lock = engine
            .dispatch_request(
                IpcRequest::ExportEncryptedBackup {
                    auth: AuthProof::AdminToken { token },
                    passphrase: "StrongBackupPass#2026".into(),
                },
                &ui_peer,
            )
            .await;
        assert!(matches!(
            reused_after_lock,
            IpcResponse::Error { ref code, .. }
                if code == "auth_failed" || code == "admin_token_expired" || code == "unauthenticated"
        ));

        // SEC-06: Failed VerifyAuth attempts MUST be recorded in the audit log!
        let bad_auth = engine
            .dispatch_request(
                IpcRequest::VerifyAuth {
                    credential: CredentialInput::Password {
                        value: "WrongPassword!".into(),
                    },
                    totp_code: None,
                },
                &ui_peer,
            )
            .await;
        assert!(matches!(bad_auth, IpcResponse::AuthResult(ref r) if !r.verified));

        let audit_resp = engine
            .dispatch_request(
                IpcRequest::QueryAuditLogs {
                    limit: 10,
                    offset: 0,
                    event_kind: Some(AuditEventKind::UnlockFailed),
                    search: Some("admin_auth".into()),
                },
                &ui_peer,
            )
            .await;
        assert!(matches!(
            audit_resp,
            IpcResponse::AuditLogs { ref entries, .. } if !entries.is_empty()
        ));
    }

    #[tokio::test]
    async fn locking_already_running_app_immediately_suspends_and_resumes_on_unlock_or_remove() {
        let (engine, mock, _, _) = setup_engine(false, false);
        let ui_peer = trusted_ui_peer();

        // Simulate an app already open / sitting in System Tray BEFORE being locked.
        mock.running.lock().expect("lock").push(RunningProcess {
            pid: 9001,
            name: "telegram.exe".into(),
            exe_path: Some(r"C:\Users\Test\AppData\Roaming\Telegram Desktop\Telegram.exe".into()),
            package_family_name: None,
            icon_data_uri: None,
        });

        let admin_auth = AuthProof::Credential {
            credential: CredentialInput::Password {
                value: "MasterPassword#2026".into(),
            },
            totp_code: None,
        };

        let app = LockedApp {
            id: "win32:telegram.exe".into(),
            display_name: "Telegram".into(),
            kind: AppKind::Win32,
            exe_path: Some(r"C:\Users\Test\AppData\Roaming\Telegram Desktop\Telegram.exe".into()),
            exe_name: "telegram.exe".into(),
            package_family_name: None,
            aumid: None,
            group_id: None,
            enabled: true,
            custom_policy: None,
            icon_data_uri: None,
            sha256: None,
            pe_original_filename: None,
            stream_sensitive: false,
            created_at: Utc::now(),
        };

        let resp = engine
            .dispatch_request(
                IpcRequest::UpsertLockedApp {
                    auth: admin_auth.clone(),
                    app: app.clone(),
                },
                &ui_peer,
            )
            .await;
        assert!(matches!(resp, IpcResponse::Ok));

        // Already-running instance MUST be suspended and hidden immediately!
        assert!(mock.suspended.lock().expect("lock").contains(&9001));
        assert!(mock.hidden.lock().expect("lock").contains(&9001));

        // Disabling the lock rule must cleanly resume & restore the parked tray instance.
        let mut disabled_app = app.clone();
        disabled_app.enabled = false;
        let resp2 = engine
            .dispatch_request(
                IpcRequest::UpsertLockedApp {
                    auth: admin_auth,
                    app: disabled_app,
                },
                &ui_peer,
            )
            .await;
        assert!(matches!(resp2, IpcResponse::Ok));
        assert!(mock.resumed.lock().expect("lock").contains(&9001));
        assert!(mock.restored.lock().expect("lock").contains(&(9001 * 100)));
    }

    #[tokio::test]
    async fn repair_mode_closes_open_disallowed_apps_ignores_os_plumbing_and_deduplicates_bursts() {
        let (engine, mock, _, _) = setup_engine(false, false);
        let ui_peer = trusted_ui_peer();

        // Pre-existing desktop & background processes before enabling Repair Mode:
        {
            let mut running = mock.running.lock().expect("lock");
            // 1. Open disallowed GUI app (Chrome main + renderer child) -> MUST be closed!
            running.push(RunningProcess {
                pid: 4100,
                name: "chrome.exe".into(),
                exe_path: Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe".into()),
                package_family_name: None,
                icon_data_uri: None,
            });
            running.push(RunningProcess {
                pid: 4101,
                name: "chrome.exe".into(),
                exe_path: Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe".into()),
                package_family_name: None,
                icon_data_uri: None,
            });
            // 2. Open allowed app (notepad.exe) -> MUST stay alive!
            running.push(RunningProcess {
                pid: 4200,
                name: "notepad.exe".into(),
                exe_path: Some(r"C:\Windows\System32\notepad.exe".into()),
                package_family_name: None,
                icon_data_uri: None,
            });
            // 3. Open admin tool (taskmgr.exe) -> MUST be closed!
            running.push(RunningProcess {
                pid: 4300,
                name: "taskmgr.exe".into(),
                exe_path: Some(r"C:\Windows\System32\Taskmgr.exe".into()),
                package_family_name: None,
                icon_data_uri: None,
            });
            // 4. Windows OS background helper + Session 0 daemon -> MUST stay untouched!
            running.push(RunningProcess {
                pid: 4400,
                name: "dllhost.exe".into(),
                exe_path: Some(r"C:\Windows\System32\dllhost.exe".into()),
                package_family_name: None,
                icon_data_uri: None,
            });
            running.push(RunningProcess {
                pid: 4500,
                name: "wpn-grant.exe".into(),
                exe_path: Some(r"C:\Program Files (x86)\EaseUS\ENS\wpn-grant.exe".into()),
                package_family_name: None,
                icon_data_uri: None,
            });
        }
        mock.visible_pids
            .lock()
            .expect("lock")
            .extend([4100u32, 4200u32]);
        mock.session_ids.lock().expect("lock").insert(4500, 0);

        let admin_auth = AuthProof::Credential {
            credential: CredentialInput::Password {
                value: "MasterPassword#2026".into(),
            },
            totp_code: None,
        };
        let cfg = RepairModeConfig {
            preset: winlock_core::RepairModePreset::RepairDiagnostic,
            allowed_exe_names: vec!["notepad.exe".into()],
            block_system_tools: true,
        };

        let resp = engine
            .dispatch_request(
                IpcRequest::EnableRepairMode {
                    auth: admin_auth.clone(),
                    config: cfg,
                },
                &ui_peer,
            )
            .await;
        assert!(matches!(resp, IpcResponse::RepairModeStatus(ref s) if s.active));

        // Open disallowed Chrome (both main + child) and open Task Manager must be terminated!
        {
            let term = mock.terminated.lock().expect("lock");
            assert!(term.contains(&4100));
            assert!(term.contains(&4101));
            assert!(term.contains(&4300));
            // Allowed notepad, Windows dllhost, and Session 0 wpn-grant MUST NOT be terminated!
            assert!(!term.contains(&4200));
            assert!(!term.contains(&4400));
            assert!(!term.contains(&4500));
        }

        // Now simulate Windows background plumbing launching AFTER Repair Mode is active:
        mock.session_ids.lock().expect("lock").insert(5001, 0);
        engine
            .clone()
            .handle_process_started(
                5001,
                Some(r"C:\Windows\System32\SearchProtocolHost.exe".into()),
                "SearchProtocolHost.exe".into(),
                None,
            )
            .await;
        engine
            .clone()
            .handle_process_started(
                5002,
                Some(r"C:\Windows\System32\conhost.exe".into()),
                "conhost.exe".into(),
                None,
            )
            .await;
        engine
            .clone()
            .handle_process_started(
                5003,
                Some(r"C:\Windows\System32\dllhost.exe".into()),
                "dllhost.exe".into(),
                None,
            )
            .await;
        // Zero OS plumbing kills or blocked_attempts!
        {
            let term = mock.terminated.lock().expect("lock");
            assert!(!term.contains(&5001));
            assert!(!term.contains(&5002));
            assert!(!term.contains(&5003));
        }

        // Simulate user trying to launch Chrome spawning 4 child processes in 1 burst:
        for pid in 6001..=6004 {
            engine
                .clone()
                .handle_process_started(
                    pid,
                    Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe".into()),
                    "chrome.exe".into(),
                    None,
                )
                .await;
        }
        // ALL 4 Chrome PIDs must be terminated, but logged ONCE (deduplicated within 5s)!
        {
            let term = mock.terminated.lock().expect("lock");
            for pid in 6001..=6004 {
                assert!(term.contains(&pid));
            }
        }
        let status_resp = engine
            .dispatch_request(IpcRequest::GetRepairModeStatus, &ui_peer)
            .await;
        match status_resp {
            IpcResponse::RepairModeStatus(st) => {
                assert_eq!(st.blocked_attempts_count, 1);
            }
            other => panic!("unexpected status: {other:?}"),
        }
    }
}
