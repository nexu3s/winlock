use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tauri::{AppHandle, Emitter, Manager};
use tokio::sync::{Mutex, RwLock};
use tracing::{debug, info, warn};
use winlock_ipc::{
    IpcEvent, IpcRequest, IpcResponse, LockPromptPayload, PipeEventSubscriber, PipeRpcClient,
    DEFAULT_PIPE_NAME,
};

use crate::{overlay, tray};

/// Shared application state managed by Tauri.
pub struct AppState {
    pub pipe_name: String,
    rpc_client: Mutex<Option<PipeRpcClient>>,
    pub session_nonce: RwLock<Option<String>>,
    pub admin_token: RwLock<Option<String>>,
    pub pending_lock_prompts: RwLock<VecDeque<LockPromptPayload>>,
    pub overlay_affinity_excluded: AtomicBool,
    pub allow_exit: AtomicBool,
    pub close_to_tray: AtomicBool,
    pub main_window_visible: AtomicBool,
    pub service_connected: AtomicBool,
}

impl AppState {
    pub fn new() -> Self {
        let pipe_name = std::env::var("WINLOCK_PIPE")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                std::env::var("WINLOCK_PIPE_NAME")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            })
            .unwrap_or_else(|| DEFAULT_PIPE_NAME.to_string());

        Self {
            pipe_name,
            rpc_client: Mutex::new(None),
            session_nonce: RwLock::new(None),
            admin_token: RwLock::new(None),
            pending_lock_prompts: RwLock::new(VecDeque::new()),
            overlay_affinity_excluded: AtomicBool::new(false),
            allow_exit: AtomicBool::new(false),
            close_to_tray: AtomicBool::new(true),
            main_window_visible: AtomicBool::new(true),
            service_connected: AtomicBool::new(false),
        }
    }

    pub async fn send_request(&self, request: IpcRequest) -> Result<IpcResponse, String> {
        let mut guard = self.rpc_client.lock().await;

        if guard.is_none() {
            let client = PipeRpcClient::connect(&self.pipe_name).await.map_err(|e| {
                format!(
                    "Failed to connect to winlock-service ({}): {e}",
                    self.pipe_name
                )
            })?;
            *guard = Some(client);
        }

        let first_attempt = match guard.as_ref() {
            Some(client) => client.request(request.clone()).await,
            None => unreachable!(),
        };

        let response = match first_attempt {
            Ok(resp) => resp,
            Err(err) => {
                debug!(error = %err, "IPC request failed on cached pipe; reconnecting once");
                *guard = None;
                let client = PipeRpcClient::connect(&self.pipe_name).await.map_err(|e| {
                    format!("Service unavailable ({}): {e}", self.pipe_name)
                })?;
                let retry_res = client
                    .request(request)
                    .await
                    .map_err(|e| format!("IPC request failed after reconnect: {e}"))?;
                *guard = Some(client);
                retry_res
            }
        };

        match &response {
            IpcResponse::VaultInitialized { admin_token, .. } => {
                if !admin_token.trim().is_empty() {
                    *self.admin_token.write().await = Some(admin_token.clone());
                }
            }
            IpcResponse::AuthResult(res) => {
                if res.verified {
                    if let Some(tok) = &res.admin_token {
                        if !tok.trim().is_empty() {
                            *self.admin_token.write().await = Some(tok.clone());
                        }
                    }
                }
            }
            IpcResponse::Error { code, message } => {
                if code == "unauthenticated"
                    || code == "admin_token_expired"
                    || (code == "auth_failed" && message.to_lowercase().contains("token"))
                {
                    *self.admin_token.write().await = None;
                }
                return Err(format!("{code}: {message}"));
            }
            _ => {}
        }

        Ok(response)
    }

    pub async fn current_session_nonce(&self) -> Option<String> {
        self.session_nonce.read().await.clone()
    }

    pub async fn get_admin_token(&self) -> Option<String> {
        self.admin_token.read().await.clone()
    }

    pub async fn set_admin_token(&self, token: Option<String>) {
        *self.admin_token.write().await = token;
    }

    /// Push a `LockPromptPayload` onto the FIFO queue (deduplicating by `challenge_id`).
    /// Returns `(is_front, queue_len)`.
    pub async fn push_lock_prompt(&self, payload: LockPromptPayload) -> (bool, usize) {
        let mut queue = self.pending_lock_prompts.write().await;
        let challenge_id = payload.challenge_id.clone();
        if let Some(existing) = queue
            .iter_mut()
            .find(|p| p.challenge_id == challenge_id)
        {
            *existing = payload;
            let is_front = queue
                .front()
                .is_some_and(|f| f.challenge_id == challenge_id);
            return (is_front, queue.len());
        }
        queue.push_back(payload);
        (queue.len() == 1, queue.len())
    }

    pub async fn front_lock_prompt(&self) -> Option<LockPromptPayload> {
        self.pending_lock_prompts.read().await.front().cloned()
    }

    pub async fn all_lock_prompts(&self) -> Vec<LockPromptPayload> {
        self.pending_lock_prompts
            .read()
            .await
            .iter()
            .cloned()
            .collect()
    }

    /// Remove a specific `challenge_id` from the FIFO queue.
    /// Returns `(was_front, next_front)`.
    pub async fn remove_lock_prompt(
        &self,
        challenge_id: &str,
    ) -> (bool, Option<LockPromptPayload>) {
        let mut queue = self.pending_lock_prompts.write().await;
        let was_front = queue
            .front()
            .is_some_and(|f| f.challenge_id == challenge_id);
        queue.retain(|p| p.challenge_id != challenge_id);
        let next_front = queue.front().cloned();
        (was_front, next_front)
    }

    pub async fn pop_front_lock_prompt(
        &self,
    ) -> (Option<LockPromptPayload>, Option<LockPromptPayload>) {
        let mut queue = self.pending_lock_prompts.write().await;
        let popped = queue.pop_front();
        let next_front = queue.front().cloned();
        (popped, next_front)
    }

    pub fn is_service_connected(&self) -> bool {
        self.service_connected.load(Ordering::SeqCst)
    }
}

impl Default for AppState {
    fn default() -> Self {
        Self::new()
    }
}

/// Spawns a background Tokio task maintaining the dedicated `SubscribeEvents` Named Pipe stream.
pub fn spawn_event_subscriber(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        loop {
            let state = app.state::<Arc<AppState>>();
            let pipe_name = state.pipe_name.clone();

            match PipeEventSubscriber::connect(&pipe_name).await {
                Ok(mut subscriber) => {
                    let nonce = subscriber.session_nonce().to_string();
                    info!(pipe = %pipe_name, "Connected to winlock-service event stream");
                    *state.session_nonce.write().await = Some(nonce);
                    state.service_connected.store(true, Ordering::SeqCst);
                    let _ = app.emit("winlock://service-connection", true);

                    // Sync initial status and profiles for the tray menu.
                    if let Ok(IpcResponse::Status(status)) =
                        state.send_request(IpcRequest::GetStatus).await
                    {
                        let _ = app.emit("winlock://status-changed", &status);
                    }
                    if let Ok(IpcResponse::Profiles(profiles)) =
                        state.send_request(IpcRequest::ListProfiles).await
                    {
                        tray::refresh_tray_profiles(&app, &profiles);
                    }

                    loop {
                        match subscriber.next_event().await {
                            Ok(event) => handle_ipc_event(&app, &state, event).await,
                            Err(err) => {
                                warn!(error = %err, "Event subscriber stream disconnected");
                                break;
                            }
                        }
                    }
                }
                Err(err) => {
                    debug!(pipe = %pipe_name, error = %err, "winlock-service pipe unavailable; retrying");
                }
            }

            {
                let state = app.state::<Arc<AppState>>();
                *state.session_nonce.write().await = None;
                *state.admin_token.write().await = None;
                state.service_connected.store(false, Ordering::SeqCst);
            }
            let _ = app.emit("winlock://service-connection", false);
            tokio::time::sleep(Duration::from_millis(1500)).await;
        }
    });
}

async fn handle_ipc_event(app: &AppHandle, state: &Arc<AppState>, event: IpcEvent) {
    match event {
        IpcEvent::LockPrompt(payload) => {
            let (is_front, queue_len) = state.push_lock_prompt(payload.clone()).await;
            overlay::show_lock_overlay(app);
            if is_front {
                let _ = app.emit("winlock://lock-prompt", &payload);
            }
            let _ = app.emit("winlock://lock-queue-changed", queue_len);
        }
        IpcEvent::LockDismissed {
            challenge_id,
            reason,
        } => {
            let (was_front, next_front) = state.remove_lock_prompt(&challenge_id).await;
            let _ = app.emit(
                "winlock://lock-dismissed",
                serde_json::json!({
                    "challenge_id": challenge_id,
                    "reason": reason,
                }),
            );
            let queue_len = state.pending_lock_prompts.read().await.len();
            let _ = app.emit("winlock://lock-queue-changed", queue_len);

            if let Some(next) = next_front {
                overlay::show_lock_overlay(app);
                if was_front {
                    let _ = app.emit("winlock://lock-prompt", &next);
                }
            } else {
                overlay::hide_lock_overlay(app);
            }
        }
        IpcEvent::StatusChanged(status) => {
            let _ = app.emit("winlock://status-changed", &status);
            if let Ok(IpcResponse::Profiles(profiles)) =
                state.send_request(IpcRequest::ListProfiles).await
            {
                tray::refresh_tray_profiles(app, &profiles);
            }
        }
        IpcEvent::AuditRecorded(entry) => {
            let _ = app.emit("winlock://audit-recorded", &entry);
        }
        IpcEvent::StreamGuardChanged(status) => {
            let _ = app.emit("winlock://stream-guard-changed", &status);
        }
        IpcEvent::RepairModeChanged(status) => {
            let _ = app.emit("winlock://repair-mode-changed", &status);
        }
    }
}
