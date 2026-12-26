//! Dual-connection SDDL-protected Windows Named Pipe server, RPC client,
//! event stream subscriber, and peer process inspection.

use std::future::Future;
use std::os::windows::io::AsRawHandle;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient, NamedPipeServer};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, BOOL, ERROR_INSUFFICIENT_BUFFER, ERROR_PIPE_BUSY, HANDLE, HLOCAL, LocalFree,
};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    GetTokenInformation, TokenUser, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY,
    TOKEN_USER,
};
use windows::Win32::Storage::FileSystem::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
};
use windows::Win32::System::Pipes::{
    CreateNamedPipeW, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW,
    PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::error::{IpcError, IpcResult};
use crate::protocol::{
    read_frame, write_frame, IpcEnvelope, IpcEvent, IpcRequest, IpcResponse,
};

/// Default Windows Named Pipe path used by `winlock-service` and `winlock-ui`.
pub const DEFAULT_PIPE_NAME: &str = r"\\.\pipe\winlock-ipc";

const PIPE_BUFFER_SIZE: u32 = 65_536;
const PIPE_BUSY_RETRY_DELAY: Duration = Duration::from_millis(25);
const PIPE_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Discretionary ACL mode applied to the Named Pipe security descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipeSecurityMode {
    /// LocalSystem service mode: `SY` (Full), `BA` (Full), `IU` (Interactive Users RW).
    ServiceLocalSystem,
    /// Unprivileged `--dev` / test mode: `SY` (Full), `BA` (Full), current user SID (RW).
    CurrentUserOnly,
}

/// Verified peer process identity extracted from a connected Named Pipe handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientPeerInfo {
    pub pid: u32,
    pub exe_path: Option<String>,
}

struct LocalMemGuard(HLOCAL);

impl Drop for LocalMemGuard {
    fn drop(&mut self) {
        if !self.0 .0.is_null() {
            // SAFETY: `self.0` was allocated by `LocalAlloc` via Win32 security/SID APIs.
            unsafe {
                let _ = LocalFree(self.0);
            }
        }
    }
}

struct OwnedWin32Handle(HANDLE);

impl Drop for OwnedWin32Handle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0 .0.is_null() {
            // SAFETY: `self.0` is an owned Win32 kernel handle opened in this module.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

fn to_wide_null(value: &str) -> IpcResult<Vec<u16>> {
    if value.is_empty() || value.contains('\0') {
        return Err(IpcError::Protocol(
            "Win32 string cannot be empty or contain interior NUL bytes".into(),
        ));
    }
    Ok(value.encode_utf16().chain(std::iter::once(0)).collect())
}

fn current_process_user_sid_string() -> IpcResult<String> {
    // SAFETY: `GetCurrentProcess` returns a pseudo-handle that does not require closing.
    let process = unsafe { GetCurrentProcess() };
    let mut raw_token = HANDLE::default();
    // SAFETY: Valid current process pseudo-handle and output pointer.
    unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut raw_token) }
        .map_err(|e| IpcError::Security(format!("OpenProcessToken failed: {e}")))?;
    let token = OwnedWin32Handle(raw_token);

    let mut needed: u32 = 0;
    // SAFETY: Size probe call with `None` buffer and `0` length.
    let probe = unsafe { GetTokenInformation(token.0, TokenUser, None, 0, &mut needed) };
    if let Err(err) = probe {
        if err.code() != ERROR_INSUFFICIENT_BUFFER.to_hresult() || needed == 0 {
            return Err(IpcError::Security(format!(
                "GetTokenInformation(TokenUser size) failed: {err}"
            )));
        }
    }

    let word_count = (needed as usize).div_ceil(std::mem::size_of::<usize>());
    let mut buffer = vec![0usize; word_count.max(1)];
    // SAFETY: `buffer` is pointer-aligned and at least `needed` bytes long.
    unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            Some(buffer.as_mut_ptr().cast()),
            needed,
            &mut needed,
        )
    }
    .map_err(|e| IpcError::Security(format!("GetTokenInformation(TokenUser) failed: {e}")))?;

    // SAFETY: `GetTokenInformation(TokenUser)` initializes a `TOKEN_USER` at the start of `buffer`.
    let token_user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };

    let mut raw_sid = PWSTR::null();
    // SAFETY: `token_user.User.Sid` points into `buffer` and remains valid for this call.
    unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut raw_sid) }
        .map_err(|e| IpcError::Security(format!("ConvertSidToStringSidW failed: {e}")))?;
    let _sid_guard = LocalMemGuard(HLOCAL(raw_sid.0.cast()));

    // SAFETY: `raw_sid` is a NUL-terminated UTF-16 string allocated by `ConvertSidToStringSidW`.
    unsafe { raw_sid.to_string() }
        .map_err(|e| IpcError::Security(format!("invalid UTF-16 user SID: {e}")))
}

/// Build the SDDL DACL string for the given [`PipeSecurityMode`].
pub fn build_sddl_string(mode: PipeSecurityMode) -> IpcResult<String> {
    match mode {
        PipeSecurityMode::ServiceLocalSystem => {
            Ok("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)".to_string())
        }
        PipeSecurityMode::CurrentUserOnly => {
            let sid = current_process_user_sid_string()?;
            Ok(format!("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{sid})"))
        }
    }
}

/// Create a new overlapped Windows Named Pipe server instance protected by an SDDL ACL.
///
/// Must be called inside a Tokio runtime context because `NamedPipeServer::from_raw_handle`
/// registers the pipe handle with Tokio's I/O reactor.
pub fn create_secure_pipe_instance(
    pipe_name: &str,
    mode: PipeSecurityMode,
    first_instance: bool,
) -> IpcResult<NamedPipeServer> {
    let pipe_wide = to_wide_null(pipe_name)?;
    let sddl = build_sddl_string(mode)?;
    let sddl_wide = to_wide_null(&sddl)?;

    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `sddl_wide` is NUL-terminated UTF-16; `sd` receives a `LocalAlloc`-allocated descriptor.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl_wide.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
    }
    .map_err(|e| {
        IpcError::Security(format!(
            "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {e}"
        ))
    })?;
    let _sd_guard = LocalMemGuard(HLOCAL(sd.0));

    let sa = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: sd.0,
        bInheritHandle: BOOL(0),
    };

    let open_mode = if first_instance {
        PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE
    } else {
        PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED
    };
    let pipe_mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_REJECT_REMOTE_CLIENTS;

    // SAFETY: `pipe_wide` is NUL-terminated UTF-16 and `sa` points to a valid `SECURITY_ATTRIBUTES`
    // whose `SECURITY_DESCRIPTOR` outlives `CreateNamedPipeW`.
    let raw_handle = unsafe {
        CreateNamedPipeW(
            PCWSTR(pipe_wide.as_ptr()),
            open_mode,
            pipe_mode,
            PIPE_UNLIMITED_INSTANCES,
            PIPE_BUFFER_SIZE,
            PIPE_BUFFER_SIZE,
            0,
            Some(&sa),
        )
    };

    if raw_handle.is_invalid() {
        return Err(IpcError::Win32(windows::core::Error::from_win32()));
    }

    // SAFETY: `raw_handle` is a valid newly created overlapped Named Pipe server handle.
    let server = unsafe { NamedPipeServer::from_raw_handle(raw_handle.0) }?;
    Ok(server)
}

fn query_process_exe_path(pid: u32) -> Option<String> {
    // SAFETY: Standard Win32 query handle open for `pid`.
    let raw_proc = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let proc_handle = OwnedWin32Handle(raw_proc);

    let mut cap = 1024usize;
    loop {
        let mut buf = vec![0u16; cap];
        let mut len = u32::try_from(cap).unwrap_or(u32::MAX);
        // SAFETY: `buf` has `cap` writable UTF-16 code units and `len` is initialized to `cap`.
        match unsafe {
            QueryFullProcessImageNameW(
                proc_handle.0,
                PROCESS_NAME_WIN32,
                PWSTR(buf.as_mut_ptr()),
                &mut len,
            )
        } {
            Ok(()) => return String::from_utf16(&buf[..len as usize]).ok(),
            Err(err) if err.code() == ERROR_INSUFFICIENT_BUFFER.to_hresult() && cap < 32_768 => {
                cap *= 2;
            }
            Err(_) => return None,
        }
    }
}

/// Inspect the connected Named Pipe client's PID and executable image path.
pub fn inspect_client_peer(server: &NamedPipeServer) -> IpcResult<ClientPeerInfo> {
    let pipe_handle = HANDLE(server.as_raw_handle());
    let mut pid: u32 = 0;
    // SAFETY: `pipe_handle` is borrowed from a live `NamedPipeServer`.
    unsafe { GetNamedPipeClientProcessId(pipe_handle, &mut pid) }?;
    let exe_path = query_process_exe_path(pid);
    Ok(ClientPeerInfo { pid, exe_path })
}

/// Multi-instance overlapped Named Pipe server supporting concurrent RPC and event connections.
pub struct PipeServer {
    pipe_name: String,
    mode: PipeSecurityMode,
    first_instance: NamedPipeServer,
}

impl PipeServer {
    /// Bind the initial SDDL-protected pipe instance with `FILE_FLAG_FIRST_PIPE_INSTANCE`.
    pub fn bind(pipe_name: impl Into<String>, mode: PipeSecurityMode) -> IpcResult<Self> {
        let pipe_name = pipe_name.into();
        let first_instance = create_secure_pipe_instance(&pipe_name, mode, true)?;
        Ok(Self {
            pipe_name,
            mode,
            first_instance,
        })
    }

    /// Name of the bound pipe.
    #[must_use]
    pub fn pipe_name(&self) -> &str {
        &self.pipe_name
    }

    /// Security mode applied to pipe instances.
    #[must_use]
    pub const fn mode(&self) -> PipeSecurityMode {
        self.mode
    }

    /// Run the multi-instance accept loop indefinitely, spawning `handler` per connected peer.
    pub async fn serve<F, Fut>(self, handler: F) -> IpcResult<()>
    where
        F: Fn(NamedPipeServer, ClientPeerInfo) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let (_tx, rx) = tokio::sync::watch::channel(false);
        self.serve_with_shutdown(rx, handler).await
    }

    /// Run the multi-instance accept loop until `shutdown` transitions to `true`.
    pub async fn serve_with_shutdown<F, Fut>(
        self,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
        handler: F,
    ) -> IpcResult<()>
    where
        F: Fn(NamedPipeServer, ClientPeerInfo) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let handler = Arc::new(handler);
        let mut pending = self.first_instance;

        loop {
            if *shutdown.borrow() {
                return Ok(());
            }

            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return Ok(());
                    }
                }
                connect_res = pending.connect() => {
                    if let Err(err) = connect_res {
                        tracing::warn!(
                            error = %err,
                            "named pipe client connect failed; recreating listening instance"
                        );
                        drop(pending);
                        let Some(next_instance) = Self::recreate_instance_with_backoff(
                            &self.pipe_name,
                            self.mode,
                            &mut shutdown,
                        )
                        .await?
                        else {
                            return Ok(());
                        };
                        pending = next_instance;
                        continue;
                    }

                    let connected = pending;
                    // Create the next listening instance BEFORE spawning the handler so
                    // concurrent RPC + event-stream clients never hit ERROR_FILE_NOT_FOUND.
                    let Some(next_instance) = Self::recreate_instance_with_backoff(
                        &self.pipe_name,
                        self.mode,
                        &mut shutdown,
                    )
                    .await?
                    else {
                        return Ok(());
                    };
                    pending = next_instance;

                    let peer = match inspect_client_peer(&connected) {
                        Ok(info) => info,
                        Err(err) => {
                            tracing::warn!(error = %err, "failed to inspect connected pipe peer");
                            continue;
                        }
                    };

                    let handler = Arc::clone(&handler);
                    tokio::spawn(async move {
                        handler(connected, peer).await;
                    });
                }
            }
        }
    }

    async fn recreate_instance_with_backoff(
        pipe_name: &str,
        mode: PipeSecurityMode,
        shutdown: &mut tokio::sync::watch::Receiver<bool>,
    ) -> IpcResult<Option<NamedPipeServer>> {
        let mut attempts = 0u32;
        loop {
            match create_secure_pipe_instance(pipe_name, mode, false) {
                Ok(instance) => return Ok(Some(instance)),
                Err(err) => {
                    attempts += 1;
                    if attempts >= 5 {
                        return Err(err);
                    }
                    tracing::warn!(
                        attempt = attempts,
                        error = %err,
                        "failed to recreate named pipe instance; retrying"
                    );
                    tokio::select! {
                        changed = shutdown.changed() => {
                            if changed.is_err() || *shutdown.borrow() {
                                return Ok(None);
                            }
                        }
                        () = tokio::time::sleep(Duration::from_millis(50)) => {}
                    }
                }
            }
        }
    }
}

async fn connect_pipe_client(pipe_name: &str) -> IpcResult<NamedPipeClient> {
    let busy_err = i32::try_from(ERROR_PIPE_BUSY.0).ok();
    let deadline = tokio::time::Instant::now() + PIPE_CONNECT_TIMEOUT;

    loop {
        match ClientOptions::new().open(pipe_name) {
            Ok(client) => return Ok(client),
            Err(err) if err.raw_os_error() == busy_err => {
                if tokio::time::Instant::now() >= deadline {
                    return Err(IpcError::Io(err));
                }
                tokio::time::sleep(PIPE_BUSY_RETRY_DELAY).await;
            }
            Err(err) => return Err(IpcError::Io(err)),
        }
    }
}

/// RPC Named Pipe client sending typed `IpcRequest`s and awaiting matching `IpcResponse`s.
pub struct PipeRpcClient {
    pipe_name: String,
    stream: tokio::sync::Mutex<Option<NamedPipeClient>>,
    next_id: AtomicU64,
}

impl PipeRpcClient {
    /// Connect to `pipe_name`, retrying automatically if all server instances are temporarily busy.
    pub async fn connect(pipe_name: impl Into<String>) -> IpcResult<Self> {
        let pipe_name = pipe_name.into();
        let client = connect_pipe_client(&pipe_name).await?;
        Ok(Self {
            pipe_name,
            stream: tokio::sync::Mutex::new(Some(client)),
            next_id: AtomicU64::new(1),
        })
    }

    /// Pipe path this client targets.
    #[must_use]
    pub fn pipe_name(&self) -> &str {
        &self.pipe_name
    }

    /// Send a single `IpcRequest` and await the corresponding `IpcResponse`.
    pub async fn request(&self, payload: IpcRequest) -> IpcResult<IpcResponse> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let envelope = IpcEnvelope::Request { id, payload };

        let mut guard = self.stream.lock().await;
        let (mut client, reused) = match guard.take() {
            Some(c) => (c, true),
            None => (connect_pipe_client(&self.pipe_name).await?, false),
        };

        if let Err(err) = write_frame(&mut client, &envelope).await {
            if reused && matches!(err, IpcError::PipeClosed) {
                client = connect_pipe_client(&self.pipe_name).await?;
                write_frame(&mut client, &envelope).await?;
            } else {
                return Err(err);
            }
        }

        let response = read_frame(&mut client).await?;
        *guard = Some(client);

        match response {
            IpcEnvelope::Response {
                id: resp_id,
                payload,
            } => {
                if resp_id != id {
                    return Err(IpcError::Protocol(format!(
                        "mismatched IPC response id: expected {id}, got {resp_id}"
                    )));
                }
                Ok(payload)
            }
            other => Err(IpcError::Protocol(format!(
                "expected RPC response envelope, got {other:?}"
            ))),
        }
    }
}

/// Dedicated persistent Named Pipe client subscribed to server-pushed [`IpcEvent`]s.
pub struct PipeEventSubscriber {
    client: NamedPipeClient,
    session_nonce: String,
}

impl PipeEventSubscriber {
    /// Connect a dedicated pipe stream, send `SubscribeEvents`, and await `Subscribed`.
    pub async fn connect(pipe_name: impl AsRef<str>) -> IpcResult<Self> {
        let mut client = connect_pipe_client(pipe_name.as_ref()).await?;
        let req = IpcEnvelope::Request {
            id: 1,
            payload: IpcRequest::SubscribeEvents,
        };
        write_frame(&mut client, &req).await?;

        match read_frame(&mut client).await? {
            IpcEnvelope::Response {
                id: 1,
                payload: IpcResponse::Subscribed { session_nonce },
            } => Ok(Self {
                client,
                session_nonce,
            }),
            IpcEnvelope::Response {
                payload: IpcResponse::Error { code, message },
                ..
            } => Err(IpcError::Protocol(format!(
                "SubscribeEvents rejected ({code}): {message}"
            ))),
            other => Err(IpcError::Protocol(format!(
                "unexpected SubscribeEvents handshake response: {other:?}"
            ))),
        }
    }

    /// Server-assigned session nonce associated with this event subscription.
    #[must_use]
    pub fn session_nonce(&self) -> &str {
        &self.session_nonce
    }

    /// Read the next server-pushed [`IpcEvent`].
    pub async fn next_event(&mut self) -> IpcResult<IpcEvent> {
        match read_frame(&mut self.client).await? {
            IpcEnvelope::Event { event } => Ok(event),
            other => Err(IpcError::Protocol(format!(
                "expected event envelope, got {other:?}"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::sync::{broadcast, watch};
    use uuid::Uuid;

    use super::*;
    use crate::protocol::{AuthMethod, LockPromptPayload, PatternGridSize, ServiceStatus};

    fn unique_test_pipe_name() -> String {
        format!(r"\\.\pipe\winlock-test-{}", Uuid::new_v4())
    }

    #[test]
    fn build_sddl_string_produces_expected_acls() {
        let service_sddl =
            build_sddl_string(PipeSecurityMode::ServiceLocalSystem).expect("service SDDL");
        assert_eq!(service_sddl, "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)");

        let user_sddl =
            build_sddl_string(PipeSecurityMode::CurrentUserOnly).expect("current-user SDDL");
        assert!(user_sddl.starts_with("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;S-1-5-"));
        assert!(user_sddl.ends_with(')'));
    }

    #[tokio::test]
    async fn live_pipe_rpc_peer_inspection_and_concurrent_event_subscription() {
        let pipe_name = unique_test_pipe_name();
        let server =
            PipeServer::bind(&pipe_name, PipeSecurityMode::CurrentUserOnly).expect("bind pipe");
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (event_tx, _) = broadcast::channel::<IpcEvent>(16);
        let event_tx_srv = event_tx.clone();
        let expected_pid = std::process::id();

        let server_task = tokio::spawn(async move {
            server
                .serve_with_shutdown(shutdown_rx, move |mut conn, peer| {
                    let event_tx = event_tx_srv.clone();
                    async move {
                        assert_eq!(peer.pid, expected_pid);
                        assert!(peer.exe_path.is_some());

                        loop {
                            let req = match read_frame(&mut conn).await {
                                Ok(IpcEnvelope::Request { id, payload }) => (id, payload),
                                Ok(_) | Err(IpcError::PipeClosed) => break,
                                Err(err) => panic!("unexpected server read error: {err}"),
                            };

                            match req.1 {
                                IpcRequest::Ping => {
                                    let resp = IpcEnvelope::Response {
                                        id: req.0,
                                        payload: IpcResponse::Pong {
                                            version: "0.1.0".into(),
                                            dev_mode: true,
                                        },
                                    };
                                    write_frame(&mut conn, &resp)
                                        .await
                                        .expect("write Pong");
                                }
                                IpcRequest::GetStatus => {
                                    let resp = IpcEnvelope::Response {
                                        id: req.0,
                                        payload: IpcResponse::Status(ServiceStatus {
                                            initialized: true,
                                            protection_active: true,
                                            paused_until: None,
                                            active_profile_id: Some("default".into()),
                                            locked_app_count: 2,
                                            active_session_count: 0,
                                            monitor_backend: "dev_fallback_wmi_polling".into(),
                                            hello_available: false,
                                            brute_force_locked_until: None,
                                            stream_guard_armed: false,
                                            repair_mode_active: false,
                                        }),
                                    };
                                    write_frame(&mut conn, &resp)
                                        .await
                                        .expect("write Status");
                                }
                                IpcRequest::SubscribeEvents => {
                                    let mut rx = event_tx.subscribe();
                                    let ack = IpcEnvelope::Response {
                                        id: req.0,
                                        payload: IpcResponse::Subscribed {
                                            session_nonce: "test-nonce-123".into(),
                                        },
                                    };
                                    write_frame(&mut conn, &ack)
                                        .await
                                        .expect("write Subscribed");

                                    while let Ok(event) = rx.recv().await {
                                        let env = IpcEnvelope::Event { event };
                                        if write_frame(&mut conn, &env).await.is_err() {
                                            break;
                                        }
                                    }
                                    break;
                                }
                                other => panic!("unexpected request in test: {other:?}"),
                            }
                        }
                    }
                })
                .await
                .expect("server exits cleanly");
        });

        // 1. Connect dedicated event subscriber first.
        let mut subscriber = PipeEventSubscriber::connect(&pipe_name)
            .await
            .expect("subscribe events");
        assert_eq!(subscriber.session_nonce(), "test-nonce-123");

        // 2. Simultaneously use RPC client without interfering with event stream.
        let rpc = PipeRpcClient::connect(&pipe_name)
            .await
            .expect("connect RPC client");
        let pong = rpc.request(IpcRequest::Ping).await.expect("Ping RPC");
        assert_eq!(
            pong,
            IpcResponse::Pong {
                version: "0.1.0".into(),
                dev_mode: true,
            }
        );

        // 3. Push an event while RPC is also active.
        let prompt = IpcEvent::LockPrompt(LockPromptPayload {
            challenge_id: "ch-live-1".into(),
            app_id: "notepad".into(),
            app_name: "Notepad".into(),
            exe_name: "notepad.exe".into(),
            icon_data_uri: None,
            pids: vec![expected_pid],
            allowed_methods: vec![AuthMethod::Password, AuthMethod::Pin],
            require_totp_2fa: false,
            pin_scramble: false,
            pattern_grid: PatternGridSize::Grid3x3,
            pattern_stealth: false,
            hello_available: false,
            lockout_remaining_secs: 0,
            timeout_secs: 120,
        });
        event_tx.send(prompt.clone()).expect("broadcast event");

        // Concurrent RPC call while event sits in subscriber pipe buffer.
        let status = rpc
            .request(IpcRequest::GetStatus)
            .await
            .expect("GetStatus RPC");
        assert!(matches!(
            status,
            IpcResponse::Status(ServiceStatus {
                initialized: true,
                locked_app_count: 2,
                ..
            })
        ));

        let received_event = subscriber.next_event().await.expect("receive event");
        assert_eq!(received_event, prompt);

        // 4. Simulate an immediate client connect+drop abort (writes nothing and closes)
        //    and verify the server stays alive for subsequent RPC calls.
        let aborted_client = connect_pipe_client(&pipe_name)
            .await
            .expect("open aborted client");
        drop(aborted_client);

        // 5. Verify a second concurrent RPC client can still connect & talk cleanly.
        let rpc2 = PipeRpcClient::connect(&pipe_name)
            .await
            .expect("second RPC client");
        let pong2 = rpc2.request(IpcRequest::Ping).await.expect("Ping RPC 2");
        assert!(matches!(pong2, IpcResponse::Pong { .. }));

        drop(subscriber);
        drop(rpc);
        drop(rpc2);
        drop(event_tx);
        let _ = shutdown_tx.send(true);
        let _ = server_task.await;
    }
}
