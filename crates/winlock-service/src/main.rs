//! WinLock guard service (`--service`), unprivileged dev daemon (`--dev`),
//! and Windows Service installer/uninstaller (`--install` / `--uninstall`).

mod engine;
mod installer;
mod state;

use std::ffi::{c_void, OsString};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::thread::JoinHandle;
use std::time::Duration;

use clap::Parser;
use tokio::sync::{mpsc, watch};
use tracing::{error, info, warn};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::RemoteDesktop::{
    WTSRegisterSessionNotification, WTSUnRegisterSessionNotification, NOTIFY_FOR_THIS_SESSION,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW,
    GetWindowLongPtrW, PostMessageW, PostQuitMessage, RegisterClassW, SetWindowLongPtrW,
    TranslateMessage, GWLP_USERDATA, HWND_MESSAGE, MSG, PBT_APMSUSPEND, WINDOW_EX_STYLE,
    WINDOW_STYLE, WM_CLOSE, WM_POWERBROADCAST, WM_WTSSESSION_CHANGE, WNDCLASSW, WTS_SESSION_LOCK,
};
use windows_service::service::{
    PowerEventParam, ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState,
    ServiceStatus, ServiceType, SessionChangeReason,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::{define_windows_service, service_dispatcher};
use zeroize::Zeroizing;

use winlock_core::{
    AuditEventKind, AuditOutcome, DpapiScope, MasterKey, Vault, VAULT_DPAPI_ENTROPY,
};
use winlock_ipc::{PipeSecurityMode, PipeServer, DEFAULT_PIPE_NAME};
use winlock_windows::{
    check_hello_availability, harden_current_process_dacl, hide_process_windows,
    is_process_minimized, list_visible_window_pids, restore_process_windows, start_process_monitor,
    unprotect_bytes,
};

use crate::engine::{ServiceEngine, SessionPowerEvent};
use crate::installer::{
    install_service, restrict_service_data_dir_dacl, stop_service_if_running, uninstall_service,
    SERVICE_NAME,
};
use crate::state::RuntimeState;

#[derive(Debug, Clone)]
struct ServiceLaunchConfig {
    pipe_name: String,
    data_dir: PathBuf,
}

static SERVICE_LAUNCH_CONFIG: OnceLock<ServiceLaunchConfig> = OnceLock::new();

#[derive(Debug, Parser)]
#[command(
    name = "winlock-service",
    version,
    about = "WinLock Windows Guard Service and development daemon"
)]
struct Cli {
    /// Run as a Windows Service under the Service Control Manager (SCM).
    #[arg(long, conflicts_with_all = ["dev", "install", "uninstall"])]
    service: bool,

    /// Run as an interactive foreground daemon for unprivileged local development.
    #[arg(long, conflicts_with_all = ["service", "install", "uninstall"])]
    dev: bool,

    /// Register WinLockService with SCM (LocalSystem, AutoStart, recovery actions, hardened DACL).
    #[arg(long, conflicts_with_all = ["service", "dev", "uninstall"])]
    install: bool,

    /// Stop and unregister WinLockService from SCM.
    #[arg(long, conflicts_with_all = ["service", "dev", "install", "stop"])]
    uninstall: bool,

    /// Stop WinLockService cleanly if running (used by installer prior to binary upgrade).
    #[arg(long, conflicts_with_all = ["service", "dev", "install", "uninstall"])]
    stop: bool,

    /// Named Pipe endpoint path.
    #[arg(long, env = "WINLOCK_PIPE_NAME", default_value = DEFAULT_PIPE_NAME)]
    pipe: String,

    /// Directory storing `vault.db` (defaults to %ProgramData%\WinLock or %LOCALAPPDATA%\WinLock).
    #[arg(long)]
    data_dir: Option<PathBuf>,

    /// Internal Session-1 helper: hide visible windows of PID and print comma-separated HWNDs.
    #[arg(long, hide = true)]
    session_hide_pid: Option<u32>,

    /// Internal Session-1 helper: restore comma-separated HWNDs.
    #[arg(long, hide = true)]
    session_restore_hwnds: Option<String>,

    /// Internal Session-1 helper: check whether PID's windows are minimized (prints 1 or 0).
    #[arg(long, hide = true)]
    session_is_minimized: Option<u32>,

    /// Internal Session-1 helper: list comma-separated PIDs owning visible top-level windows.
    #[arg(long, hide = true)]
    session_visible_pids: bool,
}

fn init_tracing() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true)
        .try_init();
}

/// Resolve the data directory holding `vault.db` for service (`%ProgramData%\WinLock`)
/// or dev (`%LOCALAPPDATA%\WinLock`) mode unless explicitly overridden.
#[must_use]
pub fn resolve_data_dir(dev_mode: bool, explicit: Option<&Path>) -> PathBuf {
    if let Some(dir) = explicit {
        return dir.to_path_buf();
    }
    if dev_mode {
        std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join("WinLock")
    } else {
        std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
            .join("WinLock")
    }
}

/// Open `vault.db`, verify `vault_meta["dpapi_scope"]` matches `expected_scope`, unwrap the
/// `MasterKey` with DPAPI (`VAULT_DPAPI_ENTROPY`), and unlock the [`Vault`].
pub fn open_and_unlock_vault(
    vault_path: &Path,
    expected_scope: DpapiScope,
) -> Result<Vault, String> {
    let mut vault = Vault::open_or_create(vault_path)
        .map_err(|e| format!("failed to open vault at {}: {e}", vault_path.display()))?;

    let initialized = vault
        .is_initialized()
        .map_err(|e| format!("failed to inspect vault initialization state: {e}"))?;
    if !initialized {
        info!(
            vault = %vault_path.display(),
            scope = expected_scope.as_str(),
            "vault not yet initialized; awaiting InitializeVault RPC"
        );
        return Ok(vault);
    }

    let stored_scope = vault
        .stored_dpapi_scope()
        .map_err(|e| format!("failed to read vault dpapi_scope: {e}"))?
        .ok_or_else(|| "vault is missing dpapi_scope metadata".to_string())?;

    if stored_scope != expected_scope {
        return Err(format!(
            "DPAPI scope mismatch for {}: running mode expects '{}', vault was initialized for '{}'",
            vault_path.display(),
            expected_scope.as_str(),
            stored_scope.as_str()
        ));
    }

    let wrapped = vault
        .stored_wrapped_master_key()
        .map_err(|e| format!("failed to read wrapped_master_key: {e}"))?
        .ok_or_else(|| "vault is missing wrapped_master_key".to_string())?;

    let raw_key = Zeroizing::new(
        unprotect_bytes(&wrapped, VAULT_DPAPI_ENTROPY)
            .map_err(|e| format!("DPAPI unprotect_bytes failed: {e}"))?,
    );
    let master_key =
        MasterKey::from_bytes(&raw_key).map_err(|e| format!("invalid unwrapped MasterKey: {e}"))?;

    vault
        .unlock_with_master_key(master_key, expected_scope)
        .map_err(|e| format!("vault unlock_with_master_key failed: {e}"))?;

    info!(
        vault = %vault_path.display(),
        scope = expected_scope.as_str(),
        "vault unlocked cleanly"
    );
    Ok(vault)
}

fn run_runtime(
    dev_mode: bool,
    pipe_name: String,
    data_dir: PathBuf,
    shutdown_rx: watch::Receiver<bool>,
    session_rx: mpsc::UnboundedReceiver<SessionPowerEvent>,
    on_ready: Option<Box<dyn FnOnce() + Send>>,
) -> Result<(), String> {
    let dpapi_scope = if dev_mode {
        DpapiScope::CurrentUser
    } else {
        DpapiScope::LocalMachine
    };
    let pipe_mode = if dev_mode {
        PipeSecurityMode::CurrentUserOnly
    } else {
        PipeSecurityMode::ServiceLocalSystem
    };

    let vault_path = data_dir.join("vault.db");
    if !dev_mode {
        std::fs::create_dir_all(&data_dir).map_err(|e| {
            format!(
                "failed to create service data directory {}: {e}",
                data_dir.display()
            )
        })?;
        restrict_service_data_dir_dacl(&data_dir).map_err(|e| {
            format!(
                "failed to restrict DACL on service data directory {}: {e}",
                data_dir.display()
            )
        })?;
    }

    let vault = open_and_unlock_vault(&vault_path, dpapi_scope)?;
    if !dev_mode && vault_path.exists() {
        restrict_service_data_dir_dacl(&vault_path).map_err(|e| {
            format!(
                "failed to restrict DACL on service vault {}: {e}",
                vault_path.display()
            )
        })?;
    }

    let hello_available = check_hello_availability().is_available();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("failed to build Tokio runtime: {e}"))?;

    runtime.block_on(async move {
        let mut monitor = start_process_monitor(dev_mode)
            .map_err(|e| format!("failed to start process monitor: {e}"))?;
        let monitor_backend = monitor.backend.as_str().to_string();

        let pipe_server = PipeServer::bind(&pipe_name, pipe_mode)
            .map_err(|e| format!("failed to bind named pipe '{pipe_name}': {e}"))?;

        let mut state = RuntimeState::new(
            dev_mode,
            dpapi_scope,
            vault,
            monitor_backend.clone(),
            hello_available,
        );

        // Restore persisted Repair Mode lockdown across Windows reboots / service restarts.
        if state.vault.is_unlocked() {
            if let Ok(settings) = state.vault.get_settings() {
                if settings.repair_mode_active {
                    state.repair_mode_active = true;
                    state.repair_mode_config = settings.repair_mode_defaults;
                    state.repair_mode_started_at = settings
                        .repair_mode_started_at
                        .or_else(|| Some(chrono::Utc::now()));
                }
            }
        }

        if state.vault.is_unlocked() {
            let _ = state.record_and_broadcast_audit(
                AuditEventKind::ServiceStarted,
                if dev_mode {
                    "winlock-dev"
                } else {
                    SERVICE_NAME
                },
                AuditOutcome::Info,
                serde_json::json!({
                    "dev_mode": dev_mode,
                    "monitor_backend": monitor_backend,
                    "pipe": pipe_name,
                }),
            );
        }

        let engine = ServiceEngine::new(state);
        info!(
            dev_mode,
            pipe = %pipe_name,
            vault = %vault_path.display(),
            backend = %monitor_backend,
            hello_available,
            "winlock-service runtime started"
        );

        if let Some(cb) = on_ready {
            cb();
        }

        let pipe_engine = Arc::clone(&engine);
        let pipe_shutdown = shutdown_rx.clone();
        let pipe_fut = pipe_server.serve_with_shutdown(pipe_shutdown, move |conn, peer| {
            let engine = Arc::clone(&pipe_engine);
            async move {
                engine.handle_pipe_connection(conn, peer).await;
            }
        });

        let bg_engine = Arc::clone(&engine);
        let bg_fut = bg_engine.run_background_loops(&mut monitor.receiver, session_rx, shutdown_rx);

        let (pipe_res, ()) = tokio::join!(pipe_fut, bg_fut);

        // Resume & restore any suspended/parked user processes before exiting so stopping or
        // upgrading WinLockService never leaves applications frozen in memory.
        engine.resume_all_on_shutdown().await;

        {
            let mut st = engine.state.lock().await;
            if st.vault.is_unlocked() {
                let _ = st.record_and_broadcast_audit(
                    AuditEventKind::ServiceStopped,
                    if dev_mode {
                        "winlock-dev"
                    } else {
                        SERVICE_NAME
                    },
                    AuditOutcome::Info,
                    serde_json::json!({ "dev_mode": dev_mode }),
                );
            }
        }

        tokio::task::spawn_blocking(move || monitor.shutdown())
            .await
            .map_err(|e| format!("process monitor shutdown panicked: {e}"))?;

        pipe_res.map_err(|e| format!("pipe server error: {e}"))
    })
}

// ---------------------------------------------------------------------------
// Windows Service Control Manager (SCM) Mode (`--service`)
// ---------------------------------------------------------------------------

define_windows_service!(ffi_winlock_service_main, winlock_service_main);

fn winlock_service_main(_arguments: Vec<OsString>) {
    if let Err(err) = run_scm_service() {
        error!(error = %err, "WinLockService terminated with error");
    }
}

fn run_scm_service() -> Result<(), String> {
    let cfg = SERVICE_LAUNCH_CONFIG
        .get()
        .cloned()
        .unwrap_or_else(|| ServiceLaunchConfig {
            pipe_name: DEFAULT_PIPE_NAME.to_string(),
            data_dir: resolve_data_dir(false, None),
        });

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (session_tx, session_rx) = mpsc::unbounded_channel();

    let status_handle =
        service_control_handler::register(SERVICE_NAME, move |control_event| match control_event {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                let _ = shutdown_tx.send(true);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::SessionChange(param) => {
                if param.reason == SessionChangeReason::SessionLock {
                    let _ = session_tx.send(SessionPowerEvent::WorkstationLocked);
                }
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::PowerEvent(param) => {
                if matches!(param, PowerEventParam::Suspend) {
                    let _ = session_tx.send(SessionPowerEvent::SystemSuspend);
                }
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        })
        .map_err(|e| format!("service_control_handler::register failed: {e}"))?;

    status_handle
        .set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::StartPending,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::from_secs(10),
            process_id: None,
        })
        .map_err(|e| format!("set_service_status(StartPending) failed: {e}"))?;

    let running_handle = status_handle;
    let on_ready: Box<dyn FnOnce() + Send> = Box::new(move || {
        if let Err(err) = running_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Running,
            controls_accepted: ServiceControlAccept::STOP
                | ServiceControlAccept::SHUTDOWN
                | ServiceControlAccept::SESSION_CHANGE
                | ServiceControlAccept::POWER_EVENT,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        }) {
            error!(error = %err, "failed to report ServiceState::Running");
        }
    });

    let run_res = run_runtime(
        false,
        cfg.pipe_name,
        cfg.data_dir,
        shutdown_rx,
        session_rx,
        Some(on_ready),
    );

    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::StopPending,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::from_secs(5),
        process_id: None,
    });

    let exit_code = if run_res.is_ok() {
        ServiceExitCode::Win32(0)
    } else {
        ServiceExitCode::Win32(1)
    };
    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code,
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    });

    run_res
}

// ---------------------------------------------------------------------------
// Dev Foreground Mode (`--dev`) + Hidden HWND_MESSAGE Session/Power Listener
// ---------------------------------------------------------------------------

struct DevSessionWindowGuard {
    hwnd_raw: isize,
    thread: Option<JoinHandle<()>>,
}

impl Drop for DevSessionWindowGuard {
    fn drop(&mut self) {
        if self.hwnd_raw != 0 {
            let hwnd = HWND(self.hwnd_raw as *mut c_void);
            // SAFETY: `hwnd` is the message-only window created by `spawn_dev_session_listener`.
            unsafe {
                let _ = PostMessageW(hwnd, WM_CLOSE, WPARAM(0), LPARAM(0));
            }
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

unsafe fn send_session_event_from_hwnd(hwnd: HWND, event: SessionPowerEvent) {
    let ptr =
        GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const mpsc::UnboundedSender<SessionPowerEvent>;
    if !ptr.is_null() {
        let tx = &*ptr;
        let _ = tx.send(event);
    }
}

unsafe extern "system" fn dev_session_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_WTSSESSION_CHANGE => {
            if wparam.0 as u32 == WTS_SESSION_LOCK {
                send_session_event_from_hwnd(hwnd, SessionPowerEvent::WorkstationLocked);
            }
            LRESULT(0)
        }
        WM_POWERBROADCAST => {
            if wparam.0 as u32 == PBT_APMSUSPEND {
                send_session_event_from_hwnd(hwnd, SessionPowerEvent::SystemSuspend);
            }
            LRESULT(1)
        }
        WM_CLOSE => {
            let _ = WTSUnRegisterSessionNotification(hwnd);
            let _ = DestroyWindow(hwnd);
            PostQuitMessage(0);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

fn spawn_dev_session_listener(
    session_tx: mpsc::UnboundedSender<SessionPowerEvent>,
) -> Result<DevSessionWindowGuard, String> {
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<isize, String>>(1);

    let thread = std::thread::Builder::new()
        .name("winlock-dev-wts-wnd".into())
        .spawn(move || {
            let class_name: Vec<u16> = "WinLockDevSessionWatcher\0".encode_utf16().collect();
            let window_title: Vec<u16> = "WinLockDevSessionWatcher\0".encode_utf16().collect();

            // SAFETY: Standard Win32 message-only window registration and message pump.
            unsafe {
                let hmod = match GetModuleHandleW(None) {
                    Ok(h) => h,
                    Err(e) => {
                        let _ = ready_tx.send(Err(format!("GetModuleHandleW failed: {e}")));
                        return;
                    }
                };
                let hinst = HINSTANCE(hmod.0);

                let wc = WNDCLASSW {
                    lpfnWndProc: Some(dev_session_wnd_proc),
                    hInstance: hinst,
                    lpszClassName: PCWSTR(class_name.as_ptr()),
                    ..Default::default()
                };
                let atom = RegisterClassW(&wc);
                if atom == 0 {
                    let err = windows::core::Error::from_win32();
                    let _ = ready_tx.send(Err(format!("RegisterClassW failed: {err}")));
                    return;
                }

                let hwnd = match CreateWindowExW(
                    WINDOW_EX_STYLE::default(),
                    PCWSTR(class_name.as_ptr()),
                    PCWSTR(window_title.as_ptr()),
                    WINDOW_STYLE::default(),
                    0,
                    0,
                    0,
                    0,
                    HWND_MESSAGE,
                    None,
                    hinst,
                    None,
                ) {
                    Ok(h) => h,
                    Err(e) => {
                        let _ = ready_tx.send(Err(format!("CreateWindowExW failed: {e}")));
                        return;
                    }
                };

                let tx_ptr = Box::into_raw(Box::new(session_tx));
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, tx_ptr as isize);

                if let Err(err) = WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION) {
                    warn!(error = %err, "WTSRegisterSessionNotification failed in --dev mode");
                }

                let _ = ready_tx.send(Ok(hwnd.0 as isize));

                let mut msg = MSG::default();
                loop {
                    let ret = GetMessageW(&mut msg, None, 0, 0);
                    if ret.0 <= 0 {
                        break;
                    }
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }

                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                drop(Box::from_raw(tx_ptr));
            }
        })
        .map_err(|e| format!("failed to spawn dev session listener thread: {e}"))?;

    match ready_rx.recv() {
        Ok(Ok(hwnd_raw)) => Ok(DevSessionWindowGuard {
            hwnd_raw,
            thread: Some(thread),
        }),
        Ok(Err(err)) => {
            let _ = thread.join();
            Err(err)
        }
        Err(_) => {
            let _ = thread.join();
            Err("dev session listener thread exited unexpectedly".into())
        }
    }
}

fn run_dev_mode(pipe_name: String, data_dir: PathBuf) -> Result<(), String> {
    if let Err(err) = harden_current_process_dacl() {
        warn!(error = %err, "process DACL hardening skipped/denied in --dev mode");
    }

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (session_tx, session_rx) = mpsc::unbounded_channel();

    let _wnd_guard = match spawn_dev_session_listener(session_tx) {
        Ok(guard) => Some(guard),
        Err(err) => {
            warn!(error = %err, "failed to start hidden WTS session notification window in --dev mode");
            None
        }
    };

    let ctrl_c_tx = shutdown_tx.clone();
    let _ctrl_c_thread = std::thread::Builder::new()
        .name("winlock-dev-ctrlc".into())
        .spawn(move || {
            if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                rt.block_on(async {
                    if tokio::signal::ctrl_c().await.is_ok() {
                        info!("Ctrl+C received; shutting down winlock-service --dev");
                        let _ = ctrl_c_tx.send(true);
                    }
                });
            }
        });

    let res = run_runtime(true, pipe_name, data_dir, shutdown_rx, session_rx, None);
    let _ = shutdown_tx.send(true);
    res
}

fn main() {
    let cli = Cli::parse();

    // Ultra-fast internal Session-1 desktop window helper ops (invoked by Session-0 LocalSystem).
    if let Some(pid) = cli.session_hide_pid {
        let hwnds = hide_process_windows(pid);
        let csv = hwnds
            .iter()
            .map(std::string::ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        println!("{csv}");
        return;
    }
    if let Some(csv) = cli.session_restore_hwnds {
        let hwnds: Vec<isize> = csv
            .split(',')
            .filter_map(|p| p.trim().parse::<isize>().ok())
            .filter(|&h| h != 0)
            .collect();
        restore_process_windows(&hwnds);
        return;
    }
    if let Some(pid) = cli.session_is_minimized {
        println!("{}", if is_process_minimized(pid) { "1" } else { "0" });
        return;
    }
    if cli.session_visible_pids {
        let csv = list_visible_window_pids()
            .iter()
            .map(std::string::ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        println!("{csv}");
        return;
    }

    init_tracing();

    if cli.install {
        if let Err(err) = install_service(None) {
            error!(error = %err, "failed to install WinLockService");
            std::process::exit(1);
        }
        println!("Installed {SERVICE_NAME} successfully.");
        return;
    }

    if cli.stop {
        if let Err(err) = stop_service_if_running() {
            error!(error = %err, "failed to stop WinLockService");
            std::process::exit(1);
        }
        println!("Stopped {SERVICE_NAME}.");
        return;
    }

    if cli.uninstall {
        if let Err(err) = uninstall_service() {
            error!(error = %err, "failed to uninstall WinLockService");
            std::process::exit(1);
        }
        println!("Uninstalled {SERVICE_NAME} successfully.");
        return;
    }

    if cli.service {
        if let Err(err) = harden_current_process_dacl() {
            error!(error = %err, "harden_current_process_dacl failed in --service mode");
            std::process::exit(1);
        }

        let data_dir = resolve_data_dir(false, cli.data_dir.as_deref());
        let _ = SERVICE_LAUNCH_CONFIG.set(ServiceLaunchConfig {
            pipe_name: cli.pipe,
            data_dir,
        });

        if let Err(err) = service_dispatcher::start(SERVICE_NAME, ffi_winlock_service_main) {
            error!(error = %err, "SCM service_dispatcher::start failed");
            std::process::exit(1);
        }
        return;
    }

    let data_dir = resolve_data_dir(true, cli.data_dir.as_deref());
    if let Err(err) = run_dev_mode(cli.pipe, data_dir) {
        error!(error = %err, "winlock-service --dev exited with error");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;
    use winlock_core::{Argon2Params, InitializeParams, PatternGridSize};
    use winlock_ipc::{IpcRequest, IpcResponse, PipeEventSubscriber, PipeRpcClient, ServiceStatus};
    use winlock_windows::protect_bytes;

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("winlock-svc-test-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn cli_parses_service_dev_install_uninstall_and_overrides() {
        let svc = Cli::try_parse_from([
            "winlock-service",
            "--service",
            "--pipe",
            r"\\.\pipe\custom-pipe",
            "--data-dir",
            r"C:\CustomData",
        ])
        .expect("parse service args");
        assert!(svc.service);
        assert!(!svc.dev);
        assert_eq!(svc.pipe, r"\\.\pipe\custom-pipe");
        assert_eq!(svc.data_dir, Some(PathBuf::from(r"C:\CustomData")));

        let dev = Cli::try_parse_from(["winlock-service", "--dev"]).expect("parse dev");
        assert!(dev.dev);
        assert_eq!(dev.pipe, DEFAULT_PIPE_NAME);

        let inst = Cli::try_parse_from(["winlock-service", "--install"]).expect("parse install");
        assert!(inst.install);

        let uninst =
            Cli::try_parse_from(["winlock-service", "--uninstall"]).expect("parse uninstall");
        assert!(uninst.uninstall);

        // Conflicting mode flags rejected cleanly
        assert!(Cli::try_parse_from(["winlock-service", "--service", "--dev"]).is_err());
    }

    #[test]
    fn resolve_data_dir_respects_mode_and_override() {
        let explicit = PathBuf::from(r"D:\WinLockVault");
        assert_eq!(resolve_data_dir(false, Some(&explicit)), explicit);
        assert_eq!(resolve_data_dir(true, Some(&explicit)), explicit);

        let dev_dir = resolve_data_dir(true, None);
        assert!(dev_dir.ends_with("WinLock"));
        let svc_dir = resolve_data_dir(false, None);
        assert!(svc_dir.ends_with("WinLock"));
    }

    #[test]
    fn vault_dpapi_unlock_and_scope_mismatch_check() {
        let tmp = TempDirGuard::new();
        let vault_path = tmp.0.join("vault.db");

        {
            let mut vault = Vault::open_or_create(&vault_path).expect("open vault");
            let mk = MasterKey::generate();
            let wrapped = protect_bytes(
                mk.as_bytes(),
                VAULT_DPAPI_ENTROPY,
                winlock_windows::DpapiScope::CurrentUser,
            )
            .expect("dpapi protect");
            vault
                .initialize(InitializeParams {
                    master_password: "MasterPassword#2026",
                    pin: Some("1234"),
                    pattern: Some((PatternGridSize::Grid3x3, &[0, 1, 2, 5])),
                    language: "en",
                    theme: "dark",
                    dpapi_scope: DpapiScope::CurrentUser,
                    master_key: mk,
                    wrapped_master_key: wrapped,
                    argon2_params: Argon2Params::fast_for_tests(),
                })
                .expect("init vault");
        }

        // Unlock with matching CurrentUser scope succeeds.
        let unlocked =
            open_and_unlock_vault(&vault_path, DpapiScope::CurrentUser).expect("unlock ok");
        assert!(unlocked.is_unlocked());

        // Attempting to open CurrentUser vault in --service (LocalMachine) mode fails explicitly.
        let err = match open_and_unlock_vault(&vault_path, DpapiScope::LocalMachine) {
            Ok(_) => panic!("expected DPAPI scope mismatch error"),
            Err(e) => e,
        };
        assert!(err.contains("DPAPI scope mismatch"));
    }

    #[tokio::test]
    async fn live_pipe_server_and_engine_end_to_end_ipc() {
        let tmp = TempDirGuard::new();
        let vault_path = tmp.0.join("vault.db");
        let vault = Vault::open_or_create(&vault_path).expect("open temp vault");
        let mut state = RuntimeState::new(
            true,
            DpapiScope::CurrentUser,
            vault,
            "dev_fallback_wmi_polling",
            false,
        );
        state.argon2_params = Argon2Params::fast_for_tests();
        // Never close the developer's / CI runner's real desktop apps during live E2E tests!
        state.skip_close_open_apps_on_repair_enable = true;
        let engine = ServiceEngine::new(state);

        let pipe_name = format!(r"\\.\pipe\winlock-service-e2e-{}", Uuid::new_v4());
        let server =
            PipeServer::bind(&pipe_name, PipeSecurityMode::CurrentUserOnly).expect("bind pipe");
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let srv_engine = Arc::clone(&engine);
        let server_task = tokio::spawn(async move {
            server
                .serve_with_shutdown(shutdown_rx, move |conn, peer| {
                    let eng = Arc::clone(&srv_engine);
                    async move {
                        eng.handle_pipe_connection(conn, peer).await;
                    }
                })
                .await
                .expect("pipe server cleanly stops");
        });

        let mut subscriber = PipeEventSubscriber::connect(&pipe_name)
            .await
            .expect("subscribe events");
        assert!(!subscriber.session_nonce().is_empty());

        let rpc = PipeRpcClient::connect(&pipe_name)
            .await
            .expect("rpc client connect");

        // Uninitialized status
        let status_before = rpc.request(IpcRequest::GetStatus).await.expect("GetStatus");
        assert!(matches!(
            status_before,
            IpcResponse::Status(ServiceStatus {
                initialized: false,
                protection_active: false,
                ..
            })
        ));

        // InitializeVault over live Named Pipe
        let init_resp = rpc
            .request(IpcRequest::InitializeVault {
                master_password: "MasterPassword#2026".into(),
                pin: Some("1234".into()),
                pattern: None,
                language: "en".into(),
                theme: "dark".into(),
            })
            .await
            .expect("InitializeVault");
        let admin_token = match init_resp {
            IpcResponse::VaultInitialized {
                recovery_keys,
                admin_token,
            } => {
                assert_eq!(recovery_keys.len(), 8);
                assert!(!admin_token.is_empty());
                admin_token
            }
            other => panic!("expected VaultInitialized, got {other:?}"),
        };

        // Returned admin_token works immediately for authenticated control-plane mutations
        let upsert_resp = rpc
            .request(IpcRequest::UpsertLockedApp {
                auth: winlock_ipc::AuthProof::AdminToken { token: admin_token },
                app: winlock_ipc::LockedApp {
                    id: "app-notepad".into(),
                    display_name: "Notepad".into(),
                    kind: winlock_ipc::AppKind::Win32,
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
                    created_at: chrono::Utc::now(),
                },
            })
            .await
            .expect("UpsertLockedApp");
        assert_eq!(upsert_resp, IpcResponse::Ok);

        // Subscriber should receive StatusChanged event
        let ev = tokio::time::timeout(Duration::from_secs(2), subscriber.next_event())
            .await
            .expect("event timeout")
            .expect("event frame");
        assert!(matches!(
            ev,
            winlock_ipc::IpcEvent::StatusChanged(ServiceStatus {
                initialized: true,
                protection_active: true,
                ..
            })
        ));

        drop(subscriber);
        drop(rpc);
        let _ = shutdown_tx.send(true);
        let _ = server_task.await;
    }

    #[tokio::test]
    async fn live_os_all_features_e2e_test() {
        // Real end-to-end QA across ALL features using real 20ms process monitor + real OS process!
        let notepad_path = r"C:\Windows\System32\notepad.exe";
        if !Path::new(notepad_path).exists() {
            return;
        }

        let tmp = TempDirGuard::new();
        let vault_path = tmp.0.join("vault.db");
        let vault = Vault::open_or_create(&vault_path).expect("open temp vault");
        let mut monitor = start_process_monitor(true).expect("start real monitor");
        let mut state = RuntimeState::new(
            true,
            DpapiScope::CurrentUser,
            vault,
            monitor.backend.as_str(),
            false,
        );
        state.argon2_params = Argon2Params::fast_for_tests();
        // Never close the developer's / CI runner's real desktop apps during live E2E tests!
        state.skip_close_open_apps_on_repair_enable = true;
        let engine = ServiceEngine::new(state);

        let pipe_name = format!(r"\\.\pipe\winlock-live-qa-{}", Uuid::new_v4());
        let server =
            PipeServer::bind(&pipe_name, PipeSecurityMode::CurrentUserOnly).expect("bind pipe");
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (_session_tx, session_rx) = mpsc::unbounded_channel();

        let srv_engine = Arc::clone(&engine);
        let pipe_shutdown = shutdown_rx.clone();
        let server_task = tokio::spawn(async move {
            server
                .serve_with_shutdown(pipe_shutdown, move |conn, peer| {
                    let eng = Arc::clone(&srv_engine);
                    async move {
                        eng.handle_pipe_connection(conn, peer).await;
                    }
                })
                .await
        });

        let bg_engine = Arc::clone(&engine);
        let bg_shutdown = shutdown_rx.clone();
        let bg_task = tokio::spawn(async move {
            bg_engine
                .run_background_loops(&mut monitor.receiver, session_rx, bg_shutdown)
                .await;
            let _ = tokio::task::spawn_blocking(move || monitor.shutdown()).await;
        });

        let mut subscriber = PipeEventSubscriber::connect(&pipe_name)
            .await
            .expect("subscribe");
        let rpc = PipeRpcClient::connect(&pipe_name)
            .await
            .expect("connect rpc");

        // 1. Initialize vault (Password + PIN + Pattern)
        let admin_token = match rpc
            .request(IpcRequest::InitializeVault {
                master_password: "QaMasterPassword#2026".into(),
                pin: Some("2580".into()),
                pattern: Some((PatternGridSize::Grid3x3, vec![0, 1, 2, 5, 8])),
                language: "fa".into(),
                theme: "system".into(),
            })
            .await
            .expect("init")
        {
            IpcResponse::VaultInitialized {
                recovery_keys,
                admin_token,
            } => {
                assert_eq!(recovery_keys.len(), 8);
                admin_token
            }
            other => panic!("unexpected init: {other:?}"),
        };

        // 2. Enroll TOTP 2FA and verify require_totp_2fa is auto-enabled!
        let secret_base32 = match rpc
            .request(IpcRequest::BeginTotpSetup {
                auth: winlock_ipc::AuthProof::AdminToken {
                    token: admin_token.clone(),
                },
                account_label: "WinLockQA".into(),
            })
            .await
            .expect("begin totp")
        {
            IpcResponse::TotpEnrollment { secret_base32, .. } => secret_base32,
            other => panic!("unexpected totp enroll: {other:?}"),
        };
        let now_secs = u64::try_from(chrono::Utc::now().timestamp().max(0)).unwrap_or(0);
        let code_now =
            winlock_core::compute_totp_code(&secret_base32, now_secs, 30, 6).expect("totp");
        assert_eq!(
            rpc.request(IpcRequest::ConfirmTotpSetup {
                auth: winlock_ipc::AuthProof::AdminToken { token: admin_token },
                secret_base32: secret_base32.clone(),
                code: code_now.clone(),
            })
            .await
            .expect("confirm totp"),
            IpcResponse::Ok
        );
        // ConfirmTotpSetup revokes old token (SEC-05) and auto-enables require_totp_2fa!
        match rpc
            .request(IpcRequest::GetSettings)
            .await
            .expect("settings")
        {
            IpcResponse::Settings(s) => assert!(s.global_policy.require_totp_2fa),
            other => panic!("unexpected settings: {other:?}"),
        }

        // 3. Re-authenticate with Password + TOTP (2FA!) and lock notepad.exe (PE SHA-256 enriched)
        let fresh_token = match rpc
            .request(IpcRequest::VerifyAuth {
                credential: winlock_ipc::CredentialInput::Password {
                    value: "QaMasterPassword#2026".into(),
                },
                totp_code: Some(code_now.clone()),
            })
            .await
            .expect("verify auth")
        {
            IpcResponse::AuthResult(r) => {
                assert!(r.verified);
                r.admin_token.expect("fresh token")
            }
            other => panic!("unexpected auth: {other:?}"),
        };

        // Lock notepad.exe (using a real lightweight built-in CLI tool `timeout.exe` / `findstr.exe`
        // or `notepad.exe` — using `cmd.exe`? No, use `findstr.exe` or `notepad.exe` cleanly!)
        let target_exe = r"C:\Windows\System32\calc.exe";
        let target_path = if Path::new(r"C:\Windows\System32\charmap.exe").exists() {
            r"C:\Windows\System32\charmap.exe"
        } else {
            target_exe
        };
        let target_name = winlock_windows::exe_name_from_path(target_path);

        assert_eq!(
            rpc.request(IpcRequest::UpsertLockedApp {
                auth: winlock_ipc::AuthProof::AdminToken {
                    token: fresh_token.clone(),
                },
                app: winlock_ipc::LockedApp {
                    id: format!("win32:{target_name}"),
                    display_name: "QA Target".into(),
                    kind: winlock_ipc::AppKind::Win32,
                    exe_path: Some(target_path.into()),
                    exe_name: target_name.clone(),
                    package_family_name: None,
                    aumid: None,
                    group_id: None,
                    enabled: true,
                    custom_policy: None,
                    icon_data_uri: None,
                    sha256: None,
                    pe_original_filename: None,
                    stream_sensitive: true,
                    created_at: chrono::Utc::now(),
                },
            })
            .await
            .expect("upsert app"),
            IpcResponse::Ok
        );

        // Verify PE SHA-256 + OriginalFilename was computed & persisted!
        match rpc
            .request(IpcRequest::ListLockedApps)
            .await
            .expect("list apps")
        {
            IpcResponse::LockedApps(apps) => {
                assert_eq!(apps.len(), 1);
                assert!(apps[0].sha256.as_ref().is_some_and(|h| h.len() == 64));
            }
            other => panic!("unexpected apps: {other:?}"),
        }

        // 4. Spawn the REAL locked OS process & measure live interception + 2-Step TOTP Unlock!
        let t_spawn = std::time::Instant::now();
        let mut child = std::process::Command::new(target_path)
            .spawn()
            .expect("spawn target");

        let prompt = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let ev = subscriber.next_event().await.expect("event");
                if let winlock_ipc::IpcEvent::LockPrompt(p) = ev {
                    break p;
                }
            }
        })
        .await
        .expect("expected live LockPrompt within 3s");
        let intercept_ms = t_spawn.elapsed().as_millis();
        eprintln!("LIVE INTERCEPT LATENCY ({target_name}): {intercept_ms} ms");
        assert!(
            prompt.require_totp_2fa,
            "TOTP 2FA MUST be required automatically!"
        );

        // Step 1: Unlock with PIN -> must require Step 2 TOTP!
        match rpc
            .request(IpcRequest::SubmitUnlock {
                challenge_id: prompt.challenge_id.clone(),
                credential: winlock_ipc::CredentialInput::Pin {
                    value: "2580".into(),
                },
                totp_code: None,
            })
            .await
            .expect("step 1")
        {
            IpcResponse::UnlockOutcome(out) => {
                assert!(!out.granted);
                assert!(out.require_totp_step, "must request Step 2 TOTP code!");
            }
            other => panic!("unexpected step 1: {other:?}"),
        }

        // Step 2: Submit real 6-digit TOTP -> granted!
        let step2_code = winlock_core::compute_totp_code(
            &secret_base32,
            u64::try_from(chrono::Utc::now().timestamp().max(0)).unwrap_or(0),
            30,
            6,
        )
        .expect("totp");
        match rpc
            .request(IpcRequest::SubmitUnlock {
                challenge_id: prompt.challenge_id.clone(),
                credential: winlock_ipc::CredentialInput::Totp { code: step2_code },
                totp_code: None,
            })
            .await
            .expect("step 2")
        {
            IpcResponse::UnlockOutcome(out) => assert!(out.granted),
            other => panic!("unexpected step 2: {other:?}"),
        }

        // Cleanly kill the spawned target process
        let _ = child.kill();
        let _ = child.wait();

        // 5. Stream Guard Panic Veil + Manual Disarm (with Password + TOTP)
        match rpc
            .request(IpcRequest::TriggerPanicVeil)
            .await
            .expect("panic veil")
        {
            IpcResponse::StreamGuardStatus(sg) => assert!(sg.armed),
            other => panic!("unexpected sg: {other:?}"),
        }
        let disarm_code = winlock_core::compute_totp_code(
            &secret_base32,
            u64::try_from(chrono::Utc::now().timestamp().max(0)).unwrap_or(0),
            30,
            6,
        )
        .expect("totp");
        match rpc
            .request(IpcRequest::SetStreamGuardManual {
                auth: Some(winlock_ipc::AuthProof::Credential {
                    credential: winlock_ipc::CredentialInput::Password {
                        value: "QaMasterPassword#2026".into(),
                    },
                    totp_code: Some(disarm_code.clone()),
                }),
                armed: false,
            })
            .await
            .expect("disarm sg")
        {
            IpcResponse::StreamGuardStatus(sg) => assert!(!sg.armed),
            other => panic!("unexpected disarm: {other:?}"),
        }

        // 6. Repair Mode Allowlist + Disallowed Process Termination + Post-Session Report
        match rpc
            .request(IpcRequest::EnableRepairMode {
                auth: winlock_ipc::AuthProof::Credential {
                    credential: winlock_ipc::CredentialInput::Password {
                        value: "QaMasterPassword#2026".into(),
                    },
                    totp_code: Some(disarm_code.clone()),
                },
                config: winlock_core::RepairModeConfig {
                    preset: winlock_core::RepairModePreset::Custom,
                    allowed_exe_names: vec!["calc.exe".into()],
                    block_system_tools: true,
                },
            })
            .await
            .expect("enable repair")
        {
            IpcResponse::RepairModeStatus(rm) => assert!(rm.active),
            other => panic!("unexpected repair enable: {other:?}"),
        }

        let mut disallowed = std::process::Command::new(target_path)
            .spawn()
            .expect("spawn disallowed");
        // Wait up to 2s for Repair Mode to terminate it
        let mut terminated_ok = false;
        for _ in 0..40 {
            if disallowed.try_wait().ok().flatten().is_some() {
                terminated_ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        if !terminated_ok {
            let _ = disallowed.kill();
            let _ = disallowed.wait();
        }
        assert!(
            terminated_ok,
            "Repair Mode must terminate disallowed process!"
        );

        let exit_code = winlock_core::compute_totp_code(
            &secret_base32,
            u64::try_from(chrono::Utc::now().timestamp().max(0)).unwrap_or(0),
            30,
            6,
        )
        .expect("totp");
        match rpc
            .request(IpcRequest::DisableRepairMode {
                auth: winlock_ipc::AuthProof::Credential {
                    credential: winlock_ipc::CredentialInput::Password {
                        value: "QaMasterPassword#2026".into(),
                    },
                    totp_code: Some(exit_code.clone()),
                },
            })
            .await
            .expect("disable repair")
        {
            IpcResponse::RepairModeStatus(rm) => {
                assert!(!rm.active);
                let report = rm.last_report.expect("post-session report");
                assert!(report
                    .blocked_attempts
                    .iter()
                    .any(|a| a.exe_name.eq_ignore_ascii_case(&target_name)));
            }
            other => panic!("unexpected repair disable: {other:?}"),
        }

        // 7. Encrypted WLBK1 Backup Export + Audit Chain Integrity Verify
        match rpc
            .request(IpcRequest::ExportEncryptedBackup {
                auth: winlock_ipc::AuthProof::Credential {
                    credential: winlock_ipc::CredentialInput::Password {
                        value: "QaMasterPassword#2026".into(),
                    },
                    totp_code: Some(exit_code),
                },
                passphrase: "StrongBackupPass#2026".into(),
            })
            .await
            .expect("backup export")
        {
            IpcResponse::BackupData { backup_bytes_b64 } => assert!(!backup_bytes_b64.is_empty()),
            other => panic!("unexpected backup: {other:?}"),
        }

        match rpc
            .request(IpcRequest::VerifyAuditChain)
            .await
            .expect("verify audit")
        {
            IpcResponse::AuditChainStatus {
                valid,
                checked_count,
                error,
            } => {
                assert!(valid, "Audit chain invalid: {error:?}");
                assert!(checked_count >= 5);
            }
            other => panic!("unexpected audit verify: {other:?}"),
        }

        drop(subscriber);
        drop(rpc);
        let _ = shutdown_tx.send(true);
        let _ = server_task.await;
        let _ = bg_task.await;
    }
}
