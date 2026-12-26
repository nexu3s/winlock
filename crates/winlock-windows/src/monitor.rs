//! Zero-polling real-time process monitoring via ETW (`Microsoft-Windows-Kernel-Process`),
//! WMI Trace (`Win32_ProcessStartTrace` / `Win32_ProcessStopTrace`), and non-elevated `--dev`
//! WMI polling fallback (`__InstanceCreationEvent` / `__InstanceDeletionEvent WITHIN 0.25`).

use std::collections::HashSet;
use std::ffi::c_void;
use std::mem::size_of;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};
use windows::core::{IUnknown, Interface, BSTR, GUID, HRESULT, HSTRING, PCWSTR, PWSTR, VARIANT};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_SUCCESS, RPC_E_CHANGED_MODE,
    RPC_E_TOO_LATE, S_FALSE, S_OK, WIN32_ERROR,
};
use windows::Win32::Storage::FileSystem::{GetLogicalDriveStringsW, QueryDosDeviceW};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoInitializeSecurity, CoSetProxyBlanket, CoUninitialize,
    CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, EOAC_NONE, RPC_C_AUTHN_LEVEL_CALL,
    RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE,
};
use windows::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW,
    TdhGetProperty, TdhGetPropertySize, CONTROLTRACE_HANDLE, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
    EVENT_RECORD, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES,
    EVENT_TRACE_REAL_TIME_MODE, PROCESSTRACE_HANDLE, PROCESS_TRACE_MODE_EVENT_RECORD,
    PROCESS_TRACE_MODE_REAL_TIME, PROPERTY_DATA_DESCRIPTOR, WNODE_FLAG_TRACED_GUID,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Wmi::{
    IEnumWbemClassObject, IWbemClassObject, IWbemLocator, IWbemServices, WbemLocator,
    WBEM_E_ACCESS_DENIED, WBEM_FLAG_FORWARD_ONLY, WBEM_FLAG_RETURN_IMMEDIATELY,
    WBEM_GENERIC_FLAG_TYPE,
};

use crate::error::{WinError, WinResult};
use crate::process::{exe_name_from_path, get_process_image_path, get_process_package_family_name};

const ETW_SESSION_NAME: &str = "WinLockProcessMonitor";
const KERNEL_PROCESS_PROVIDER_GUID: GUID = GUID::from_u128(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716);
const WINEVENT_KEYWORD_PROCESS: u64 = 0x10;
const TRACE_LEVEL_INFORMATION_U8: u8 = 4;
const EVENT_TRACE_NO_PER_PROCESSOR_BUFFERING: u32 = 0x1000_0000;
const DEFAULT_CHANNEL_CAPACITY: usize = 4096;
const RPC_C_AUTHN_WINNT_U32: u32 = 10;
const RPC_C_AUTHZ_NONE_U32: u32 = 0;

/// Real-time process lifecycle event emitted by [`ProcessMonitorHandle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProcessEvent {
    Started {
        pid: u32,
        parent_pid: u32,
        image_path: Option<String>,
        exe_name: String,
        package_family_name: Option<String>,
    },
    Stopped {
        pid: u32,
    },
}

/// Active backend chosen by the process monitor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MonitorBackend {
    EtwKernelProcess,
    WmiProcessTrace,
    DevFallbackWmiPolling,
}

impl MonitorBackend {
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::EtwKernelProcess => "etw_kernel_process",
            Self::WmiProcessTrace => "wmi_process_trace",
            Self::DevFallbackWmiPolling => "dev_fallback_wmi_polling",
        }
    }
}

/// Handle to a running background process monitor. Stops cleanly on [`Drop`].
pub struct ProcessMonitorHandle {
    pub backend: MonitorBackend,
    pub receiver: mpsc::Receiver<ProcessEvent>,
    stop_flag: Arc<AtomicBool>,
    etw_session_name: Option<Vec<u16>>,
    etw_trace_handle: Arc<AtomicU64>,
    worker: Option<JoinHandle<()>>,
    fast_accel_worker: Option<JoinHandle<()>>,
}

impl ProcessMonitorHandle {
    /// Explicitly shuts down the monitor and joins its worker thread.
    pub fn shutdown(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);

        if let Some(ref wide_name) = self.etw_session_name {
            let _ = stop_etw_session_by_name(wide_name);
        }
        let raw_handle = self.etw_trace_handle.swap(0, Ordering::SeqCst);
        if raw_handle != 0 && raw_handle != u64::MAX {
            unsafe {
                let _ = CloseTrace(PROCESSTRACE_HANDLE { Value: raw_handle });
            }
        }
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.fast_accel_worker.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for ProcessMonitorHandle {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

/// Starts the process monitor using ETW `Microsoft-Windows-Kernel-Process` as primary,
/// WMI `Win32_ProcessStartTrace`/`Win32_ProcessStopTrace` as secondary, and WMI event polling
/// (`__InstanceCreationEvent WITHIN 0.25`) if `allow_dev_fallback` is `true` and access is denied.
pub fn start_process_monitor(allow_dev_fallback: bool) -> WinResult<ProcessMonitorHandle> {
    start_process_monitor_with_capacity(allow_dev_fallback, DEFAULT_CHANNEL_CAPACITY)
}

/// Same as [`start_process_monitor`], with a custom `mpsc` channel buffer capacity.
pub fn start_process_monitor_with_capacity(
    allow_dev_fallback: bool,
    channel_capacity: usize,
) -> WinResult<ProcessMonitorHandle> {
    let cap = channel_capacity.max(64);
    let (tx, rx) = mpsc::channel(cap);

    match start_etw_monitor(tx.clone()) {
        Ok(mut parts) => {
            info!("process monitor started with ETW Microsoft-Windows-Kernel-Process + 12ms fast-path accelerator");
            return Ok(ProcessMonitorHandle {
                backend: MonitorBackend::EtwKernelProcess,
                receiver: rx,
                stop_flag: parts.stop_flag,
                etw_session_name: Some(parts.session_name),
                etw_trace_handle: parts.trace_handle,
                worker: parts.worker.take(),
                fast_accel_worker: parts.fast_accel_worker.take(),
            });
        }
        Err(err) => {
            warn!("ETW process monitor unavailable ({err}), trying WMI trace fallback");
            if !err.is_access_denied() {
                debug!("non-access ETW failure details: {err}");
            }
        }
    }

    match start_wmi_monitor(tx.clone(), false) {
        Ok((stop_flag, worker)) => {
            info!("process monitor started with WMI Win32_ProcessStartTrace");
            Ok(ProcessMonitorHandle {
                backend: MonitorBackend::WmiProcessTrace,
                receiver: rx,
                stop_flag,
                etw_session_name: None,
                etw_trace_handle: Arc::new(AtomicU64::new(0)),
                worker: Some(worker),
                fast_accel_worker: None,
            })
        }
        Err(err) if err.is_access_denied() && allow_dev_fallback => {
            warn!("elevated process trace access denied; using ultra-fast 20ms Toolhelp32 snapshot monitor in --dev mode");
            let (stop_flag, worker) = start_fast_snapshot_monitor(tx)?;
            info!("process monitor started with --dev 20ms Toolhelp32 snapshot watcher");
            Ok(ProcessMonitorHandle {
                backend: MonitorBackend::DevFallbackWmiPolling,
                receiver: rx,
                stop_flag,
                etw_session_name: None,
                etw_trace_handle: Arc::new(AtomicU64::new(0)),
                worker: Some(worker),
                fast_accel_worker: None,
            })
        }
        Err(err) => Err(err),
    }
}

// ---------------------------------------------------------------------------
// Primary Backend: Real-Time ETW (Microsoft-Windows-Kernel-Process)
// ---------------------------------------------------------------------------

struct EtwCallbackContext {
    tx: mpsc::Sender<ProcessEvent>,
    stop_flag: Arc<AtomicBool>,
    known_pids: Arc<Mutex<HashSet<u32>>>,
}

struct SendEtwContextPtr(*mut EtwCallbackContext);
unsafe impl Send for SendEtwContextPtr {}

struct EtwMonitorParts {
    stop_flag: Arc<AtomicBool>,
    session_name: Vec<u16>,
    trace_handle: Arc<AtomicU64>,
    worker: Option<JoinHandle<()>>,
    fast_accel_worker: Option<JoinHandle<()>>,
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn build_etw_properties_buffer(wide_name: &[u16]) -> Vec<u64> {
    let struct_size = size_of::<EVENT_TRACE_PROPERTIES>();
    let name_bytes = std::mem::size_of_val(wide_name);
    let total_size = struct_size + name_bytes;
    let len_u64 = total_size.div_ceil(size_of::<u64>());
    let mut buffer = vec![0u64; len_u64];

    let base_ptr = buffer.as_mut_ptr().cast::<u8>();
    let props = base_ptr.cast::<EVENT_TRACE_PROPERTIES>();
    unsafe {
        (*props).Wnode.BufferSize = total_size as u32;
        (*props).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        (*props).Wnode.ClientContext = 1; // QPC clock resolution
                                          // Small 4 KB shared buffer (no per-CPU buffering) minimizes ETW kernel flush latency.
        (*props).BufferSize = 4;
        (*props).MinimumBuffers = 4;
        (*props).MaximumBuffers = 64;
        (*props).FlushTimer = 1;
        (*props).LogFileMode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_NO_PER_PROCESSOR_BUFFERING;
        (*props).LoggerNameOffset = struct_size as u32;

        let name_dst = base_ptr.add(struct_size).cast::<u16>();
        ptr::copy_nonoverlapping(wide_name.as_ptr(), name_dst, wide_name.len());
    }
    buffer
}

fn stop_etw_session_by_name(wide_name: &[u16]) -> WinResult<()> {
    let mut buffer = build_etw_properties_buffer(wide_name);
    let props = buffer.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>();
    let status = unsafe {
        ControlTraceW(
            CONTROLTRACE_HANDLE::default(),
            PCWSTR(wide_name.as_ptr()),
            props,
            EVENT_TRACE_CONTROL_STOP,
        )
    };
    if status == ERROR_SUCCESS || status == WIN32_ERROR(4201) {
        Ok(())
    } else if status == ERROR_ACCESS_DENIED {
        Err(WinError::AccessDenied)
    } else {
        Err(WinError::Etw(format!(
            "ControlTraceW(STOP) failed with code {}",
            status.0
        )))
    }
}

fn start_etw_monitor(tx: mpsc::Sender<ProcessEvent>) -> WinResult<EtwMonitorParts> {
    let wide_name = to_wide_null(ETW_SESSION_NAME);
    let mut props_buf = build_etw_properties_buffer(&wide_name);
    let mut session_handle = CONTROLTRACE_HANDLE::default();

    let mut status = unsafe {
        StartTraceW(
            &mut session_handle,
            PCWSTR(wide_name.as_ptr()),
            props_buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
        )
    };

    if status == ERROR_ALREADY_EXISTS {
        warn!("orphaned ETW session '{ETW_SESSION_NAME}' detected; stopping and recreating");
        stop_etw_session_by_name(&wide_name)?;
        props_buf = build_etw_properties_buffer(&wide_name);
        session_handle = CONTROLTRACE_HANDLE::default();
        status = unsafe {
            StartTraceW(
                &mut session_handle,
                PCWSTR(wide_name.as_ptr()),
                props_buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
            )
        };
    }

    if status == ERROR_ACCESS_DENIED {
        return Err(WinError::AccessDenied);
    }
    if status != ERROR_SUCCESS {
        return Err(WinError::Etw(format!(
            "StartTraceW failed with Win32 error {}",
            status.0
        )));
    }

    let enable_status = unsafe {
        EnableTraceEx2(
            session_handle,
            &KERNEL_PROCESS_PROVIDER_GUID,
            EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
            TRACE_LEVEL_INFORMATION_U8,
            WINEVENT_KEYWORD_PROCESS,
            0,
            0,
            None,
        )
    };
    if enable_status != ERROR_SUCCESS {
        let _ = stop_etw_session_by_name(&wide_name);
        if enable_status == ERROR_ACCESS_DENIED {
            return Err(WinError::AccessDenied);
        }
        return Err(WinError::Etw(format!(
            "EnableTraceEx2 failed with Win32 error {}",
            enable_status.0
        )));
    }

    let stop_flag = Arc::new(AtomicBool::new(false));
    let initial_pids: HashSet<u32> = snapshot_pids()
        .unwrap_or_default()
        .into_iter()
        .map(|(pid, _, _)| pid)
        .collect();
    let known_pids = Arc::new(Mutex::new(initial_pids));
    let ctx = Box::new(EtwCallbackContext {
        tx: tx.clone(),
        stop_flag: Arc::clone(&stop_flag),
        known_pids: Arc::clone(&known_pids),
    });
    let ctx_ptr = Box::into_raw(ctx);

    let mut logger_name_buf = wide_name.clone();
    let mut logfile = EVENT_TRACE_LOGFILEW {
        LoggerName: PWSTR(logger_name_buf.as_mut_ptr()),
        BufferCallback: Some(etw_buffer_callback),
        Context: ctx_ptr.cast::<c_void>(),
        ..Default::default()
    };
    logfile.Anonymous1.ProcessTraceMode =
        PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    logfile.Anonymous2.EventRecordCallback = Some(etw_event_record_callback);

    let trace_handle = unsafe { OpenTraceW(&mut logfile) };
    if trace_handle.Value == u64::MAX || trace_handle.Value == 0 {
        let err = windows::core::Error::from_win32();
        unsafe {
            drop(Box::from_raw(ctx_ptr));
        }
        let _ = stop_etw_session_by_name(&wide_name);
        if err.code() == HRESULT::from_win32(ERROR_ACCESS_DENIED.0) {
            return Err(WinError::AccessDenied);
        }
        return Err(WinError::Etw(format!("OpenTraceW failed: {err}")));
    }

    let shared_trace_handle = Arc::new(AtomicU64::new(trace_handle.Value));
    let thread_trace_handle = Arc::clone(&shared_trace_handle);
    let raw_trace_val = trace_handle.Value;
    let send_ctx = SendEtwContextPtr(ctx_ptr);
    let worker_wide_name = wide_name.clone();

    let worker = std::thread::Builder::new()
        .name("winlock-etw-consumer".into())
        .spawn(move || {
            let send_ctx = send_ctx;
            let _keep_logger_name_alive = logger_name_buf;
            let handles = [PROCESSTRACE_HANDLE {
                Value: raw_trace_val,
            }];
            let pt_status = unsafe { ProcessTrace(&handles, None, None) };
            if pt_status != ERROR_SUCCESS {
                debug!("ProcessTrace exited with status {}", pt_status.0);
            }

            let h = thread_trace_handle.swap(0, Ordering::SeqCst);
            if h != 0 && h != u64::MAX {
                unsafe {
                    let _ = CloseTrace(PROCESSTRACE_HANDLE { Value: h });
                }
            }
            unsafe {
                drop(Box::from_raw(send_ctx.0));
            }
            let _ = stop_etw_session_by_name(&worker_wide_name);
        })
        .map_err(|err| {
            let h = shared_trace_handle.swap(0, Ordering::SeqCst);
            if h != 0 && h != u64::MAX {
                unsafe {
                    let _ = CloseTrace(PROCESSTRACE_HANDLE { Value: h });
                }
            }
            unsafe {
                drop(Box::from_raw(ctx_ptr));
            }
            let _ = stop_etw_session_by_name(&wide_name);
            WinError::Etw(format!("failed to spawn ETW consumer thread: {err}"))
        })?;

    // Companion 12ms Toolhelp32 fast-path accelerator eliminates Windows ETW's up-to-1000ms
    // buffer FlushTimer delay so newly launched apps (including elevated 3uLauncher/3uTools)
    // are suspended in ~6-12ms BEFORE they can paint a loading splash screen.
    let accel_stop = Arc::clone(&stop_flag);
    let accel_known = Arc::clone(&known_pids);
    let accel_tx = tx;
    let fast_accel_worker = std::thread::Builder::new()
        .name("winlock-etw-fast-accel".into())
        .spawn(move || {
            let mut prev_snapshot: HashSet<u32> = snapshot_pids()
                .unwrap_or_default()
                .into_iter()
                .map(|(pid, _, _)| pid)
                .collect();
            while !accel_stop.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(12));
                if accel_stop.load(Ordering::Relaxed) {
                    break;
                }
                let Some(current) = snapshot_pids() else {
                    // Transient Toolhelp32 failure: never wipe prev_snapshot or emit bogus Stops!
                    continue;
                };
                let mut current_pids = HashSet::with_capacity(current.len());

                for (pid, parent_pid, raw_name) in current {
                    current_pids.insert(pid);
                    if !prev_snapshot.contains(&pid) {
                        let newly_seen = accel_known
                            .lock()
                            .map(|mut set| set.insert(pid))
                            .unwrap_or(true);
                        if newly_seen {
                            let (image_path, package_family_name) = enrich_process_info(pid, None);
                            let exe_name = image_path
                                .as_deref()
                                .map(exe_name_from_path)
                                .filter(|s| !s.is_empty())
                                .unwrap_or(raw_name);
                            let _ = accel_tx.try_send(ProcessEvent::Started {
                                pid,
                                parent_pid,
                                image_path,
                                exe_name,
                                package_family_name,
                            });
                        }
                    }
                }

                for old_pid in &prev_snapshot {
                    if !current_pids.contains(old_pid) {
                        let was_present = accel_known
                            .lock()
                            .map(|mut set| set.remove(old_pid))
                            .unwrap_or(false);
                        if was_present {
                            let _ = accel_tx.try_send(ProcessEvent::Stopped { pid: *old_pid });
                        }
                    }
                }

                prev_snapshot = current_pids;
            }
        })
        .ok();

    Ok(EtwMonitorParts {
        stop_flag,
        session_name: wide_name,
        trace_handle: shared_trace_handle,
        worker: Some(worker),
        fast_accel_worker,
    })
}

unsafe extern "system" fn etw_buffer_callback(logfile: *mut EVENT_TRACE_LOGFILEW) -> u32 {
    if logfile.is_null() {
        return 0;
    }
    let ctx_ptr = (*logfile).Context as *const EtwCallbackContext;
    if ctx_ptr.is_null() {
        return 0;
    }
    let ctx = &*ctx_ptr;
    if ctx.stop_flag.load(Ordering::Relaxed) {
        0
    } else {
        1
    }
}

unsafe extern "system" fn etw_event_record_callback(event_record: *mut EVENT_RECORD) {
    if event_record.is_null() {
        return;
    }
    let record = &*event_record;
    let ctx_ptr = record.UserContext as *const EtwCallbackContext;
    if ctx_ptr.is_null() {
        return;
    }
    let ctx = &*ctx_ptr;
    if ctx.stop_flag.load(Ordering::Relaxed) {
        return;
    }

    if record.EventHeader.ProviderId != KERNEL_PROCESS_PROVIDER_GUID {
        return;
    }

    let event_id = record.EventHeader.EventDescriptor.Id;
    match event_id {
        1 => {
            // ProcessStart (deduplicated against the 12ms fast-path accelerator).
            // Skip stale delayed ETW start events for processes that already exited.
            let Some(pid) = tdh_read_u32(record, "ProcessID") else {
                return;
            };
            if !is_pid_still_alive(pid) {
                return;
            }
            let newly_seen = ctx
                .known_pids
                .lock()
                .map(|mut set| set.insert(pid))
                .unwrap_or(true);
            if !newly_seen {
                return;
            }
            let parent_pid = tdh_read_u32(record, "ParentProcessID").unwrap_or(0);
            let etw_image = tdh_read_wstring(record, "ImageName");

            let (image_path, package_family_name) = enrich_process_info(pid, etw_image);
            let exe_name = image_path
                .as_deref()
                .map(exe_name_from_path)
                .unwrap_or_default();

            let _ = ctx.tx.try_send(ProcessEvent::Started {
                pid,
                parent_pid,
                image_path,
                exe_name,
                package_family_name,
            });
        }
        2 => {
            // ProcessStop: verify PID is not already reused by a newer live process before
            // removing from known_pids (defeats delayed 1s ETW flush vs PID reuse!).
            if let Some(pid) = tdh_read_u32(record, "ProcessID") {
                if is_pid_still_alive(pid) {
                    return;
                }
                let was_present = ctx
                    .known_pids
                    .lock()
                    .map(|mut set| set.remove(&pid))
                    .unwrap_or(true);
                if was_present {
                    let _ = ctx.tx.try_send(ProcessEvent::Stopped { pid });
                }
            }
        }
        _ => {}
    }
}

unsafe fn tdh_read_u32(record: &EVENT_RECORD, prop_name: &str) -> Option<u32> {
    let wide = to_wide_null(prop_name);
    let descriptors = [PROPERTY_DATA_DESCRIPTOR {
        PropertyName: wide.as_ptr() as usize as u64,
        ArrayIndex: u32::MAX,
        Reserved: 0,
    }];
    let mut buf = [0u8; 4];
    let status = TdhGetProperty(record, None, &descriptors, &mut buf);
    if status == ERROR_SUCCESS.0 {
        Some(u32::from_le_bytes(buf))
    } else {
        None
    }
}

unsafe fn tdh_read_wstring(record: &EVENT_RECORD, prop_name: &str) -> Option<String> {
    let wide = to_wide_null(prop_name);
    let descriptors = [PROPERTY_DATA_DESCRIPTOR {
        PropertyName: wide.as_ptr() as usize as u64,
        ArrayIndex: u32::MAX,
        Reserved: 0,
    }];

    let mut prop_size: u32 = 0;
    let size_status = TdhGetPropertySize(record, None, &descriptors, &mut prop_size);
    if size_status != ERROR_SUCCESS.0 || !(2..=65_536).contains(&prop_size) {
        return None;
    }

    let mut buf = vec![0u8; prop_size as usize];
    let status = TdhGetProperty(record, None, &descriptors, &mut buf);
    if status != ERROR_SUCCESS.0 {
        return None;
    }

    let u16_count = buf.len() / 2;
    let mut wide_chars = Vec::with_capacity(u16_count);
    for chunk in buf.as_chunks::<2>().0 {
        let code = u16::from_le_bytes(*chunk);
        if code == 0 {
            break;
        }
        wide_chars.push(code);
    }

    if wide_chars.is_empty() {
        None
    } else {
        Some(String::from_utf16_lossy(&wide_chars))
    }
}

fn enrich_process_info(
    pid: u32,
    fallback_path: Option<String>,
) -> (Option<String>, Option<String>) {
    let win32_path = get_process_image_path(pid)
        .ok()
        .or_else(|| fallback_path.map(|p| normalize_nt_device_path(&p)));
    let pfn = get_process_package_family_name(pid).ok().flatten();
    (win32_path, pfn)
}

/// Converts an NT device path (e.g. `\Device\HarddiskVolume3\Windows\System32\notepad.exe`)
/// into a DOS drive path (`C:\Windows\System32\notepad.exe`) via `GetLogicalDriveStringsW`
/// and `QueryDosDeviceW`. Returns the input unchanged if it is not an NT `\Device\` path
/// or no matching DOS drive mapping is found.
pub(crate) fn normalize_nt_device_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() < 8 || !trimmed[..8].eq_ignore_ascii_case(r"\Device\") {
        return trimmed.to_string();
    }

    let mappings = query_dos_drive_mappings();
    let pairs: Vec<(&str, &str)> = mappings
        .iter()
        .map(|(dos, dev)| (dos.as_str(), dev.as_str()))
        .collect();
    map_nt_device_prefix_with(trimmed, &pairs)
}

pub(crate) fn map_nt_device_prefix_with(raw: &str, mappings: &[(&str, &str)]) -> String {
    let raw_lower = raw.to_ascii_lowercase();
    for &(dos_drive, nt_device) in mappings {
        if nt_device.is_empty() {
            continue;
        }
        let dev_lower = nt_device.to_ascii_lowercase();
        if raw_lower.starts_with(&dev_lower) {
            let rest = &raw[nt_device.len()..];
            if rest.is_empty() || rest.starts_with('\\') {
                return format!("{dos_drive}{rest}");
            }
        }
    }
    raw.to_string()
}

fn query_dos_drive_mappings() -> Vec<(String, String)> {
    let needed = unsafe { GetLogicalDriveStringsW(None) };
    if needed == 0 {
        return Vec::new();
    }

    let mut drives_buf = vec![0u16; (needed as usize) + 1];
    let written = unsafe { GetLogicalDriveStringsW(Some(&mut drives_buf)) };
    if written == 0 {
        return Vec::new();
    }

    let mut mappings = Vec::new();
    let mut start = 0usize;
    let slice = &drives_buf[..written as usize];
    while start < slice.len() {
        let Some(rel_end) = slice[start..].iter().position(|&c| c == 0) else {
            break;
        };
        if rel_end == 0 {
            break;
        }
        let drive_root = String::from_utf16_lossy(&slice[start..start + rel_end]);
        start += rel_end + 1;

        let dos_drive = drive_root.trim_end_matches('\\');
        if dos_drive.is_empty() {
            continue;
        }

        let mut target_buf = vec![0u16; 1024];
        let copied = unsafe { QueryDosDeviceW(&HSTRING::from(dos_drive), Some(&mut target_buf)) };
        if copied > 0 {
            let end_pos = target_buf
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(copied as usize);
            let nt_dev = String::from_utf16_lossy(&target_buf[..end_pos]);
            if !nt_dev.is_empty() {
                mappings.push((dos_drive.to_string(), nt_dev));
            }
        }
    }

    mappings
}

// ---------------------------------------------------------------------------
// Ultra-Fast Non-Elevated --dev Fallback: 20ms CreateToolhelp32Snapshot Diff
// (Replaces slow 1000ms WMI __InstanceCreationEvent polling so locked apps
//  are intercepted and suspended before their GUI window paints!)
// ---------------------------------------------------------------------------

fn is_pid_still_alive(pid: u32) -> bool {
    if pid <= 4 {
        return true;
    }
    let Ok(handle) = (unsafe {
        windows::Win32::System::Threading::OpenProcess(
            windows::Win32::System::Threading::PROCESS_QUERY_LIMITED_INFORMATION,
            false,
            pid,
        )
    }) else {
        return false;
    };
    let mut exit_code: u32 = 0;
    let ok =
        unsafe { windows::Win32::System::Threading::GetExitCodeProcess(handle, &mut exit_code) }
            .is_ok();
    unsafe {
        let _ = CloseHandle(handle);
    }
    ok && exit_code == 259 // STILL_ACTIVE
}

fn snapshot_pids() -> Option<Vec<(u32, u32, String)>> {
    let Ok(snap) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
        return None;
    };
    let mut results = Vec::with_capacity(256);
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };

    if unsafe { Process32FirstW(snap, &mut entry) }.is_ok() {
        loop {
            let end = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            let name = String::from_utf16_lossy(&entry.szExeFile[..end]).to_ascii_lowercase();
            results.push((entry.th32ProcessID, entry.th32ParentProcessID, name));

            entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
            if unsafe { Process32NextW(snap, &mut entry) }.is_err() {
                break;
            }
        }
    }

    unsafe {
        let _ = CloseHandle(snap);
    }
    if results.is_empty() {
        None
    } else {
        Some(results)
    }
}

fn start_fast_snapshot_monitor(
    tx: mpsc::Sender<ProcessEvent>,
) -> WinResult<(Arc<AtomicBool>, JoinHandle<()>)> {
    let stop_flag = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop_flag);

    let worker = std::thread::Builder::new()
        .name("winlock-dev-fast-snap".into())
        .spawn(move || {
            let mut known: HashSet<u32> = snapshot_pids()
                .unwrap_or_default()
                .into_iter()
                .map(|(pid, _, _)| pid)
                .collect();

            while !thread_stop.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(20));
                if thread_stop.load(Ordering::Relaxed) {
                    break;
                }

                let Some(current) = snapshot_pids() else {
                    continue;
                };
                let mut current_pids = HashSet::with_capacity(current.len());

                for (pid, parent_pid, raw_name) in current {
                    current_pids.insert(pid);
                    if !known.contains(&pid) {
                        let (image_path, package_family_name) = enrich_process_info(pid, None);
                        let exe_name = image_path
                            .as_deref()
                            .map(exe_name_from_path)
                            .filter(|s| !s.is_empty())
                            .unwrap_or(raw_name);
                        let _ = tx.try_send(ProcessEvent::Started {
                            pid,
                            parent_pid,
                            image_path,
                            exe_name,
                            package_family_name,
                        });
                    }
                }

                for old_pid in &known {
                    if !current_pids.contains(old_pid) {
                        let _ = tx.try_send(ProcessEvent::Stopped { pid: *old_pid });
                    }
                }

                known = current_pids;
            }
        })
        .map_err(|err| WinError::Wmi(format!("failed to spawn fast snapshot monitor: {err}")))?;

    Ok((stop_flag, worker))
}

// ---------------------------------------------------------------------------
// Secondary / Fallback Backends: WMI Process Trace & Dev WMI Polling
// ---------------------------------------------------------------------------

struct ComGuard {
    should_uninit: bool,
}

impl ComGuard {
    fn init_mta() -> WinResult<Self> {
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        if hr == S_OK || hr == S_FALSE {
            Ok(Self {
                should_uninit: true,
            })
        } else if hr == RPC_E_CHANGED_MODE {
            Ok(Self {
                should_uninit: false,
            })
        } else {
            Err(WinError::Wmi(format!(
                "CoInitializeEx failed: {}",
                windows::core::Error::from(hr)
            )))
        }
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            unsafe {
                CoUninitialize();
            }
        }
    }
}

fn connect_wmi_cimv2() -> WinResult<IWbemServices> {
    unsafe {
        if let Err(err) = CoInitializeSecurity(
            None,
            -1,
            None,
            None,
            RPC_C_AUTHN_LEVEL_DEFAULT,
            RPC_C_IMP_LEVEL_IMPERSONATE,
            None,
            EOAC_NONE,
            None,
        ) {
            if err.code() != RPC_E_TOO_LATE {
                return Err(WinError::Wmi(format!("CoInitializeSecurity failed: {err}")));
            }
        }

        let locator: IWbemLocator = CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER)
            .map_err(|err| WinError::Wmi(format!("CoCreateInstance(WbemLocator) failed: {err}")))?;

        let services = locator
            .ConnectServer(
                &BSTR::from("ROOT\\CIMV2"),
                &BSTR::new(),
                &BSTR::new(),
                &BSTR::new(),
                0,
                &BSTR::new(),
                None,
            )
            .map_err(map_wmi_error)?;

        CoSetProxyBlanket(
            &services,
            RPC_C_AUTHN_WINNT_U32,
            RPC_C_AUTHZ_NONE_U32,
            None,
            RPC_C_AUTHN_LEVEL_CALL,
            RPC_C_IMP_LEVEL_IMPERSONATE,
            None,
            EOAC_NONE,
        )
        .map_err(|err| WinError::Wmi(format!("CoSetProxyBlanket failed: {err}")))?;

        Ok(services)
    }
}

fn map_wmi_error(err: windows::core::Error) -> WinError {
    if err.code() == HRESULT(WBEM_E_ACCESS_DENIED.0)
        || err.code() == HRESULT::from_win32(ERROR_ACCESS_DENIED.0)
    {
        WinError::AccessDenied
    } else {
        WinError::Wmi(err.to_string())
    }
}

fn exec_wql_notification(services: &IWbemServices, wql: &str) -> WinResult<IEnumWbemClassObject> {
    let flags = WBEM_GENERIC_FLAG_TYPE(WBEM_FLAG_FORWARD_ONLY.0 | WBEM_FLAG_RETURN_IMMEDIATELY.0);
    let enumerator = unsafe {
        services.ExecNotificationQuery(&BSTR::from("WQL"), &BSTR::from(wql), flags, None)
    }
    .map_err(map_wmi_error)?;

    // Trigger an immediate zero-timeout poll to force WMI to validate provider access rights
    // (e.g., Win32_ProcessStartTrace returns WBEM_E_ACCESS_DENIED on the first Next() if non-admin).
    let mut probe = [None];
    let mut returned = 0u32;
    let hr = unsafe { enumerator.Next(0, &mut probe, &mut returned) };
    if hr.is_err() {
        return Err(map_wmi_error(windows::core::Error::from(hr)));
    }

    Ok(enumerator)
}

fn start_wmi_monitor(
    tx: mpsc::Sender<ProcessEvent>,
    dev_polling: bool,
) -> WinResult<(Arc<AtomicBool>, JoinHandle<()>)> {
    let stop_flag = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop_flag);
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<WinResult<()>>(1);

    let thread_name = if dev_polling {
        "winlock-wmi-dev-poll"
    } else {
        "winlock-wmi-trace"
    };

    let worker = std::thread::Builder::new()
        .name(thread_name.into())
        .spawn(move || {
            let _com = match ComGuard::init_mta() {
                Ok(g) => g,
                Err(err) => {
                    let _ = ready_tx.send(Err(err));
                    return;
                }
            };

            let services = match connect_wmi_cimv2() {
                Ok(svc) => svc,
                Err(err) => {
                    let _ = ready_tx.send(Err(err));
                    return;
                }
            };

            let (start_q, stop_q) = if dev_polling {
                (
                    "SELECT * FROM __InstanceCreationEvent WITHIN 0.25 WHERE TargetInstance ISA 'Win32_Process'",
                    "SELECT * FROM __InstanceDeletionEvent WITHIN 0.25 WHERE TargetInstance ISA 'Win32_Process'",
                )
            } else {
                (
                    "SELECT * FROM Win32_ProcessStartTrace",
                    "SELECT * FROM Win32_ProcessStopTrace",
                )
            };

            let start_enum = match exec_wql_notification(&services, start_q) {
                Ok(e) => e,
                Err(err) => {
                    let _ = ready_tx.send(Err(err));
                    return;
                }
            };
            let stop_enum = match exec_wql_notification(&services, stop_q) {
                Ok(e) => e,
                Err(err) => {
                    let _ = ready_tx.send(Err(err));
                    return;
                }
            };

            let _ = ready_tx.send(Ok(()));

            while !thread_stop.load(Ordering::Relaxed) {
                drain_wmi_enumerator(&start_enum, true, dev_polling, &tx, &thread_stop);
                if thread_stop.load(Ordering::Relaxed) {
                    break;
                }
                drain_wmi_enumerator(&stop_enum, false, dev_polling, &tx, &thread_stop);
            }
        })
        .map_err(|err| WinError::Wmi(format!("failed to spawn WMI monitor thread: {err}")))?;

    match ready_rx.recv() {
        Ok(Ok(())) => Ok((stop_flag, worker)),
        Ok(Err(err)) => {
            stop_flag.store(true, Ordering::SeqCst);
            let _ = worker.join();
            Err(err)
        }
        Err(_) => {
            stop_flag.store(true, Ordering::SeqCst);
            let _ = worker.join();
            Err(WinError::Wmi(
                "WMI monitor thread terminated during startup".into(),
            ))
        }
    }
}

fn drain_wmi_enumerator(
    enumerator: &IEnumWbemClassObject,
    is_start: bool,
    dev_polling: bool,
    tx: &mpsc::Sender<ProcessEvent>,
    stop_flag: &AtomicBool,
) {
    let mut batch: [Option<IWbemClassObject>; 16] = Default::default();
    let mut returned: u32 = 0;

    let hr = unsafe { enumerator.Next(125, &mut batch, &mut returned) };
    if hr.is_err() || returned == 0 {
        return;
    }

    for item in batch.iter_mut().take(returned as usize) {
        if stop_flag.load(Ordering::Relaxed) {
            break;
        }
        let Some(obj) = item.take() else {
            continue;
        };

        let event = if dev_polling {
            parse_wmi_instance_event(&obj, is_start)
        } else {
            parse_wmi_trace_event(&obj, is_start)
        };

        if let Some(ev) = event {
            let _ = tx.try_send(ev);
        }
    }
}

fn parse_wmi_trace_event(obj: &IWbemClassObject, is_start: bool) -> Option<ProcessEvent> {
    let pid = wmi_get_u32(obj, "ProcessID")?;
    if is_start {
        let parent_pid = wmi_get_u32(obj, "ParentProcessID").unwrap_or(0);
        let fallback_name = wmi_get_string(obj, "ProcessName");
        let (image_path, package_family_name) = enrich_process_info(pid, fallback_name.clone());
        let exe_name = image_path
            .as_deref()
            .map(exe_name_from_path)
            .or_else(|| fallback_name.map(|n| n.to_ascii_lowercase()))
            .unwrap_or_default();

        Some(ProcessEvent::Started {
            pid,
            parent_pid,
            image_path,
            exe_name,
            package_family_name,
        })
    } else {
        Some(ProcessEvent::Stopped { pid })
    }
}

fn parse_wmi_instance_event(obj: &IWbemClassObject, is_start: bool) -> Option<ProcessEvent> {
    let target = wmi_get_object(obj, "TargetInstance")?;
    let pid = wmi_get_u32(&target, "ProcessId")?;
    if is_start {
        let parent_pid = wmi_get_u32(&target, "ParentProcessId").unwrap_or(0);
        let wmi_exe_path = wmi_get_string(&target, "ExecutablePath");
        let wmi_name = wmi_get_string(&target, "Name");
        let (image_path, package_family_name) = enrich_process_info(pid, wmi_exe_path);
        let exe_name = image_path
            .as_deref()
            .map(exe_name_from_path)
            .or_else(|| wmi_name.map(|n| n.to_ascii_lowercase()))
            .unwrap_or_default();

        Some(ProcessEvent::Started {
            pid,
            parent_pid,
            image_path,
            exe_name,
            package_family_name,
        })
    } else {
        Some(ProcessEvent::Stopped { pid })
    }
}

fn wmi_get_variant(obj: &IWbemClassObject, name: &str) -> Option<VARIANT> {
    let mut val = VARIANT::default();
    let res = unsafe { obj.Get(&HSTRING::from(name), 0, &mut val, None, None) };
    if res.is_ok() {
        Some(val)
    } else {
        None
    }
}

fn wmi_get_u32(obj: &IWbemClassObject, name: &str) -> Option<u32> {
    let val = wmi_get_variant(obj, name)?;
    u32::try_from(&val)
        .ok()
        .or_else(|| i32::try_from(&val).ok().and_then(|v| u32::try_from(v).ok()))
}

fn wmi_get_string(obj: &IWbemClassObject, name: &str) -> Option<String> {
    let val = wmi_get_variant(obj, name)?;
    if val.is_empty() {
        return None;
    }
    let bstr = BSTR::try_from(&val).ok()?;
    let s = bstr.to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn wmi_get_object(obj: &IWbemClassObject, name: &str) -> Option<IWbemClassObject> {
    let val = wmi_get_variant(obj, name)?;
    if let Ok(unk) = IUnknown::try_from(&val) {
        return unk.cast::<IWbemClassObject>().ok();
    }
    unsafe {
        let raw = &val.as_raw().Anonymous.Anonymous;
        if raw.vt == 9 && !raw.Anonymous.pdispVal.is_null() {
            // VT_DISPATCH (9)
            let unk: &IUnknown = std::mem::transmute(&raw.Anonymous.pdispVal);
            return unk.cast::<IWbemClassObject>().ok();
        }
    }
    None
}
