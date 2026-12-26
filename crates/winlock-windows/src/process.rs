//! Process suspension, resumption, termination, path/package inspection,
//! Win32 + UWP (`ApplicationFrameWindow`) window hide/restore, and session-safe idle tracking.

use std::ffi::c_void;
use std::mem::size_of;
use std::path::Path;

use windows::core::{HRESULT, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, SetHandleInformation, BOOL, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, HANDLE,
    HANDLE_FLAG_INHERIT, HWND, LPARAM, NTSTATUS, WAIT_OBJECT_0, WIN32_ERROR,
};
use windows::Win32::Security::{
    DuplicateTokenEx, SecurityIdentification, SetTokenInformation, TokenPrimary, TokenSessionId,
    SECURITY_ATTRIBUTES, TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_SESSIONID, TOKEN_ASSIGN_PRIMARY,
    TOKEN_DUPLICATE, TOKEN_QUERY,
};
use windows::Win32::Storage::FileSystem::ReadFile;
use windows::Win32::Storage::Packaging::Appx::GetPackageFamilyName;
use windows::Win32::System::Pipes::CreatePipe;
use windows::Win32::System::RemoteDesktop::{
    ProcessIdToSessionId, WTSFreeMemory, WTSGetActiveConsoleSessionId, WTSQuerySessionInformationW,
    WTSSessionInfoEx, WTSINFOEXW, WTS_CURRENT_SERVER_HANDLE,
};
use windows::Win32::System::SystemInformation::GetTickCount64;
use windows::Win32::System::Threading::{
    CreateProcessAsUserW, GetCurrentProcess, OpenProcess, OpenProcessToken,
    QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject, CREATE_NO_WINDOW,
    PROCESS_INFORMATION, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SUSPEND_RESUME, PROCESS_TERMINATE, STARTF_USESTDHANDLES, STARTUPINFOW,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumChildWindows, EnumWindows, GetClassNameW, GetWindowThreadProcessId, IsIconic, IsWindow,
    IsWindowVisible, ShowWindowAsync, SW_HIDE, SW_SHOW,
};

use crate::error::{WinError, WinResult};

const APPMODEL_ERROR_NO_PACKAGE_CODE: u32 = 15700;
const APPLICATION_FRAME_WINDOW_CLASS: &str = "ApplicationFrameWindow";

#[link(name = "ntdll")]
extern "system" {
    fn NtSuspendProcess(process_handle: HANDLE) -> NTSTATUS;
    fn NtResumeProcess(process_handle: HANDLE) -> NTSTATUS;
}

/// RAII wrapper that closes a Win32 `HANDLE` on drop.
pub struct OwnedHandle(pub HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0 .0.is_null() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

struct WtsMemoryGuard(*mut c_void);

impl Drop for WtsMemoryGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                WTSFreeMemory(self.0);
            }
        }
    }
}

/// Suspends all threads in the target process using `NtSuspendProcess`.
pub fn suspend_process(pid: u32) -> WinResult<()> {
    if pid == 0 {
        return Err(WinError::InvalidArgument("cannot suspend PID 0".into()));
    }
    let handle = unsafe { OpenProcess(PROCESS_SUSPEND_RESUME, false, pid) }
        .map_err(|err| WinError::from_process_error(pid, err))?;
    let _guard = OwnedHandle(handle);

    let status = unsafe { NtSuspendProcess(handle) };
    status
        .ok()
        .map_err(|err| WinError::from_process_error(pid, err))
}

/// Resumes all threads in the target process using `NtResumeProcess`.
pub fn resume_process(pid: u32) -> WinResult<()> {
    if pid == 0 {
        return Err(WinError::InvalidArgument("cannot resume PID 0".into()));
    }
    let handle = unsafe { OpenProcess(PROCESS_SUSPEND_RESUME, false, pid) }
        .map_err(|err| WinError::from_process_error(pid, err))?;
    let _guard = OwnedHandle(handle);

    let status = unsafe { NtResumeProcess(handle) };
    status
        .ok()
        .map_err(|err| WinError::from_process_error(pid, err))
}

/// Terminates the target process with `exit_code`.
pub fn terminate_process(pid: u32, exit_code: u32) -> WinResult<()> {
    if pid == 0 {
        return Err(WinError::InvalidArgument("cannot terminate PID 0".into()));
    }
    let handle = unsafe { OpenProcess(PROCESS_TERMINATE, false, pid) }
        .map_err(|err| WinError::from_process_error(pid, err))?;
    let _guard = OwnedHandle(handle);

    unsafe { TerminateProcess(handle, exit_code) }
        .map_err(|err| WinError::from_process_error(pid, err))
}

/// Retrieves the full Win32 executable image path for `pid` via `QueryFullProcessImageNameW`.
pub fn get_process_image_path(pid: u32) -> WinResult<String> {
    if pid == 0 {
        return Err(WinError::InvalidArgument("PID 0 has no image path".into()));
    }
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
        .map_err(|err| WinError::from_process_error(pid, err))?;
    let _guard = OwnedHandle(handle);

    let mut capacity = 512usize;
    loop {
        let mut buf = vec![0u16; capacity];
        let mut len = capacity as u32;
        match unsafe {
            QueryFullProcessImageNameW(
                handle,
                PROCESS_NAME_WIN32,
                PWSTR(buf.as_mut_ptr()),
                &mut len,
            )
        } {
            Ok(()) => {
                return Ok(String::from_utf16_lossy(&buf[..len as usize]));
            }
            Err(err) => {
                if err.code() == windows::core::HRESULT::from_win32(ERROR_INSUFFICIENT_BUFFER.0)
                    && capacity < 32_768
                {
                    capacity *= 2;
                    continue;
                }
                return Err(WinError::from_process_error(pid, err));
            }
        }
    }
}

/// Retrieves the MSIX/UWP Package Family Name for `pid` if the process has package identity.
pub fn get_process_package_family_name(pid: u32) -> WinResult<Option<String>> {
    if pid == 0 {
        return Ok(None);
    }
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
        .map_err(|err| WinError::from_process_error(pid, err))?;
    let _guard = OwnedHandle(handle);

    let mut len: u32 = 0;
    let status = unsafe { GetPackageFamilyName(handle, &mut len, PWSTR::null()) };
    if status == ERROR_SUCCESS || status == WIN32_ERROR(APPMODEL_ERROR_NO_PACKAGE_CODE) {
        return Ok(None);
    }
    if status != ERROR_INSUFFICIENT_BUFFER {
        let err = windows::core::Error::from(HRESULT::from_win32(status.0));
        return Err(WinError::from_process_error(pid, err));
    }
    if len == 0 {
        return Ok(None);
    }

    let mut buf = vec![0u16; len as usize];
    let status = unsafe { GetPackageFamilyName(handle, &mut len, PWSTR(buf.as_mut_ptr())) };
    if status != ERROR_SUCCESS {
        if status == WIN32_ERROR(APPMODEL_ERROR_NO_PACKAGE_CODE) {
            return Ok(None);
        }
        let err = windows::core::Error::from(HRESULT::from_win32(status.0));
        return Err(WinError::from_process_error(pid, err));
    }

    while buf.last() == Some(&0) {
        buf.pop();
    }
    if buf.is_empty() {
        Ok(None)
    } else {
        Ok(Some(String::from_utf16_lossy(&buf)))
    }
}

/// Extracts the lowercase executable filename from an image path.
#[must_use]
pub fn exe_name_from_path(path: &str) -> String {
    Path::new(path)
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default()
}

struct ChildPidSearch {
    target_pid: u32,
    matched: bool,
}

unsafe extern "system" fn enum_uwp_child_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let search = &mut *(lparam.0 as *mut ChildPidSearch);
    let mut child_pid: u32 = 0;
    GetWindowThreadProcessId(hwnd, Some(&mut child_pid));
    if child_pid == search.target_pid {
        search.matched = true;
        return BOOL(0);
    }
    BOOL(1)
}

unsafe fn window_belongs_to_pid(hwnd: HWND, target_pid: u32) -> bool {
    let mut owner_pid: u32 = 0;
    GetWindowThreadProcessId(hwnd, Some(&mut owner_pid));
    if owner_pid == target_pid {
        return true;
    }

    let mut class_buf = [0u16; 128];
    let len = GetClassNameW(hwnd, &mut class_buf);
    if len > 0 {
        let class_name = String::from_utf16_lossy(&class_buf[..len as usize]);
        if class_name == APPLICATION_FRAME_WINDOW_CLASS {
            let mut search = ChildPidSearch {
                target_pid,
                matched: false,
            };
            let _ = EnumChildWindows(
                hwnd,
                Some(enum_uwp_child_proc),
                LPARAM(&mut search as *mut ChildPidSearch as isize),
            );
            return search.matched;
        }
    }

    false
}

struct HideWindowState {
    target_pid: u32,
    hidden_hwnds: Vec<isize>,
}

unsafe extern "system" fn enum_hide_windows_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let state = &mut *(lparam.0 as *mut HideWindowState);
    if IsWindowVisible(hwnd).as_bool() && window_belongs_to_pid(hwnd, state.target_pid) {
        // Use asynchronous ShowWindowAsync so hiding a suspended or busy window NEVER deadlocks.
        let _ = ShowWindowAsync(hwnd, SW_HIDE);
        state.hidden_hwnds.push(hwnd.0 as isize);
    }
    BOOL(1)
}

/// Hides all visible top-level windows belonging to `pid`, including hosted UWP
/// `ApplicationFrameWindow` frames whose child `CoreWindow` belongs to `pid`.
/// Returns the list of hidden `HWND`s so they can later be restored.
#[must_use]
pub fn hide_process_windows(pid: u32) -> Vec<isize> {
    if pid == 0 {
        return Vec::new();
    }
    let mut state = HideWindowState {
        target_pid: pid,
        hidden_hwnds: Vec::new(),
    };
    unsafe {
        let _ = EnumWindows(
            Some(enum_hide_windows_proc),
            LPARAM(&mut state as *mut HideWindowState as isize),
        );
    }
    state.hidden_hwnds
}

/// Restores windows previously hidden via `hide_process_windows`.
pub fn restore_process_windows(hwnds: &[isize]) {
    for &raw_hwnd in hwnds {
        if raw_hwnd == 0 {
            continue;
        }
        let hwnd = HWND(raw_hwnd as *mut c_void);
        unsafe {
            if IsWindow(hwnd).as_bool() {
                let _ = ShowWindowAsync(hwnd, SW_SHOW);
            }
        }
    }
}

struct MinimizedCheckState {
    target_pid: u32,
    has_visible_window: bool,
    any_iconic: bool,
    all_visible_iconic: bool,
}

unsafe extern "system" fn enum_minimized_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let state = &mut *(lparam.0 as *mut MinimizedCheckState);
    if IsWindowVisible(hwnd).as_bool() && window_belongs_to_pid(hwnd, state.target_pid) {
        state.has_visible_window = true;
        if IsIconic(hwnd).as_bool() {
            state.any_iconic = true;
        } else {
            state.all_visible_iconic = false;
        }
    }
    BOOL(1)
}

/// Returns `true` if `pid` has at least one visible window (including hosted UWP
/// `ApplicationFrameWindow`s) and all of its visible windows are minimized (`IsIconic`).
#[must_use]
pub fn is_process_minimized(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let mut state = MinimizedCheckState {
        target_pid: pid,
        has_visible_window: false,
        any_iconic: false,
        all_visible_iconic: true,
    };
    unsafe {
        let _ = EnumWindows(
            Some(enum_minimized_proc),
            LPARAM(&mut state as *mut MinimizedCheckState as isize),
        );
    }
    state.has_visible_window && state.any_iconic && state.all_visible_iconic
}

/// Returns the Windows Terminal Services session ID hosting `pid`.
#[must_use]
pub fn get_process_session_id(pid: u32) -> Option<u32> {
    if pid == 0 {
        return None;
    }
    let mut session_id: u32 = 0;
    unsafe { ProcessIdToSessionId(pid, &mut session_id) }
        .ok()
        .map(|()| session_id)
}

/// Runs the current `winlock-service.exe` binary inside `target_session_id` (using a duplicated
/// `LocalSystem` primary token with `TokenSessionId` set to `target_session_id` on `winsta0\default`)
/// and captures its stdout. Used by the Session-0 Windows Service to hide/restore Session-1 windows
/// — including UAC-elevated apps like `3uLauncher.exe` / `3uTools.exe` that UIPI blocks from lower-privilege UIs.
fn run_self_in_session_capture(target_session_id: u32, args: &[String]) -> WinResult<String> {
    let exe_path = std::env::current_exe()
        .map_err(|e| WinError::InvalidArgument(format!("current_exe failed: {e}")))?;

    let mut cur_token = HANDLE::default();
    unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_DUPLICATE
                | TOKEN_ASSIGN_PRIMARY
                | TOKEN_QUERY
                | TOKEN_ADJUST_DEFAULT
                | TOKEN_ADJUST_SESSIONID,
            &mut cur_token,
        )
    }
    .map_err(WinError::Win32)?;
    let _cur_guard = OwnedHandle(cur_token);

    let mut dup_token = HANDLE::default();
    unsafe {
        DuplicateTokenEx(
            cur_token,
            TOKEN_ASSIGN_PRIMARY
                | TOKEN_DUPLICATE
                | TOKEN_QUERY
                | TOKEN_ADJUST_DEFAULT
                | TOKEN_ADJUST_SESSIONID,
            None,
            SecurityIdentification,
            TokenPrimary,
            &mut dup_token,
        )
    }
    .map_err(WinError::Win32)?;
    let _dup_guard = OwnedHandle(dup_token);

    unsafe {
        SetTokenInformation(
            dup_token,
            TokenSessionId,
            (&target_session_id as *const u32).cast::<c_void>(),
            size_of::<u32>() as u32,
        )
    }
    .map_err(WinError::Win32)?;

    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: BOOL(1),
    };
    let mut read_pipe = HANDLE::default();
    let mut write_pipe = HANDLE::default();
    unsafe { CreatePipe(&mut read_pipe, &mut write_pipe, Some(&sa), 65_536) }
        .map_err(WinError::Win32)?;
    let _read_guard = OwnedHandle(read_pipe);
    let mut write_guard = Some(OwnedHandle(write_pipe));

    let _ = unsafe { SetHandleInformation(read_pipe, HANDLE_FLAG_INHERIT.0, Default::default()) };

    let mut cmdline = format!("\"{}\"", exe_path.display());
    for arg in args {
        cmdline.push(' ');
        cmdline.push_str(arg);
    }
    let mut cmd_wide: Vec<u16> = cmdline.encode_utf16().chain(std::iter::once(0)).collect();
    let mut desktop_wide: Vec<u16> = "winsta0\\default\0".encode_utf16().collect();

    let si = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
        lpDesktop: PWSTR(desktop_wide.as_mut_ptr()),
        dwFlags: STARTF_USESTDHANDLES,
        hStdOutput: write_pipe,
        hStdError: write_pipe,
        ..Default::default()
    };
    let mut pi = PROCESS_INFORMATION::default();

    unsafe {
        CreateProcessAsUserW(
            dup_token,
            None,
            PWSTR(cmd_wide.as_mut_ptr()),
            None,
            None,
            true,
            CREATE_NO_WINDOW,
            None,
            None,
            &si,
            &mut pi,
        )
    }
    .map_err(WinError::Win32)?;

    let _proc_guard = OwnedHandle(pi.hProcess);
    let _thread_guard = OwnedHandle(pi.hThread);
    // Close our copy of the write end so ReadFile hits EOF when the child exits.
    drop(write_guard.take());

    // Drain stdout concurrently on a tiny reader thread so >64KB output can never deadlock
    // WaitForSingleObject on the pipe buffer.
    let read_raw = read_pipe.0 as isize;
    let reader_handle = std::thread::Builder::new()
        .name("winlock-session-pipe-drain".into())
        .spawn(move || {
            let h = HANDLE(read_raw as *mut c_void);
            let mut output = Vec::new();
            let mut chunk = [0u8; 1024];
            loop {
                let mut bytes_read: u32 = 0;
                let ok = unsafe { ReadFile(h, Some(&mut chunk), Some(&mut bytes_read), None) };
                if ok.is_err() || bytes_read == 0 {
                    break;
                }
                output.extend_from_slice(&chunk[..bytes_read as usize]);
                if output.len() >= 65_536 {
                    break;
                }
            }
            output
        })
        .ok();

    let wait_res = unsafe { WaitForSingleObject(pi.hProcess, 1_500) };
    if wait_res != WAIT_OBJECT_0 {
        unsafe {
            let _ = TerminateProcess(pi.hProcess, 1);
            let _ = WaitForSingleObject(pi.hProcess, 250);
        }
        if let Some(h) = reader_handle {
            let _ = h.join();
        }
        return Err(WinError::InvalidArgument(
            "session helper timed out and was terminated".into(),
        ));
    }

    let output = reader_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();

    Ok(String::from_utf8_lossy(&output).trim().to_string())
}

/// Session-aware window hiding: calls `hide_process_windows(pid)` directly when in the same session,
/// or executes `winlock-service.exe --session-hide-pid <pid>` inside the target process's desktop
/// session when running as a Session-0 `LocalSystem` Windows Service.
#[must_use]
pub fn hide_process_windows_cross_session(pid: u32) -> Vec<isize> {
    if pid == 0 {
        return Vec::new();
    }
    let self_session = get_process_session_id(std::process::id()).unwrap_or(1);
    let target_session = get_process_session_id(pid).unwrap_or(self_session);
    if self_session != 0 || target_session == 0 {
        return hide_process_windows(pid);
    }

    let args = vec!["--session-hide-pid".to_string(), pid.to_string()];
    match run_self_in_session_capture(target_session, &args) {
        Ok(stdout) => stdout
            .split(',')
            .filter_map(|part| part.trim().parse::<isize>().ok())
            .filter(|&h| h != 0)
            .collect(),
        Err(_) => Vec::new(),
    }
}

/// Session-aware window restoration: restores hidden windows directly when in the interactive session,
/// or delegates to the active console session when running in Session 0 (`LocalSystem`).
pub fn restore_process_windows_cross_session(hwnds: &[isize]) {
    let valid: Vec<isize> = hwnds.iter().copied().filter(|&h| h != 0).collect();
    if valid.is_empty() {
        return;
    }
    let self_session = get_process_session_id(std::process::id()).unwrap_or(1);
    if self_session != 0 {
        restore_process_windows(&valid);
        return;
    }

    let target_session = unsafe { WTSGetActiveConsoleSessionId() };
    if target_session == 0 || target_session == u32::MAX {
        return;
    }
    let csv = valid
        .iter()
        .map(std::string::ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let args = vec!["--session-restore-hwnds".to_string(), csv];
    let _ = run_self_in_session_capture(target_session, &args);
}

/// Session-aware minimized state check (supports `on_minimize` auto-relock from Session 0).
#[must_use]
pub fn is_process_minimized_cross_session(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let self_session = get_process_session_id(std::process::id()).unwrap_or(1);
    let target_session = get_process_session_id(pid).unwrap_or(self_session);
    if self_session != 0 || target_session == 0 {
        return is_process_minimized(pid);
    }

    let args = vec!["--session-is-minimized".to_string(), pid.to_string()];
    run_self_in_session_capture(target_session, &args)
        .map(|s| s.trim() == "1")
        .unwrap_or(false)
}

unsafe extern "system" fn enum_uwp_child_pids_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let pids = &mut *(lparam.0 as *mut Vec<u32>);
    let mut child_pid: u32 = 0;
    GetWindowThreadProcessId(hwnd, Some(&mut child_pid));
    if child_pid != 0 && !pids.contains(&child_pid) {
        pids.push(child_pid);
    }
    BOOL(1)
}

unsafe extern "system" fn enum_visible_window_pids_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
    if !IsWindowVisible(hwnd).as_bool() {
        return BOOL(1);
    }
    let pids = &mut *(lparam.0 as *mut Vec<u32>);
    let mut pid: u32 = 0;
    GetWindowThreadProcessId(hwnd, Some(&mut pid));
    if pid != 0 && !pids.contains(&pid) {
        pids.push(pid);
    }
    let mut class_buf = [0u16; 128];
    let len = GetClassNameW(hwnd, &mut class_buf);
    if len > 0
        && String::from_utf16_lossy(&class_buf[..len as usize]) == APPLICATION_FRAME_WINDOW_CLASS
    {
        let _ = EnumChildWindows(hwnd, Some(enum_uwp_child_pids_proc), lparam);
    }
    BOOL(1)
}

/// Returns all distinct PIDs that currently own at least one visible top-level window
/// (including UWP/MSIX `CoreWindow` processes hosted inside `ApplicationFrameWindow`).
#[must_use]
pub fn list_visible_window_pids() -> Vec<u32> {
    let mut pids: Vec<u32> = Vec::new();
    unsafe {
        let _ = EnumWindows(
            Some(enum_visible_window_pids_proc),
            LPARAM(&mut pids as *mut Vec<u32> as isize),
        );
    }
    pids
}

/// Session-aware enumeration of all PIDs owning visible top-level windows on the active desktop.
#[must_use]
pub fn list_visible_window_pids_cross_session() -> Vec<u32> {
    let self_session = get_process_session_id(std::process::id()).unwrap_or(1);
    if self_session != 0 {
        return list_visible_window_pids();
    }
    let target_session = unsafe { WTSGetActiveConsoleSessionId() };
    if target_session == 0 || target_session == u32::MAX {
        return Vec::new();
    }
    let args = vec!["--session-visible-pids".to_string()];
    match run_self_in_session_capture(target_session, &args) {
        Ok(stdout) => stdout
            .split(',')
            .filter_map(|part| part.trim().parse::<u32>().ok())
            .filter(|&p| p != 0)
            .collect(),
        Err(_) => Vec::new(),
    }
}

/// Returns the active desktop user's idle duration in seconds.
///
/// Queries `WTSGetActiveConsoleSessionId` + `WTSQuerySessionInformationW(..., WTSSessionInfoEx, ...)`
/// first so a Session-0 `LocalSystem` Windows Service reads the interactive user's true idle time,
/// falling back to `GetLastInputInfo` when running in a user session or if WTS fails.
#[must_use]
pub fn get_user_idle_duration_secs() -> u64 {
    if let Some(secs) = query_wts_active_session_idle_secs() {
        return secs;
    }
    // Never fall back to GetLastInputInfo() in Session 0 (LocalSystem) because Session 0
    // receives zero keyboard/mouse input and returns system uptime, causing instant relock loops!
    if get_process_session_id(std::process::id()) == Some(0) {
        return 0;
    }
    query_last_input_info_secs().unwrap_or(0)
}

fn query_wts_active_session_idle_secs() -> Option<u64> {
    let session_id = unsafe { WTSGetActiveConsoleSessionId() };
    if session_id == u32::MAX {
        return None;
    }

    let mut buffer = PWSTR::null();
    let mut bytes_returned: u32 = 0;

    unsafe {
        WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            session_id,
            WTSSessionInfoEx,
            &mut buffer,
            &mut bytes_returned,
        )
        .ok()?;
    }

    let _guard = WtsMemoryGuard(buffer.0.cast::<c_void>());
    if buffer.0.is_null() || (bytes_returned as usize) < size_of::<WTSINFOEXW>() {
        return None;
    }

    let info_ex = unsafe { &*(buffer.0 as *const WTSINFOEXW) };
    if info_ex.Level != 1 {
        return None;
    }

    let level1 = unsafe { &info_ex.Data.WTSInfoExLevel1 };
    let last_input = level1.LastInputTime;
    let current = level1.CurrentTime;

    if last_input <= 0 || current < last_input {
        return None;
    }

    let elapsed_100ns = (current - last_input) as u64;
    Some(elapsed_100ns / 10_000_000)
}

fn query_last_input_info_secs() -> Option<u64> {
    let mut lii = LASTINPUTINFO {
        cbSize: size_of::<LASTINPUTINFO>() as u32,
        dwTime: 0,
    };
    let ok = unsafe { GetLastInputInfo(&mut lii) };
    if !ok.as_bool() {
        return None;
    }
    let now_ms = unsafe { GetTickCount64() } as u32;
    let idle_ms = now_ms.wrapping_sub(lii.dwTime);
    Some(u64::from(idle_ms) / 1000)
}
