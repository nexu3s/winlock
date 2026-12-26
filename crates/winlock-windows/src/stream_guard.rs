//! Stream Guard OS utilities (trigger detection, Windows notification suppression,
//! global Panic Veil hotkey) and Repair Mode BitLocker pre-flight inspection.

use std::mem::size_of;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;

use serde::{Deserialize, Serialize};
use windows::core::HSTRING;
use windows::Win32::Foundation::{ERROR_SUCCESS, HWND};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY,
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, REG_DWORD,
    REG_OPTION_NON_VOLATILE, REG_VALUE_TYPE,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    RegisterHotKey, UnregisterHotKey, HOT_KEY_MODIFIERS, MOD_ALT, MOD_CONTROL, MOD_NOREPEAT,
    MOD_SHIFT,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GetMessageW, PostThreadMessageW, MSG, WM_HOTKEY, WM_QUIT,
};

use crate::apps::list_running_processes;

const NOTIF_SETTINGS_KEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Notifications\Settings";
const TOAST_ENABLED_VALUE: &str = "NOC_GLOBAL_SETTING_TOASTS_ENABLED";

/// BitLocker drive encryption pre-flight status for Repair / Lend My PC Mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BitLockerStatus {
    Protected,
    Unprotected,
    Unknown,
}

/// Checks running processes against `triggers` (lowercase `.exe` names such as
/// `obs64.exe`, `zoom.exe`, `ms-teams.exe`, `discord.exe`) and returns matched trigger names.
#[must_use]
pub fn detect_active_stream_triggers(triggers: &[String]) -> Vec<String> {
    if triggers.is_empty() {
        return Vec::new();
    }
    let normalized: Vec<String> = triggers
        .iter()
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect();
    if normalized.is_empty() {
        return Vec::new();
    }

    let Ok(procs) = list_running_processes() else {
        return Vec::new();
    };

    let mut found = Vec::new();
    for proc in procs {
        let lower = proc.name.to_ascii_lowercase();
        if normalized.iter().any(|t| t == &lower) && !found.contains(&lower) {
            found.push(lower);
        }
    }
    found.sort();
    found
}

struct OwnedRegKey(HKEY);

impl Drop for OwnedRegKey {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

/// Sets Windows Toast Notification visibility in the current interactive user's profile
/// (`NOC_GLOBAL_SETTING_TOASTS_ENABLED`). Returns the previous value (`Some(prev)`) so the
/// caller can cleanly restore the user's exact setting when Stream Guard disarms.
pub fn set_windows_toasts_suppressed(suppress: bool) -> Option<u32> {
    let mut hkey = HKEY::default();
    let status = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            &HSTRING::from(NOTIF_SETTINGS_KEY),
            0,
            None,
            REG_OPTION_NON_VOLATILE,
            KEY_READ | KEY_SET_VALUE,
            None,
            &mut hkey,
            None,
        )
    };
    if status != ERROR_SUCCESS {
        return None;
    }
    let _guard = OwnedRegKey(hkey);

    let mut reg_type = REG_VALUE_TYPE::default();
    let mut prev_val: u32 = 1;
    let mut size = size_of::<u32>() as u32;
    let had_prev = unsafe {
        RegQueryValueExW(
            hkey,
            &HSTRING::from(TOAST_ENABLED_VALUE),
            None,
            Some(&mut reg_type),
            Some((&mut prev_val as *mut u32).cast::<u8>()),
            Some(&mut size),
        )
    } == ERROR_SUCCESS
        && reg_type == REG_DWORD;

    let next_val: u32 = if suppress { 0 } else { 1 };
    let bytes = next_val.to_le_bytes();
    let write_status = unsafe {
        RegSetValueExW(
            hkey,
            &HSTRING::from(TOAST_ENABLED_VALUE),
            0,
            REG_DWORD,
            Some(&bytes),
        )
    };

    if write_status == ERROR_SUCCESS {
        Some(if had_prev { prev_val } else { 1 })
    } else {
        None
    }
}

/// Restores a previously captured `NOC_GLOBAL_SETTING_TOASTS_ENABLED` value.
pub fn restore_windows_toasts(previous_value: u32) {
    let mut hkey = HKEY::default();
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            &HSTRING::from(NOTIF_SETTINGS_KEY),
            0,
            KEY_SET_VALUE,
            &mut hkey,
        )
    };
    if status != ERROR_SUCCESS {
        return;
    }
    let _guard = OwnedRegKey(hkey);
    let bytes = previous_value.to_le_bytes();
    unsafe {
        let _ = RegSetValueExW(
            hkey,
            &HSTRING::from(TOAST_ENABLED_VALUE),
            0,
            REG_DWORD,
            Some(&bytes),
        );
    }
}

/// Performs a lightweight, non-blocking read-only BitLocker protection check on the OS drive.
#[must_use]
pub fn check_bitlocker_status() -> BitLockerStatus {
    // Check standard Windows BitLocker registry status keys (no elevation required to read).
    let mut hkey = HKEY::default();
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            &HSTRING::from(r"SYSTEM\CurrentControlSet\Control\BitLocker\Status"),
            0,
            KEY_READ,
            &mut hkey,
        )
    };
    if status == ERROR_SUCCESS {
        let _guard = OwnedRegKey(hkey);
        let mut reg_type = REG_VALUE_TYPE::default();
        let mut val: u32 = 0;
        let mut size = size_of::<u32>() as u32;
        if unsafe {
            RegQueryValueExW(
                hkey,
                &HSTRING::from("BootStatus"),
                None,
                Some(&mut reg_type),
                Some((&mut val as *mut u32).cast::<u8>()),
                Some(&mut size),
            )
        } == ERROR_SUCCESS
            && reg_type == REG_DWORD
        {
            return if val != 0 {
                BitLockerStatus::Protected
            } else {
                BitLockerStatus::Unprotected
            };
        }
    }

    // Fallback check via FVE / BitLocker volume protection policy indicator.
    let mut fve_key = HKEY::default();
    let fve_status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            &HSTRING::from(r"SOFTWARE\Microsoft\Windows\CurrentVersion\BitLocker"),
            0,
            KEY_READ,
            &mut fve_key,
        )
    };
    if fve_status == ERROR_SUCCESS {
        let _guard = OwnedRegKey(fve_key);
        return BitLockerStatus::Unknown;
    }

    BitLockerStatus::Unprotected
}

/// Handle owning the global Panic Veil hotkey thread (`Ctrl+Shift+H` by default).
pub struct GlobalHotkeyHandle {
    stop: Arc<AtomicBool>,
    thread_id: u32,
    thread: Option<JoinHandle<()>>,
}

impl Drop for GlobalHotkeyHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if self.thread_id != 0 {
            unsafe {
                let _ = PostThreadMessageW(
                    self.thread_id,
                    WM_QUIT,
                    windows::Win32::Foundation::WPARAM(0),
                    windows::Win32::Foundation::LPARAM(0),
                );
            }
        }
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

/// Parses a human-readable shortcut like `"Ctrl+Shift+H"` into `(HOT_KEY_MODIFIERS, vk_code)`.
#[must_use]
pub fn parse_hotkey_chord(chord: &str) -> Option<(u32, u32)> {
    let mut mods: u32 = MOD_NOREPEAT.0;
    let mut vk: Option<u32> = None;

    for raw_part in chord.split('+') {
        let part = raw_part.trim().to_ascii_uppercase();
        match part.as_str() {
            "CTRL" | "CONTROL" => mods |= MOD_CONTROL.0,
            "SHIFT" => mods |= MOD_SHIFT.0,
            "ALT" => mods |= MOD_ALT.0,
            s if s.len() == 1 => {
                let b = s.as_bytes()[0];
                if b.is_ascii_alphanumeric() {
                    vk = Some(u32::from(b));
                }
            }
            "F1" => vk = Some(0x70),
            "F2" => vk = Some(0x71),
            "F3" => vk = Some(0x72),
            "F4" => vk = Some(0x73),
            "F5" => vk = Some(0x74),
            "F6" => vk = Some(0x75),
            "F7" => vk = Some(0x76),
            "F8" => vk = Some(0x77),
            "F9" => vk = Some(0x78),
            "F10" => vk = Some(0x79),
            "F11" => vk = Some(0x7A),
            "F12" => vk = Some(0x7B),
            _ => {}
        }
    }

    let key = vk?;
    if mods == MOD_NOREPEAT.0 {
        return None;
    }
    Some((mods, key))
}

/// Registers a global Win32 hotkey (`RegisterHotKey`) on a dedicated lightweight message loop
/// thread and invokes `on_trigger` whenever the shortcut is pressed.
pub fn spawn_global_hotkey<F>(chord: &str, on_trigger: F) -> Option<GlobalHotkeyHandle>
where
    F: Fn() + Send + 'static,
{
    let (mods, vk) = parse_hotkey_chord(chord)?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop);
    let (tid_tx, tid_rx) = std::sync::mpsc::sync_channel::<Option<u32>>(1);

    let thread = std::thread::Builder::new()
        .name("winlock-panic-hotkey".into())
        .spawn(move || {
            let tid = unsafe { windows::Win32::System::Threading::GetCurrentThreadId() };
            const HOTKEY_ID: i32 = 0x574C; // 'WL'
            let reg_ok =
                unsafe { RegisterHotKey(HWND::default(), HOTKEY_ID, HOT_KEY_MODIFIERS(mods), vk) }
                    .is_ok();
            if !reg_ok {
                let _ = tid_tx.send(None);
                return;
            }
            let _ = tid_tx.send(Some(tid));

            let mut msg = MSG::default();
            while !stop_clone.load(Ordering::Relaxed) {
                let ret = unsafe { GetMessageW(&mut msg, HWND::default(), 0, 0) };
                if ret.0 <= 0 {
                    break;
                }
                if msg.message == WM_HOTKEY && msg.wParam.0 == HOTKEY_ID as usize {
                    on_trigger();
                }
            }

            unsafe {
                let _ = UnregisterHotKey(HWND::default(), HOTKEY_ID);
            }
        })
        .ok()?;

    let thread_id = tid_rx.recv().ok()??;
    Some(GlobalHotkeyHandle {
        stop,
        thread_id,
        thread: Some(thread),
    })
}
