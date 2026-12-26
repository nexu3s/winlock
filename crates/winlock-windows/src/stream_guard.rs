//! Stream Guard OS utilities (trigger detection, Windows notification suppression,
//! global Panic Veil hotkey) and Repair Mode BitLocker pre-flight inspection.

use std::ffi::c_void;
use std::mem::size_of;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;

use serde::{Deserialize, Serialize};
use windows::core::{HSTRING, PWSTR};
use windows::Win32::Foundation::{CloseHandle, LocalFree, ERROR_SUCCESS, HANDLE, HLOCAL, HWND};
use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_USER};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY,
    HKEY_CURRENT_USER, HKEY_USERS, KEY_READ, KEY_SET_VALUE, REG_DWORD, REG_OPTION_NON_VOLATILE,
    REG_VALUE_TYPE,
};
use windows::Win32::System::RemoteDesktop::{WTSGetActiveConsoleSessionId, WTSQueryUserToken};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    RegisterHotKey, UnregisterHotKey, HOT_KEY_MODIFIERS, MOD_ALT, MOD_CONTROL, MOD_NOREPEAT,
    MOD_SHIFT,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GetMessageW, PostThreadMessageW, MSG, WM_HOTKEY, WM_QUIT,
};

use crate::apps::list_running_processes_fast;
use crate::process::get_process_session_id;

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

    let Ok(procs) = list_running_processes_fast() else {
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

/// Resolves the active interactive user's registry root (`HKEY_USERS\<SID>`) when running
/// as Session-0 `LocalSystem`, falling back to `HKEY_CURRENT_USER` in interactive sessions.
fn open_active_user_notif_key(create: bool) -> Option<OwnedRegKey> {
    let self_session = get_process_session_id(std::process::id()).unwrap_or(1);
    if self_session == 0 {
        let active_session = unsafe { WTSGetActiveConsoleSessionId() };
        if active_session != 0 && active_session != u32::MAX {
            let mut token = HANDLE::default();
            if unsafe { WTSQueryUserToken(active_session, &mut token) }.is_ok() {
                let mut needed: u32 = 0;
                let _ = unsafe { GetTokenInformation(token, TokenUser, None, 0, &mut needed) };
                let sid_str = if needed > 0 && needed < 4096 {
                    let mut buf = vec![0u8; needed as usize];
                    if unsafe {
                        GetTokenInformation(
                            token,
                            TokenUser,
                            Some(buf.as_mut_ptr().cast::<c_void>()),
                            needed,
                            &mut needed,
                        )
                    }
                    .is_ok()
                    {
                        let user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
                        let mut wide_sid = PWSTR::null();
                        if unsafe { ConvertSidToStringSidW(user.User.Sid, &mut wide_sid) }.is_ok() {
                            let s = unsafe { wide_sid.to_string().ok() };
                            unsafe {
                                let _ = LocalFree(HLOCAL(wide_sid.0.cast::<c_void>()));
                            }
                            s
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                };
                unsafe {
                    let _ = CloseHandle(token);
                }

                if let Some(sid) = sid_str {
                    let subkey = format!(r"{sid}\{NOTIF_SETTINGS_KEY}");
                    let mut hkey = HKEY::default();
                    let status = if create {
                        unsafe {
                            RegCreateKeyExW(
                                HKEY_USERS,
                                &HSTRING::from(&subkey),
                                0,
                                None,
                                REG_OPTION_NON_VOLATILE,
                                KEY_READ | KEY_SET_VALUE,
                                None,
                                &mut hkey,
                                None,
                            )
                        }
                    } else {
                        unsafe {
                            RegOpenKeyExW(
                                HKEY_USERS,
                                &HSTRING::from(&subkey),
                                0,
                                KEY_SET_VALUE,
                                &mut hkey,
                            )
                        }
                    };
                    if status == ERROR_SUCCESS {
                        return Some(OwnedRegKey(hkey));
                    }
                }
            }
        }
    }

    let mut hkey = HKEY::default();
    let status = if create {
        unsafe {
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
        }
    } else {
        unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                &HSTRING::from(NOTIF_SETTINGS_KEY),
                0,
                KEY_SET_VALUE,
                &mut hkey,
            )
        }
    };
    if status == ERROR_SUCCESS {
        Some(OwnedRegKey(hkey))
    } else {
        None
    }
}

/// Sets Windows Toast Notification visibility in the active interactive user's profile
/// (`NOC_GLOBAL_SETTING_TOASTS_ENABLED`), working both in Session-0 `--service` mode
/// (`HKEY_USERS\<ActiveUserSid>`) and `--dev` mode (`HKEY_CURRENT_USER`).
pub fn set_windows_toasts_suppressed(suppress: bool) -> Option<u32> {
    let guard = open_active_user_notif_key(true)?;
    let hkey = guard.0;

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

/// Restores a previously captured `NOC_GLOBAL_SETTING_TOASTS_ENABLED` value in the active user hive.
pub fn restore_windows_toasts(previous_value: u32) {
    let Some(guard) = open_active_user_notif_key(false) else {
        return;
    };
    let bytes = previous_value.to_le_bytes();
    unsafe {
        let _ = RegSetValueExW(
            guard.0,
            &HSTRING::from(TOAST_ENABLED_VALUE),
            0,
            REG_DWORD,
            Some(&bytes),
        );
    }
}

/// Performs a lightweight, non-blocking read-only BitLocker protection check on the OS drive (`C:\`)
/// using the Windows Shell `System.Volume.BitLockerProtection` property (works without elevation).
#[must_use]
pub fn check_bitlocker_status() -> BitLockerStatus {
    #[repr(C)]
    struct PropertyKey {
        fmtid: windows::core::GUID,
        pid: u32,
    }
    #[repr(C)]
    struct PropVariantRaw {
        vt: u16,
        _res1: u16,
        _res2: u16,
        _res3: u16,
        val: u64,
        _pad: u64,
    }
    #[repr(C)]
    struct IPropertyStoreVtbl {
        query_interface: *const c_void,
        add_ref: *const c_void,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
        get_count: *const c_void,
        get_at: *const c_void,
        get_value:
            unsafe extern "system" fn(*mut c_void, *const PropertyKey, *mut PropVariantRaw) -> i32,
    }
    #[repr(C)]
    struct IPropertyStoreRaw {
        vtbl: *const IPropertyStoreVtbl,
    }

    #[link(name = "shell32")]
    extern "system" {
        fn SHGetPropertyStoreFromParsingName(
            psz_path: *const u16,
            pbc: *mut c_void,
            flags: u32,
            riid: *const windows::core::GUID,
            ppv: *mut *mut c_void,
        ) -> i32;
    }

    // IID_IPropertyStore = {886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99}
    const IID_PROPERTY_STORE: windows::core::GUID =
        windows::core::GUID::from_u128(0x886d_8eeb_8cf2_4446_8d02_cdba_1dbd_cf99);
    // PKEY_Volume_BitLockerProtection = {28636AA6-953D-11D2-B5D6-00C04FD918D0}, pid 5
    const PKEY_BITLOCKER_PROTECTION: PropertyKey = PropertyKey {
        fmtid: windows::core::GUID::from_u128(0x2863_6aa6_953d_11d2_b5d6_00c0_4fd9_18d0),
        pid: 5,
    };

    let drive = std::env::var("SystemDrive")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "C:".to_string());
    let path_str = format!("{}\\", drive.trim_end_matches('\\'));
    let wide_path: Vec<u16> = path_str.encode_utf16().chain(std::iter::once(0)).collect();

    let com_inited = unsafe {
        windows::Win32::System::Com::CoInitializeEx(
            None,
            windows::Win32::System::Com::COINIT_APARTMENTTHREADED,
        )
        .is_ok()
    };

    let mut store_ptr: *mut c_void = std::ptr::null_mut();
    let hr = unsafe {
        SHGetPropertyStoreFromParsingName(
            wide_path.as_ptr(),
            std::ptr::null_mut(),
            0, // GPS_DEFAULT
            &IID_PROPERTY_STORE,
            &mut store_ptr,
        )
    };

    let result = if hr >= 0 && !store_ptr.is_null() {
        let store = store_ptr.cast::<IPropertyStoreRaw>();
        let mut pv = PropVariantRaw {
            vt: 0,
            _res1: 0,
            _res2: 0,
            _res3: 0,
            val: 0,
            _pad: 0,
        };
        let get_hr =
            unsafe { ((*(*store).vtbl).get_value)(store_ptr, &PKEY_BITLOCKER_PROTECTION, &mut pv) };
        unsafe {
            ((*(*store).vtbl).release)(store_ptr);
        }
        // VT_I4 (3) or VT_UI4 (19): 1=On, 3=Encrypting, 5=On(WaitActivate); 2=Off, 4=Decrypting, 6=Suspended
        if get_hr >= 0 && (pv.vt == 3 || pv.vt == 19) {
            match (pv.val & 0xFFFF_FFFF) as u32 {
                1 | 3 | 5 => BitLockerStatus::Protected,
                2 | 4 | 6 => BitLockerStatus::Unprotected,
                _ => BitLockerStatus::Unknown,
            }
        } else {
            BitLockerStatus::Unknown
        }
    } else {
        BitLockerStatus::Unknown
    };

    if com_inited {
        unsafe {
            windows::Win32::System::Com::CoUninitialize();
        }
    }
    result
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
