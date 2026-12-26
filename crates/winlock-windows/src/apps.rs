//! Win32 Registry/`.lnk`, UWP/MSIX `PackageManager` + qualified PNG logos, running processes
//! (`CreateToolhelp32Snapshot`), and HICON-to-PNG `data:image/png;base64,...` extraction.

use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::io::Cursor;
use std::mem::size_of;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use image::imageops::FilterType;
use image::{DynamicImage, ImageFormat, RgbaImage};
use serde::{Deserialize, Serialize};
use windows::core::{Interface, HSTRING, PCWSTR, PWSTR};
use windows::Management::Deployment::PackageManager;
use windows::Win32::Foundation::{
    ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, RPC_E_CHANGED_MODE, S_FALSE, S_OK,
};
use windows::Win32::Graphics::Gdi::{
    CreateCompatibleDC, DeleteDC, DeleteObject, GetDIBits, GetObjectW, BITMAP, BITMAPINFO,
    BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HBITMAP, HDC, HGDIOBJ,
};
use windows::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_NORMAL, WIN32_FIND_DATAW};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, IPersistFile, CLSCTX_INPROC_SERVER,
    COINIT_APARTMENTTHREADED, STGM,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER,
    HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY, REG_DWORD, REG_EXPAND_SZ,
    REG_SAM_FLAGS, REG_SZ, REG_VALUE_TYPE,
};
use windows::Win32::System::WinRT::{RoInitialize, RoUninitialize, RO_INIT_MULTITHREADED};
use windows::Win32::UI::Shell::{
    ExtractIconExW, IShellLinkW, SHGetFileInfoW, ShellLink, SHFILEINFOW, SHGFI_ICON,
    SHGFI_LARGEICON,
};
use windows::Win32::UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, HICON, ICONINFO};

use crate::error::{WinError, WinResult};
use crate::process::{
    exe_name_from_path, get_process_image_path, get_process_package_family_name, OwnedHandle,
};

/// Application kind discovered on the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppKind {
    Win32,
    UwpMsix,
}

/// Discovered installed Win32 or UWP/MSIX application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredApp {
    pub id: String,
    pub display_name: String,
    pub kind: AppKind,
    pub exe_path: Option<String>,
    pub exe_name: String,
    pub package_family_name: Option<String>,
    pub aumid: Option<String>,
    pub icon_data_uri: Option<String>,
}

/// Currently running user/application process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunningProcess {
    pub pid: u32,
    pub name: String,
    pub exe_path: Option<String>,
    pub package_family_name: Option<String>,
    pub icon_data_uri: Option<String>,
}

struct ComStaGuard {
    should_uninit: bool,
}

impl ComStaGuard {
    fn init() -> WinResult<Self> {
        let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
        if hr == S_OK || hr == S_FALSE {
            Ok(Self {
                should_uninit: true,
            })
        } else if hr == RPC_E_CHANGED_MODE {
            Ok(Self {
                should_uninit: false,
            })
        } else {
            Err(WinError::Win32(windows::core::Error::from(hr)))
        }
    }
}

impl Drop for ComStaGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            unsafe {
                CoUninitialize();
            }
        }
    }
}

struct RoMtaGuard {
    should_uninit: bool,
}

impl RoMtaGuard {
    fn init() -> WinResult<Self> {
        match unsafe { RoInitialize(RO_INIT_MULTITHREADED) } {
            Ok(()) => Ok(Self {
                should_uninit: true,
            }),
            Err(err) if err.code() == RPC_E_CHANGED_MODE => Ok(Self {
                should_uninit: false,
            }),
            Err(err) => Err(WinError::Win32(err)),
        }
    }
}

impl Drop for RoMtaGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            unsafe {
                RoUninitialize();
            }
        }
    }
}

struct OwnedRegKey(HKEY);

impl Drop for OwnedRegKey {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0 .0.is_null() {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

struct IconGuard(HICON);

impl Drop for IconGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0 .0.is_null() {
            unsafe {
                let _ = DestroyIcon(self.0);
            }
        }
    }
}

struct GdiObjGuard(HGDIOBJ);

impl Drop for GdiObjGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0 .0.is_null() {
            unsafe {
                let _ = DeleteObject(self.0);
            }
        }
    }
}

struct DcGuard(HDC);

impl Drop for DcGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0 .0.is_null() {
            unsafe {
                let _ = DeleteDC(self.0);
            }
        }
    }
}

/// Resolves a `.lnk` Windows shortcut file to its target executable path using `IShellLinkW`.
pub fn resolve_lnk_target(path: &str) -> WinResult<String> {
    let p = Path::new(path);
    if !p.exists() {
        return Err(WinError::InvalidArgument(format!(
            "shortcut file does not exist: {path}"
        )));
    }

    let _com = ComStaGuard::init()?;
    let shell_link: IShellLinkW =
        unsafe { CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER) }?;
    let persist_file: IPersistFile = shell_link.cast()?;

    unsafe {
        persist_file.Load(&HSTRING::from(path), STGM(0))?;
    }

    let mut target_buf = vec![0u16; 1024];
    let mut find_data = WIN32_FIND_DATAW::default();
    unsafe {
        shell_link.GetPath(&mut target_buf, &mut find_data, 0)?;
    }

    let nul_pos = target_buf
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(target_buf.len());
    let resolved = String::from_utf16_lossy(&target_buf[..nul_pos])
        .trim()
        .to_string();

    if resolved.is_empty() {
        return Err(WinError::InvalidArgument(format!(
            "shortcut target is empty: {path}"
        )));
    }

    Ok(resolved)
}

/// Extracts the primary icon for `path` (`.exe`, `.dll`, `.ico`, or `"path,index"`) and
/// encodes it as a `data:image/png;base64,...` URI.
#[must_use]
pub fn extract_icon_data_uri(path: &str) -> Option<String> {
    let (clean_path, icon_index) = clean_icon_path_and_index(path);
    if clean_path.is_empty() {
        return None;
    }

    let icon_guard = unsafe { extract_hicon(&clean_path, icon_index) }?;
    hicon_to_png_data_uri(icon_guard.0)
}

fn clean_icon_path_and_index(raw: &str) -> (String, i32) {
    let trimmed = raw.trim().trim_matches('"').trim();
    if trimmed.is_empty() {
        return (String::new(), 0);
    }

    if let Some((left, right)) = trimmed.rsplit_once(',') {
        if let Ok(idx) = right.trim().parse::<i32>() {
            return (left.trim().trim_matches('"').to_string(), idx);
        }
    }
    (trimmed.to_string(), 0)
}

unsafe fn extract_hicon(path: &str, icon_index: i32) -> Option<IconGuard> {
    let wide = HSTRING::from(path);

    let mut large_icon = HICON::default();
    let count = ExtractIconExW(
        PCWSTR(wide.as_ptr()),
        icon_index,
        Some(&mut large_icon),
        None,
        1,
    );
    if count > 0 && !large_icon.is_invalid() && !large_icon.0.is_null() {
        return Some(IconGuard(large_icon));
    }

    if Path::new(path).exists() {
        let mut shfi = SHFILEINFOW::default();
        let res = SHGetFileInfoW(
            PCWSTR(wide.as_ptr()),
            FILE_ATTRIBUTE_NORMAL,
            Some(&mut shfi),
            size_of::<SHFILEINFOW>() as u32,
            SHGFI_ICON | SHGFI_LARGEICON,
        );
        if res != 0 && !shfi.hIcon.is_invalid() && !shfi.hIcon.0.is_null() {
            return Some(IconGuard(shfi.hIcon));
        }
    }

    None
}

fn hicon_to_png_data_uri(hicon: HICON) -> Option<String> {
    let mut icon_info = ICONINFO::default();
    unsafe {
        GetIconInfo(hicon, &mut icon_info).ok()?;
    }
    let _color_guard = GdiObjGuard(HGDIOBJ(icon_info.hbmColor.0));
    let _mask_guard = GdiObjGuard(HGDIOBJ(icon_info.hbmMask.0));

    let target_bitmap: HBITMAP =
        if !icon_info.hbmColor.is_invalid() && !icon_info.hbmColor.0.is_null() {
            icon_info.hbmColor
        } else {
            icon_info.hbmMask
        };
    if target_bitmap.is_invalid() || target_bitmap.0.is_null() {
        return None;
    }

    let mut bmp = BITMAP::default();
    let obj_res = unsafe {
        GetObjectW(
            HGDIOBJ(target_bitmap.0),
            size_of::<BITMAP>() as i32,
            Some((&mut bmp as *mut BITMAP).cast::<c_void>()),
        )
    };
    let width = if obj_res > 0 && bmp.bmWidth > 0 && bmp.bmWidth <= 256 {
        bmp.bmWidth
    } else {
        32
    };
    let height = if obj_res > 0 && bmp.bmHeight > 0 && bmp.bmHeight <= 256 {
        if icon_info.hbmColor.0.is_null() {
            (bmp.bmHeight / 2).max(1)
        } else {
            bmp.bmHeight
        }
    } else {
        32
    };

    let hdc = unsafe { CreateCompatibleDC(None) };
    if hdc.is_invalid() || hdc.0.is_null() {
        return None;
    }
    let _dc_guard = DcGuard(hdc);

    let mut bmi = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: width,
            biHeight: -height, // top-down DIB
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB.0,
            ..Default::default()
        },
        ..Default::default()
    };

    let mut pixels = vec![0u8; (width as usize) * (height as usize) * 4];
    let lines = unsafe {
        GetDIBits(
            hdc,
            target_bitmap,
            0,
            height as u32,
            Some(pixels.as_mut_ptr().cast::<c_void>()),
            &mut bmi,
            DIB_RGB_COLORS,
        )
    };
    if lines == 0 {
        return None;
    }

    let mut has_nonzero_alpha = false;
    let mut has_nonzero_rgb = false;
    for chunk in pixels.as_chunks_mut::<4>().0 {
        chunk.swap(0, 2); // BGRA -> RGBA
        if chunk[3] != 0 {
            has_nonzero_alpha = true;
        }
        if chunk[0] != 0 || chunk[1] != 0 || chunk[2] != 0 {
            has_nonzero_rgb = true;
        }
    }
    if !has_nonzero_alpha && has_nonzero_rgb {
        for chunk in pixels.as_chunks_mut::<4>().0 {
            if chunk[0] != 0 || chunk[1] != 0 || chunk[2] != 0 {
                chunk[3] = 255;
            }
        }
    }

    let rgba = RgbaImage::from_raw(width as u32, height as u32, pixels)?;
    encode_dynamic_icon_data_uri(DynamicImage::ImageRgba8(rgba))
}

const MAX_ICON_DIMENSION: u32 = 64;
const MAX_PNG_RAW_BYTES: usize = 64 * 1024;
const MAX_PNG_ENCODED_BYTES: usize = 128 * 1024;

fn encode_dynamic_icon_data_uri(img: DynamicImage) -> Option<String> {
    let resized = if img.width() > MAX_ICON_DIMENSION || img.height() > MAX_ICON_DIMENSION {
        img.resize(MAX_ICON_DIMENSION, MAX_ICON_DIMENSION, FilterType::Triangle)
    } else {
        img
    };

    let mut png_bytes = Vec::new();
    resized
        .write_to(&mut Cursor::new(&mut png_bytes), ImageFormat::Png)
        .ok()?;
    if png_bytes.len() > MAX_PNG_ENCODED_BYTES {
        return None;
    }

    let encoded = base64::engine::general_purpose::STANDARD.encode(&png_bytes);
    Some(format!("data:image/png;base64,{encoded}"))
}

pub(crate) fn cap_png_bytes_to_data_uri(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() || bytes.len() > 2 * 1024 * 1024 {
        return None;
    }

    let img = image::load_from_memory_with_format(bytes, ImageFormat::Png).ok()?;
    if img.width() <= MAX_ICON_DIMENSION
        && img.height() <= MAX_ICON_DIMENSION
        && bytes.len() <= MAX_PNG_RAW_BYTES
    {
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        return Some(format!("data:image/png;base64,{encoded}"));
    }

    encode_dynamic_icon_data_uri(img)
}

pub(crate) fn win32_app_id(exe_name: &str, exe_path: Option<&str>) -> String {
    let lower_exe = exe_name.to_ascii_lowercase();
    match exe_path.map(str::trim).filter(|p| !p.is_empty()) {
        Some(path) => {
            let normalized = path.replace('/', "\\").to_ascii_lowercase();
            let mut hash: u32 = 0x811c_9dc5;
            for byte in normalized.as_bytes() {
                hash ^= u32::from(*byte);
                hash = hash.wrapping_mul(0x0100_0193);
            }
            format!("win32:{lower_exe}:{hash:08x}")
        }
        None => format!("win32:{lower_exe}"),
    }
}

// ---------------------------------------------------------------------------
// Win32 Installed Apps Scanner (Registry Uninstall + Start Menu .lnk)
// ---------------------------------------------------------------------------

/// Scans installed Win32 applications from HKLM/HKCU Uninstall registry keys
/// (both 64-bit and WOW6432Node views) and Start Menu `.lnk` shortcuts.
pub fn scan_win32_apps() -> WinResult<Vec<DiscoveredApp>> {
    let mut apps: Vec<DiscoveredApp> = Vec::new();
    let mut seen_keys: HashSet<String> = HashSet::new();
    let mut icon_cache: HashMap<String, Option<String>> = HashMap::new();

    let reg_sources: &[(HKEY, &str, REG_SAM_FLAGS)] = &[
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            KEY_READ | KEY_WOW64_64KEY,
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            KEY_READ | KEY_WOW64_32KEY,
        ),
        (
            HKEY_CURRENT_USER,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            KEY_READ,
        ),
    ];

    for &(root, subkey, sam) in reg_sources {
        collect_uninstall_apps(
            root,
            subkey,
            sam,
            &mut apps,
            &mut seen_keys,
            &mut icon_cache,
        );
    }

    for dir in start_menu_directories() {
        if dir.exists() {
            collect_start_menu_shortcuts(&dir, 0, &mut apps, &mut seen_keys, &mut icon_cache);
        }
    }

    apps.sort_by(|a, b| {
        a.display_name
            .to_ascii_lowercase()
            .cmp(&b.display_name.to_ascii_lowercase())
    });
    Ok(apps)
}

fn collect_uninstall_apps(
    root: HKEY,
    subkey: &str,
    sam: REG_SAM_FLAGS,
    out: &mut Vec<DiscoveredApp>,
    seen_keys: &mut HashSet<String>,
    icon_cache: &mut HashMap<String, Option<String>>,
) {
    let Ok(parent) = open_reg_key(root, subkey, sam) else {
        return;
    };

    let mut index: u32 = 0;
    loop {
        let mut name_buf = [0u16; 256];
        let mut name_len = name_buf.len() as u32;
        let status = unsafe {
            RegEnumKeyExW(
                parent.0,
                index,
                PWSTR(name_buf.as_mut_ptr()),
                &mut name_len,
                None,
                PWSTR::null(),
                None,
                None,
            )
        };
        index += 1;

        if status == ERROR_NO_MORE_ITEMS {
            break;
        }
        if status != ERROR_SUCCESS {
            continue;
        }

        let subkey_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        let full_subkey = format!(r"{subkey}\{subkey_name}");
        let Ok(app_key) = open_reg_key(root, &full_subkey, sam) else {
            continue;
        };

        if read_reg_dword(app_key.0, "SystemComponent") == Some(1) {
            continue;
        }
        if read_reg_string(app_key.0, "ParentKeyName").is_some() {
            continue;
        }

        let Some(display_name) = read_reg_string(app_key.0, "DisplayName") else {
            continue;
        };
        let display_name = display_name.trim().to_string();
        if display_name.is_empty() || is_noise_uninstall_entry(&display_name) {
            continue;
        }

        let display_icon = read_reg_string(app_key.0, "DisplayIcon");
        let install_location = read_reg_string(app_key.0, "InstallLocation");

        let exe_path = resolve_exe_from_uninstall_fields(
            &display_name,
            display_icon.as_deref(),
            install_location.as_deref(),
        );
        let Some(exe_path) = exe_path else {
            continue;
        };

        let exe_name = exe_name_from_path(&exe_path);
        if exe_name.is_empty() || is_uninstaller_exe(&exe_name) {
            continue;
        }

        let dedupe_key = exe_path.to_ascii_lowercase();
        if !seen_keys.insert(dedupe_key) {
            continue;
        }

        let icon_source = display_icon.as_deref().unwrap_or(&exe_path);
        let icon_data_uri = cached_icon_extract(icon_cache, icon_source)
            .or_else(|| cached_icon_extract(icon_cache, &exe_path));
        let id = win32_app_id(&exe_name, Some(&exe_path));

        out.push(DiscoveredApp {
            id,
            display_name,
            kind: AppKind::Win32,
            exe_path: Some(exe_path),
            exe_name,
            package_family_name: None,
            aumid: None,
            icon_data_uri,
        });
    }
}

fn open_reg_key(root: HKEY, subkey: &str, sam: REG_SAM_FLAGS) -> WinResult<OwnedRegKey> {
    let mut handle = HKEY::default();
    let status = unsafe { RegOpenKeyExW(root, &HSTRING::from(subkey), 0, sam, &mut handle) };
    if status == ERROR_SUCCESS {
        Ok(OwnedRegKey(handle))
    } else {
        Err(WinError::Win32(windows::core::Error::from(
            windows::core::HRESULT::from_win32(status.0),
        )))
    }
}

fn read_reg_dword(hkey: HKEY, value_name: &str) -> Option<u32> {
    let mut value_type = REG_VALUE_TYPE::default();
    let mut data = [0u8; 4];
    let mut data_len = data.len() as u32;
    let status = unsafe {
        RegQueryValueExW(
            hkey,
            &HSTRING::from(value_name),
            None,
            Some(&mut value_type),
            Some(data.as_mut_ptr()),
            Some(&mut data_len),
        )
    };
    if status == ERROR_SUCCESS && value_type == REG_DWORD && data_len == 4 {
        Some(u32::from_le_bytes(data))
    } else {
        None
    }
}

fn read_reg_string(hkey: HKEY, value_name: &str) -> Option<String> {
    let h_name = HSTRING::from(value_name);
    let mut value_type = REG_VALUE_TYPE::default();
    let mut data_len: u32 = 0;

    let probe = unsafe {
        RegQueryValueExW(
            hkey,
            &h_name,
            None,
            Some(&mut value_type),
            None,
            Some(&mut data_len),
        )
    };
    if probe != ERROR_SUCCESS && probe != ERROR_MORE_DATA {
        return None;
    }
    if (value_type != REG_SZ && value_type != REG_EXPAND_SZ) || !(2..=65_536).contains(&data_len) {
        return None;
    }

    let mut buf = vec![0u8; data_len as usize];
    let status = unsafe {
        RegQueryValueExW(
            hkey,
            &h_name,
            None,
            Some(&mut value_type),
            Some(buf.as_mut_ptr()),
            Some(&mut data_len),
        )
    };
    if status != ERROR_SUCCESS {
        return None;
    }

    let u16_len = (data_len as usize) / 2;
    let mut wide = Vec::with_capacity(u16_len);
    for chunk in buf[..u16_len * 2].as_chunks::<2>().0 {
        let code = u16::from_le_bytes(*chunk);
        if code == 0 {
            break;
        }
        wide.push(code);
    }

    let mut text = String::from_utf16_lossy(&wide).trim().to_string();
    if value_type == REG_EXPAND_SZ && text.contains('%') {
        text = expand_env_strings(&text);
    }
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

fn expand_env_strings(input: &str) -> String {
    #[link(name = "kernel32")]
    extern "system" {
        fn ExpandEnvironmentStringsW(src: *const u16, dst: *mut u16, size: u32) -> u32;
    }
    let wide: Vec<u16> = input.encode_utf16().chain(std::iter::once(0)).collect();
    let needed = unsafe { ExpandEnvironmentStringsW(wide.as_ptr(), std::ptr::null_mut(), 0) };
    if needed == 0 || needed > 32_768 {
        return input.to_string();
    }
    let mut out = vec![0u16; needed as usize];
    let written = unsafe { ExpandEnvironmentStringsW(wide.as_ptr(), out.as_mut_ptr(), needed) };
    if written == 0 || written > needed {
        return input.to_string();
    }
    let end = out.iter().position(|&c| c == 0).unwrap_or(out.len());
    String::from_utf16_lossy(&out[..end]).trim().to_string()
}

pub(crate) fn is_noise_uninstall_entry(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    let is_kb_hotfix = lower.strip_prefix("kb").is_some_and(|rest| {
        !rest.is_empty() && rest.len() >= 5 && rest.chars().take(5).all(|c| c.is_ascii_digit())
    });
    is_kb_hotfix
        || lower.contains("redistributable")
        || lower.contains("visual c++")
        || lower.contains("windows sdk")
}

fn is_uninstaller_exe(exe_name: &str) -> bool {
    let lower = exe_name.to_ascii_lowercase();
    lower.starts_with("unins")
        || lower.contains("uninstall")
        || lower == "setup.exe"
        || lower == "msiexec.exe"
}

fn resolve_exe_from_uninstall_fields(
    display_name: &str,
    display_icon: Option<&str>,
    install_location: Option<&str>,
) -> Option<String> {
    if let Some(icon_raw) = display_icon {
        let (clean_path, _) = clean_icon_path_and_index(icon_raw);
        let p = Path::new(&clean_path);
        if p.extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
            && p.exists()
        {
            return Some(clean_path);
        }
    }

    if let Some(loc_raw) = install_location {
        let clean_loc = loc_raw.trim().trim_matches('"');
        let dir = Path::new(clean_loc);
        if dir.is_dir() {
            if let Ok(entries) = std::fs::read_dir(dir) {
                let name_token = display_name
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let mut fallback_exe: Option<String> = None;

                for entry in entries.flatten() {
                    let path = entry.path();
                    if path
                        .extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
                    {
                        let exe_lower = exe_name_from_path(&path.to_string_lossy());
                        if is_uninstaller_exe(&exe_lower) {
                            continue;
                        }
                        if !name_token.is_empty() && exe_lower.contains(&name_token) {
                            return Some(path.to_string_lossy().to_string());
                        }
                        if fallback_exe.is_none() {
                            fallback_exe = Some(path.to_string_lossy().to_string());
                        }
                    }
                }
                if fallback_exe.is_some() {
                    return fallback_exe;
                }
            }
        }
    }

    None
}

/// If a Start Menu shortcut points to a stub launcher (e.g. `3uLauncher.exe` or `Update.exe`)
/// and the same installation directory contains a real main executable matching the shortcut name
/// (e.g. `3uTools.exe`), resolve to the main executable so locking protects direct launches too.
fn prefer_main_exe_over_launcher_stub(raw_target: &str, shortcut_stem: &str) -> String {
    let target_path = Path::new(raw_target);
    let exe_lower = exe_name_from_path(raw_target);
    let is_stub =
        exe_lower.contains("launcher") || exe_lower == "update.exe" || exe_lower == "updater.exe";
    if !is_stub {
        return raw_target.to_string();
    }

    let Some(parent) = target_path.parent() else {
        return raw_target.to_string();
    };
    let clean_stem: String = shortcut_stem
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_lowercase();
    if clean_stem.len() < 2 {
        return raw_target.to_string();
    }

    let Ok(entries) = std::fs::read_dir(parent) else {
        return raw_target.to_string();
    };
    for entry in entries.flatten() {
        let cand = entry.path();
        if !cand.is_file() {
            continue;
        }
        let is_exe = cand
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("exe"));
        if !is_exe {
            continue;
        }
        let Some(cand_stem) = cand.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let norm_cand: String = cand_stem
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect::<String>()
            .to_ascii_lowercase();
        if norm_cand == clean_stem {
            return cand.to_string_lossy().to_string();
        }
    }

    raw_target.to_string()
}

fn start_menu_directories() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(program_data) = std::env::var("ProgramData") {
        dirs.push(
            PathBuf::from(program_data)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs"),
        );
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        dirs.push(
            PathBuf::from(appdata)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs"),
        );
    }
    dirs
}

fn collect_start_menu_shortcuts(
    dir: &Path,
    depth: usize,
    out: &mut Vec<DiscoveredApp>,
    seen_keys: &mut HashSet<String>,
    icon_cache: &mut HashMap<String, Option<String>>,
) {
    if depth > 4 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };

    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_start_menu_shortcuts(&path, depth + 1, out, seen_keys, icon_cache);
            continue;
        }
        let is_lnk = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("lnk"));
        if !is_lnk {
            continue;
        }

        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let lower_stem = stem.to_ascii_lowercase();
        if lower_stem.contains("uninstall")
            || lower_stem.contains("readme")
            || lower_stem.contains("help")
            || lower_stem.contains("manual")
        {
            continue;
        }

        let path_str = path.to_string_lossy().to_string();
        let Ok(raw_target) = resolve_lnk_target(&path_str) else {
            continue;
        };
        let target = prefer_main_exe_over_launcher_stub(&raw_target, stem);
        let target_path = Path::new(&target);
        let is_exe = target_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("exe"));
        if !is_exe || !target_path.exists() {
            continue;
        }

        let exe_name = exe_name_from_path(&target);
        if exe_name.is_empty() || is_uninstaller_exe(&exe_name) {
            continue;
        }

        let dedupe_key = target.to_ascii_lowercase();
        if !seen_keys.insert(dedupe_key) {
            continue;
        }

        let icon_data_uri = cached_icon_extract(icon_cache, &target);
        let id = win32_app_id(&exe_name, Some(&target));
        out.push(DiscoveredApp {
            id,
            display_name: stem.to_string(),
            kind: AppKind::Win32,
            exe_path: Some(target),
            exe_name,
            package_family_name: None,
            aumid: None,
            icon_data_uri,
        });
    }
}

fn cached_icon_extract(cache: &mut HashMap<String, Option<String>>, path: &str) -> Option<String> {
    let key = path.to_ascii_lowercase();
    if let Some(cached) = cache.get(&key) {
        return cached.clone();
    }
    let extracted = extract_icon_data_uri(path);
    cache.insert(key, extracted.clone());
    extracted
}

// ---------------------------------------------------------------------------
// UWP / MSIX Package Scanner (WinRT PackageManager + Qualified Logos)
// ---------------------------------------------------------------------------

/// Scans installed UWP/MSIX applications for the current user via WinRT `PackageManager`,
/// resolving qualified PNG package logos from disk into `data:image/png;base64,...`.
pub fn scan_uwp_apps() -> WinResult<Vec<DiscoveredApp>> {
    let handle = std::thread::Builder::new()
        .name("winlock-uwp-scan".into())
        .spawn(scan_uwp_apps_on_mta)
        .map_err(|err| {
            WinError::InvalidArgument(format!("failed to spawn UWP scanner thread: {err}"))
        })?;

    match handle.join() {
        Ok(res) => res,
        Err(_) => Err(WinError::InvalidArgument(
            "UWP scanner thread panicked".into(),
        )),
    }
}

fn scan_uwp_apps_on_mta() -> WinResult<Vec<DiscoveredApp>> {
    let _ro = RoMtaGuard::init()?;

    let manager = PackageManager::new()?;
    let packages = manager.FindPackagesByUserSecurityId(&HSTRING::new())?;

    let mut apps = Vec::new();
    let mut seen = HashSet::new();

    for package in packages {
        if package.IsFramework().unwrap_or(false) || package.IsResourcePackage().unwrap_or(false) {
            continue;
        }

        let Ok(pkg_id) = package.Id() else {
            continue;
        };
        let Ok(family_hstr) = pkg_id.FamilyName() else {
            continue;
        };
        let family_name = family_hstr.to_string();
        if family_name.is_empty() {
            continue;
        }

        let pkg_short_name = pkg_id
            .Name()
            .map(|n| n.to_string())
            .unwrap_or_else(|_| family_name.clone());

        let installed_path = package.InstalledPath().ok().map(|p| p.to_string());
        let manifest_info = installed_path
            .as_deref()
            .and_then(parse_appx_manifest_summary);

        let raw_display_name = package
            .DisplayName()
            .ok()
            .map(|s| s.to_string())
            .filter(|s| !s.is_empty() && !s.starts_with("ms-resource:"));

        let display_name = raw_display_name
            .or_else(|| {
                manifest_info
                    .as_ref()
                    .and_then(|m| m.display_name.clone())
                    .filter(|s| !s.starts_with("ms-resource:"))
            })
            .unwrap_or_else(|| pkg_short_name.clone());

        let app_id = manifest_info
            .as_ref()
            .and_then(|m| m.app_id.clone())
            .unwrap_or_else(|| "App".to_string());
        let aumid = format!("{family_name}!{app_id}");

        if !seen.insert(aumid.to_ascii_lowercase()) {
            continue;
        }

        let exe_rel = manifest_info.as_ref().and_then(|m| m.executable.clone());
        let exe_path = match (&installed_path, &exe_rel) {
            (Some(root), Some(rel)) => {
                let candidate = Path::new(root).join(rel);
                Some(candidate.to_string_lossy().to_string())
            }
            _ => None,
        };
        let exe_name = exe_rel
            .as_deref()
            .map(exe_name_from_path)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| pkg_short_name.to_ascii_lowercase());

        let logo_uri_str = package
            .Logo()
            .ok()
            .and_then(|uri| uri.AbsoluteUri().ok().or_else(|| uri.Path().ok()))
            .map(|u| u.to_string());

        let icon_data_uri = installed_path.as_deref().and_then(|root| {
            let rel_candidates = [
                manifest_info.as_ref().and_then(|m| m.logo.clone()),
                logo_uri_str.as_deref().and_then(uri_to_relative_asset_path),
            ];
            for candidate in rel_candidates.into_iter().flatten() {
                if let Some(uri) = resolve_qualified_logo_data_uri(root, &candidate) {
                    return Some(uri);
                }
            }
            None
        });

        apps.push(DiscoveredApp {
            id: format!("uwp:{family_name}"),
            display_name,
            kind: AppKind::UwpMsix,
            exe_path,
            exe_name,
            package_family_name: Some(family_name),
            aumid: Some(aumid),
            icon_data_uri,
        });
    }

    apps.sort_by(|a, b| {
        a.display_name
            .to_ascii_lowercase()
            .cmp(&b.display_name.to_ascii_lowercase())
    });
    Ok(apps)
}

struct AppxManifestSummary {
    app_id: Option<String>,
    executable: Option<String>,
    display_name: Option<String>,
    logo: Option<String>,
}

fn parse_appx_manifest_summary(installed_path: &str) -> Option<AppxManifestSummary> {
    let manifest_path = Path::new(installed_path).join("AppxManifest.xml");
    let xml = std::fs::read_to_string(manifest_path).ok()?;

    let app_tag = extract_xml_tag_slice(&xml, "<Application ")
        .or_else(|| extract_xml_tag_slice(&xml, "<Application>"));
    let app_id = app_tag.and_then(|tag| extract_xml_attr(tag, "Id"));
    let executable = app_tag.and_then(|tag| extract_xml_attr(tag, "Executable"));

    let visual_tag = extract_xml_tag_slice(&xml, "<uap:VisualElements ")
        .or_else(|| extract_xml_tag_slice(&xml, "<VisualElements "));
    let display_name = visual_tag
        .and_then(|tag| extract_xml_attr(tag, "DisplayName"))
        .or_else(|| extract_xml_inner_text(&xml, "<DisplayName>", "</DisplayName>"));

    let logo = visual_tag
        .and_then(|tag| {
            extract_xml_attr(tag, "Square44x44Logo")
                .or_else(|| extract_xml_attr(tag, "Square150x150Logo"))
        })
        .or_else(|| extract_xml_inner_text(&xml, "<Logo>", "</Logo>"));

    Some(AppxManifestSummary {
        app_id,
        executable,
        display_name,
        logo,
    })
}

fn extract_xml_tag_slice<'a>(xml: &'a str, start_marker: &str) -> Option<&'a str> {
    let start = xml.find(start_marker)?;
    let rest = &xml[start..];
    let end = rest.find('>')?;
    Some(&rest[..=end])
}

fn extract_xml_attr(tag: &str, attr_name: &str) -> Option<String> {
    for quote in ['"', '\''] {
        let pattern = format!("{attr_name}={quote}");
        if let Some(pos) = tag.find(&pattern) {
            let after = &tag[pos + pattern.len()..];
            if let Some(end) = after.find(quote) {
                let val = after[..end].trim();
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

fn extract_xml_inner_text(xml: &str, open: &str, close: &str) -> Option<String> {
    let start = xml.find(open)? + open.len();
    let end = xml[start..].find(close)?;
    let val = xml[start..start + end].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

fn uri_to_relative_asset_path(uri: &str) -> Option<String> {
    let trimmed = uri.trim();
    if let Some(rest) = trimmed.strip_prefix("ms-appx:///") {
        return Some(rest.replace('/', "\\"));
    }
    if let Some(rest) = trimmed.strip_prefix("ms-appx://") {
        if let Some((_, tail)) = rest.split_once('/') {
            return Some(tail.replace('/', "\\"));
        }
    }
    if let Some(rest) = trimmed.strip_prefix("file:///") {
        return Some(rest.replace('/', "\\"));
    }
    Some(trimmed.trim_start_matches(['/', '\\']).replace('/', "\\"))
}

fn resolve_qualified_logo_data_uri(installed_root: &str, relative_logo: &str) -> Option<String> {
    let full = Path::new(installed_root).join(relative_logo.trim_start_matches(['/', '\\']));
    let parent = full.parent()?;
    let stem = full.file_stem()?.to_string_lossy();
    let ext = full.extension().and_then(|e| e.to_str()).unwrap_or("png");

    let preferred_suffixes = [
        ".scale-200",
        ".targetsize-48",
        ".targetsize-48_altform-unplated",
        ".scale-150",
        ".scale-125",
        ".scale-100",
        ".targetsize-32",
        ".targetsize-24",
        "",
    ];

    for suffix in preferred_suffixes {
        let candidate = parent.join(format!("{stem}{suffix}.{ext}"));
        if candidate.is_file() {
            if let Some(uri) = read_png_file_as_data_uri(&candidate) {
                return Some(uri);
            }
        }
    }

    if parent.is_dir() {
        let stem_lower = stem.to_ascii_lowercase();
        let mut fallback_files: Vec<PathBuf> = std::fs::read_dir(parent)
            .ok()?
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && p.extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("png"))
                    && p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                        let n_lower = n.to_ascii_lowercase();
                        n_lower.starts_with(&stem_lower) && !n_lower.contains("contrast-")
                    })
            })
            .collect();
        fallback_files.sort();
        if let Some(best) = fallback_files.first() {
            return read_png_file_as_data_uri(best);
        }
    }

    None
}

fn read_png_file_as_data_uri(path: &Path) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    cap_png_bytes_to_data_uri(&bytes)
}

// ---------------------------------------------------------------------------
// Running Processes Snapshot (ToolHelp32)
// ---------------------------------------------------------------------------

/// Ultra-fast snapshot of running non-kernel processes WITHOUT icon extraction or PNG encoding.
/// Used by background service loops (Stream Guard, Repair Mode, Lock-All) to avoid GDI/CPU churn.
pub fn list_running_processes_fast() -> WinResult<Vec<RunningProcess>> {
    list_running_processes_impl(false)
}

/// Lists all running non-kernel processes using `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)`,
/// enriched with executable paths, UWP package family names, and cached base64 PNG icons.
pub fn list_running_processes() -> WinResult<Vec<RunningProcess>> {
    list_running_processes_impl(true)
}

fn list_running_processes_impl(include_icons: bool) -> WinResult<Vec<RunningProcess>> {
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }?;
    let _snap_guard = OwnedHandle(snapshot);

    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };

    let mut results = Vec::new();
    let mut icon_cache: HashMap<String, Option<String>> = HashMap::new();

    if unsafe { Process32FirstW(snapshot, &mut entry) }.is_err() {
        return Ok(results);
    }

    loop {
        let pid = entry.th32ProcessID;
        if pid > 4 {
            let nul_pos = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            let name = String::from_utf16_lossy(&entry.szExeFile[..nul_pos]);
            let exe_path = get_process_image_path(pid).ok();
            let package_family_name = get_process_package_family_name(pid).ok().flatten();
            let icon_data_uri = if include_icons {
                exe_path
                    .as_deref()
                    .and_then(|p| cached_icon_extract(&mut icon_cache, p))
            } else {
                None
            };

            results.push(RunningProcess {
                pid,
                name,
                exe_path,
                package_family_name,
                icon_data_uri,
            });
        }

        if unsafe { Process32NextW(snapshot, &mut entry) }.is_err() {
            break;
        }
    }

    results.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
            .then_with(|| a.pid.cmp(&b.pid))
    });
    Ok(results)
}

/// Lists running non-kernel applications deduplicated by executable path (or process name),
/// enriched with paths, UWP package family names, and cached base64 PNG icons.
pub fn list_running_apps() -> WinResult<Vec<RunningProcess>> {
    let all = list_running_processes()?;
    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut deduped: Vec<RunningProcess> = Vec::with_capacity(all.len());

    for proc_info in all {
        let key = proc_info
            .exe_path
            .as_deref()
            .map(str::to_ascii_lowercase)
            .unwrap_or_else(|| proc_info.name.to_ascii_lowercase());

        if let Some(&existing_idx) = seen.get(&key) {
            if deduped[existing_idx].exe_path.is_none() && proc_info.exe_path.is_some() {
                deduped[existing_idx] = proc_info;
            }
        } else {
            seen.insert(key, deduped.len());
            deduped.push(proc_info);
        }
    }

    Ok(deduped)
}
