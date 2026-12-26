//! Native Windows 11 theme, accent color, and DWM Mica / Mica Alt / Acrylic backdrop support.

use std::ffi::c_void;
use std::mem::size_of;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};
use windows::core::HSTRING;
use windows::Win32::Foundation::{BOOL, ERROR_SUCCESS, HWND};
use windows::Win32::Graphics::Dwm::{
    DwmExtendFrameIntoClientArea, DwmSetWindowAttribute, DWMSBT_AUTO, DWMSBT_NONE,
    DWMSBT_TRANSIENTWINDOW, DWMWA_SYSTEMBACKDROP_TYPE, DWMWA_USE_IMMERSIVE_DARK_MODE,
    DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegNotifyChangeKeyValue, RegOpenKeyExW,
    RegQueryValueExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_NOTIFY,
    KEY_READ, KEY_SET_VALUE, REG_DWORD, REG_NOTIFY_CHANGE_LAST_SET, REG_OPTION_NON_VOLATILE,
    REG_SZ, REG_VALUE_TYPE,
};
use windows::Win32::UI::Controls::MARGINS;
use windows::Win32::UI::WindowsAndMessaging::{
    GetWindowLongPtrW, SetWindowLongPtrW, SetWindowPos, GWL_STYLE, SWP_FRAMECHANGED,
    SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOOWNERZORDER, SWP_NOSIZE, SWP_NOZORDER, WS_SYSMENU,
};

use crate::error::{WinError, WinResult};

/// Requested Windows 11 DWM backdrop material.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowBackdrop {
    Mica,
    MicaAlt,
    Acrylic,
    Auto,
}

/// Live Windows 11 visual theme & computed Fluent 2 accent color palette.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsSystemTheme {
    pub is_dark: bool,
    pub accent_r: u8,
    pub accent_g: u8,
    pub accent_b: u8,
    pub accent_hex: String,
    pub accent_light_1: String,
    pub accent_light_2: String,
    pub accent_light_3: String,
    pub accent_dark_1: String,
    pub accent_dark_2: String,
    pub accent_dark_3: String,
    pub accent_fg_light_mode: String,
    pub accent_fg_dark_mode: String,
    pub supports_mica: bool,
    #[serde(default)]
    pub wallpaper_r: u8,
    #[serde(default)]
    pub wallpaper_g: u8,
    #[serde(default)]
    pub wallpaper_b: u8,
    #[serde(default)]
    pub wallpaper_mica_data_uri: Option<String>,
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

fn read_hkcu_dword(subkey: &str, value_name: &str) -> Option<u32> {
    let mut hkey = HKEY::default();
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            &HSTRING::from(subkey),
            0,
            KEY_READ,
            &mut hkey,
        )
    };
    if status != ERROR_SUCCESS {
        return None;
    }
    let _guard = OwnedRegKey(hkey);

    let mut reg_type = REG_VALUE_TYPE::default();
    let mut value: u32 = 0;
    let mut size = size_of::<u32>() as u32;
    let status = unsafe {
        RegQueryValueExW(
            hkey,
            &HSTRING::from(value_name),
            None,
            Some(&mut reg_type),
            Some((&mut value as *mut u32).cast::<u8>()),
            Some(&mut size),
        )
    };
    if status == ERROR_SUCCESS && reg_type == REG_DWORD && size == 4 {
        Some(value)
    } else {
        None
    }
}

fn read_hkcu_string(subkey: &str, value_name: &str) -> Option<String> {
    let mut hkey = HKEY::default();
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            &HSTRING::from(subkey),
            0,
            KEY_READ,
            &mut hkey,
        )
    };
    if status != ERROR_SUCCESS {
        return None;
    }
    let _guard = OwnedRegKey(hkey);

    let mut reg_type = REG_VALUE_TYPE::default();
    let mut size: u32 = 0;
    let status = unsafe {
        RegQueryValueExW(
            hkey,
            &HSTRING::from(value_name),
            None,
            Some(&mut reg_type),
            None,
            Some(&mut size),
        )
    };
    if status != ERROR_SUCCESS || reg_type != REG_SZ || !(2..=65_536).contains(&size) {
        return None;
    }

    let mut buf = vec![0u8; size as usize];
    let status = unsafe {
        RegQueryValueExW(
            hkey,
            &HSTRING::from(value_name),
            None,
            Some(&mut reg_type),
            Some(buf.as_mut_ptr()),
            Some(&mut size),
        )
    };
    if status != ERROR_SUCCESS {
        return None;
    }
    let wide: Vec<u16> = buf
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .take_while(|&c| c != 0)
        .collect();
    if wide.is_empty() {
        None
    } else {
        Some(String::from_utf16_lossy(&wide))
    }
}

/// Checks whether WinLock is configured to start automatically with Windows
/// (checks `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` and `HKLM\...\Run`).
#[must_use]
pub fn get_windows_autostart_enabled() -> bool {
    const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    if read_hkcu_string(RUN_KEY, "WinLock").is_some() {
        return true;
    }
    let mut hkey = HKEY::default();
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            &HSTRING::from(RUN_KEY),
            0,
            KEY_READ,
            &mut hkey,
        )
    };
    if status != ERROR_SUCCESS {
        return false;
    }
    let _guard = OwnedRegKey(hkey);
    let mut reg_type = REG_VALUE_TYPE::default();
    let mut size: u32 = 0;
    let status = unsafe {
        RegQueryValueExW(
            hkey,
            &HSTRING::from("WinLock"),
            None,
            Some(&mut reg_type),
            None,
            Some(&mut size),
        )
    };
    status == ERROR_SUCCESS && reg_type == REG_SZ && size > 2
}

/// Enables or disables starting WinLock minimized in the System Tray on Windows logon
/// via `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`.
pub fn set_windows_autostart_enabled(enabled: bool, exe_path: &str) -> WinResult<()> {
    const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    let mut hkey = HKEY::default();
    let status = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            &HSTRING::from(RUN_KEY),
            0,
            None,
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            None,
            &mut hkey,
            None,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(WinError::Win32(windows::core::Error::from(
            windows::core::HRESULT::from_win32(status.0),
        )));
    }
    let _guard = OwnedRegKey(hkey);

    if enabled {
        let cmd = format!("\"{}\" --minimized", exe_path.trim());
        let wide: Vec<u16> = cmd.encode_utf16().chain(std::iter::once(0)).collect();
        let bytes =
            unsafe { std::slice::from_raw_parts(wide.as_ptr().cast::<u8>(), wide.len() * 2) };
        let status =
            unsafe { RegSetValueExW(hkey, &HSTRING::from("WinLock"), 0, REG_SZ, Some(bytes)) };
        if status != ERROR_SUCCESS {
            return Err(WinError::Win32(windows::core::Error::from(
                windows::core::HRESULT::from_win32(status.0),
            )));
        }
    } else {
        let _ = unsafe { RegDeleteValueW(hkey, &HSTRING::from("WinLock")) };
        // Also attempt HKLM cleanup if present; report explicit AccessDenied if HKLM entry remains.
        let mut hklm_key = HKEY::default();
        if unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                &HSTRING::from(RUN_KEY),
                0,
                KEY_SET_VALUE,
                &mut hklm_key,
            )
        } == ERROR_SUCCESS
        {
            let _g = OwnedRegKey(hklm_key);
            let _ = unsafe { RegDeleteValueW(hklm_key, &HSTRING::from("WinLock")) };
        } else if get_windows_autostart_enabled() {
            return Err(WinError::AccessDenied);
        }
    }
    Ok(())
}

/// Queries the current Windows 11 system theme (`AppsUseLightTheme`) and DWM `AccentColor`,
/// computing the full Fluent 2 accent color ramp and a pre-blurred persistent Mica wallpaper sample.
#[must_use]
pub fn query_system_theme() -> WindowsSystemTheme {
    let apps_use_light = read_hkcu_dword(
        r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
        "AppsUseLightTheme",
    )
    .unwrap_or(1);
    let is_dark = apps_use_light == 0;

    // Windows stores AccentColor as 0xAABBGGRR in HKCU\Software\Microsoft\Windows\DWM.
    let raw_accent = read_hkcu_dword(r"Software\Microsoft\Windows\DWM", "AccentColor")
        .or_else(|| {
            read_hkcu_dword(
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\Accent",
                "AccentColorMenu",
            )
        })
        .unwrap_or(0xFF_C0_67_00); // Default Windows 11 blue (#0067C0 in ABGR)

    let r = (raw_accent & 0xFF) as u8;
    let g = ((raw_accent >> 8) & 0xFF) as u8;
    let b = ((raw_accent >> 16) & 0xFF) as u8;

    let mut theme = build_theme_from_rgb(is_dark, r, g, b);
    if let Some((wr, wg, wb, mica_uri)) = sample_desktop_wallpaper_mica() {
        theme.wallpaper_r = wr;
        theme.wallpaper_g = wg;
        theme.wallpaper_b = wb;
        theme.wallpaper_mica_data_uri = Some(mica_uri);
    }
    theme
}

/// Decodes any Windows wallpaper image (JPEG `TranscodedWallpaper`, PNG, BMP, TIFF) into a
/// compact `w x h` RGB buffer using built-in Windows `gdiplus.dll` (zero external image codecs).
fn decode_wallpaper_thumb_gdiplus(
    path: &std::path::Path,
    w: u32,
    h: u32,
) -> Option<image::RgbImage> {
    #[repr(C)]
    struct GdiplusStartupInput {
        gdiplus_version: u32,
        debug_event_callback: usize,
        suppress_background_thread: i32,
        suppress_external_codecs: i32,
    }

    #[link(name = "gdiplus")]
    extern "system" {
        fn GdiplusStartup(
            token: *mut usize,
            input: *const GdiplusStartupInput,
            output: *mut c_void,
        ) -> i32;
        fn GdiplusShutdown(token: usize);
        fn GdipLoadImageFromFile(filename: *const u16, image: *mut *mut c_void) -> i32;
        fn GdipCreateBitmapFromScan0(
            width: i32,
            height: i32,
            stride: i32,
            format: i32,
            scan0: *mut u8,
            bitmap: *mut *mut c_void,
        ) -> i32;
        fn GdipGetImageGraphicsContext(image: *mut c_void, graphics: *mut *mut c_void) -> i32;
        fn GdipSetInterpolationMode(graphics: *mut c_void, mode: i32) -> i32;
        fn GdipDrawImageRectI(
            graphics: *mut c_void,
            image: *mut c_void,
            x: i32,
            y: i32,
            width: i32,
            height: i32,
        ) -> i32;
        fn GdipBitmapGetPixel(bitmap: *mut c_void, x: i32, y: i32, color: *mut u32) -> i32;
        fn GdipDeleteGraphics(graphics: *mut c_void) -> i32;
        fn GdipDisposeImage(image: *mut c_void) -> i32;
    }

    const PIXEL_FORMAT_32BPP_ARGB: i32 = 0x0026_200A;
    const INTERPOLATION_HIGH_QUALITY_BILINEAR: i32 = 6;

    let wide_path: Vec<u16> = path
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        let mut token: usize = 0;
        let input = GdiplusStartupInput {
            gdiplus_version: 1,
            debug_event_callback: 0,
            suppress_background_thread: 0,
            suppress_external_codecs: 0,
        };
        if GdiplusStartup(&mut token, &input, std::ptr::null_mut()) != 0 {
            return None;
        }

        let mut src_img: *mut c_void = std::ptr::null_mut();
        let mut dst_bmp: *mut c_void = std::ptr::null_mut();
        let mut gfx: *mut c_void = std::ptr::null_mut();

        let result = (|| -> Option<image::RgbImage> {
            if GdipLoadImageFromFile(wide_path.as_ptr(), &mut src_img) != 0 || src_img.is_null() {
                return None;
            }
            if GdipCreateBitmapFromScan0(
                w as i32,
                h as i32,
                0,
                PIXEL_FORMAT_32BPP_ARGB,
                std::ptr::null_mut(),
                &mut dst_bmp,
            ) != 0
                || dst_bmp.is_null()
            {
                return None;
            }
            if GdipGetImageGraphicsContext(dst_bmp, &mut gfx) != 0 || gfx.is_null() {
                return None;
            }
            let _ = GdipSetInterpolationMode(gfx, INTERPOLATION_HIGH_QUALITY_BILINEAR);
            if GdipDrawImageRectI(gfx, src_img, 0, 0, w as i32, h as i32) != 0 {
                return None;
            }

            let mut rgb = image::RgbImage::new(w, h);
            for y in 0..h {
                for x in 0..w {
                    let mut argb: u32 = 0;
                    if GdipBitmapGetPixel(dst_bmp, x as i32, y as i32, &mut argb) == 0 {
                        let r = ((argb >> 16) & 0xFF) as u8;
                        let g = ((argb >> 8) & 0xFF) as u8;
                        let b = (argb & 0xFF) as u8;
                        rgb.put_pixel(x, y, image::Rgb([r, g, b]));
                    }
                }
            }
            Some(rgb)
        })();

        if !gfx.is_null() {
            let _ = GdipDeleteGraphics(gfx);
        }
        if !dst_bmp.is_null() {
            let _ = GdipDisposeImage(dst_bmp);
        }
        if !src_img.is_null() {
            let _ = GdipDisposeImage(src_img);
        }
        GdiplusShutdown(token);
        result
    }
}

type WallpaperCacheEntry = (String, u64, u64, (u8, u8, u8, String));

fn wallpaper_mica_cache() -> &'static Mutex<Option<WallpaperCacheEntry>> {
    static CACHE: OnceLock<Mutex<Option<WallpaperCacheEntry>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(None))
}

/// Samples the active Windows desktop wallpaper (`TranscodedWallpaper` or registry `WallPaper`)
/// into a tiny smooth Gaussian-blurred PNG data URI (~4 KB) plus dominant RGB.
/// Cached by `(path, len, mtime)` so repeated `query_system_theme()` calls return in <0.1ms.
fn sample_desktop_wallpaper_mica() -> Option<(u8, u8, u8, String)> {
    let mut candidates = Vec::new();
    if let Some(appdata) = std::env::var_os("APPDATA") {
        let p = std::path::PathBuf::from(appdata)
            .join("Microsoft")
            .join("Windows")
            .join("Themes")
            .join("TranscodedWallpaper");
        if p.exists() {
            candidates.push(p);
        }
    }
    if let Some(reg_wp) = read_hkcu_string(r"Control Panel\Desktop", "WallPaper") {
        let p = std::path::PathBuf::from(reg_wp.trim());
        if p.exists() {
            candidates.push(p);
        }
    }

    let first_path = candidates.first()?;
    let meta = std::fs::metadata(first_path).ok();
    let cache_path = first_path.to_string_lossy().to_ascii_lowercase();
    let cache_len = meta.as_ref().map(|m| m.len()).unwrap_or(0);
    let cache_mtime = meta
        .as_ref()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);

    if let Ok(guard) = wallpaper_mica_cache().lock() {
        if let Some((ref p, len, mtime, ref cached)) = *guard {
            if *p == cache_path && len == cache_len && mtime == cache_mtime {
                return Some(cached.clone());
            }
        }
    }

    let thumb = candidates.into_iter().find_map(|p| {
        decode_wallpaper_thumb_gdiplus(&p, 64, 36).or_else(|| {
            let bytes = std::fs::read(&p).ok()?;
            let img = image::load_from_memory(&bytes).ok()?;
            Some(
                img.resize_exact(64, 36, image::imageops::FilterType::Triangle)
                    .to_rgb8(),
            )
        })
    })?;

    let mut sum_r: u64 = 0;
    let mut sum_g: u64 = 0;
    let mut sum_b: u64 = 0;
    let count = (thumb.width() as u64) * (thumb.height() as u64);
    if count == 0 {
        return None;
    }
    for px in thumb.pixels() {
        sum_r += u64::from(px[0]);
        sum_g += u64::from(px[1]);
        sum_b += u64::from(px[2]);
    }

    let blurred_rgba = image::imageops::blur(&image::DynamicImage::ImageRgb8(thumb), 5.0);
    let blurred_rgb = image::DynamicImage::ImageRgba8(blurred_rgba).to_rgb8();

    let mut png_bytes = Vec::with_capacity(4096);
    image::DynamicImage::ImageRgb8(blurred_rgb)
        .write_to(
            &mut std::io::Cursor::new(&mut png_bytes),
            image::ImageFormat::Png,
        )
        .ok()?;
    let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &png_bytes);
    let data_uri = format!("data:image/png;base64,{b64}");

    let sampled = (
        (sum_r / count).min(255) as u8,
        (sum_g / count).min(255) as u8,
        (sum_b / count).min(255) as u8,
        data_uri,
    );

    if let Ok(mut guard) = wallpaper_mica_cache().lock() {
        *guard = Some((cache_path, cache_len, cache_mtime, sampled.clone()));
    }

    Some(sampled)
}

/// Builds a full Fluent 2 accent ramp from raw `(r, g, b)` and dark-mode state.
#[must_use]
pub fn build_theme_from_rgb(is_dark: bool, r: u8, g: u8, b: u8) -> WindowsSystemTheme {
    let (h, s, l) = rgb_to_hsl(r, g, b);

    let (l1r, l1g, l1b) = hsl_to_rgb(h, (s * 1.05).min(1.0), (l + 0.14).min(0.82));
    let (l2r, l2g, l2b) = hsl_to_rgb(h, (s * 1.05).min(1.0), (l + 0.24).min(0.88));
    let (l3r, l3g, l3b) = hsl_to_rgb(h, (s * 1.02).min(1.0), (l + 0.34).min(0.93));

    let (d1r, d1g, d1b) = hsl_to_rgb(h, (s * 1.04).min(1.0), (l - 0.08).max(0.18));
    let (d2r, d2g, d2b) = hsl_to_rgb(h, (s * 1.06).min(1.0), (l - 0.16).max(0.13));
    let (d3r, d3g, d3b) = hsl_to_rgb(h, (s * 1.06).min(1.0), (l - 0.24).max(0.09));

    let accent_fg_light_mode = contrasting_fg(d1r, d1g, d1b).to_string();
    let accent_fg_dark_mode = contrasting_fg(l2r, l2g, l2b).to_string();

    WindowsSystemTheme {
        is_dark,
        accent_r: r,
        accent_g: g,
        accent_b: b,
        accent_hex: format!("#{r:02x}{g:02x}{b:02x}"),
        accent_light_1: format!("#{l1r:02x}{l1g:02x}{l1b:02x}"),
        accent_light_2: format!("#{l2r:02x}{l2g:02x}{l2b:02x}"),
        accent_light_3: format!("#{l3r:02x}{l3g:02x}{l3b:02x}"),
        accent_dark_1: format!("#{d1r:02x}{d1g:02x}{d1b:02x}"),
        accent_dark_2: format!("#{d2r:02x}{d2g:02x}{d2b:02x}"),
        accent_dark_3: format!("#{d3r:02x}{d3g:02x}{d3b:02x}"),
        accent_fg_light_mode,
        accent_fg_dark_mode,
        supports_mica: true,
        wallpaper_r: r,
        wallpaper_g: g,
        wallpaper_b: b,
        wallpaper_mica_data_uri: None,
    }
}

/// Strips `WS_SYSMENU` from a borderless custom-titlebar window so Windows 11 DWM
/// never renders duplicate native caption buttons when `DwmExtendFrameIntoClientArea`
/// is active (including after Tauri/Tao restores `WS_SYSMENU` during `toggleMaximize`).
pub fn strip_native_caption_sysmenu(hwnd_raw: isize) {
    if hwnd_raw == 0 {
        return;
    }
    let hwnd = HWND(hwnd_raw as *mut c_void);
    unsafe {
        let style = GetWindowLongPtrW(hwnd, GWL_STYLE);
        if (style as u32 & WS_SYSMENU.0) != 0 {
            let next_style = (style as u32) & !WS_SYSMENU.0;
            SetWindowLongPtrW(hwnd, GWL_STYLE, next_style as isize);
            let _ = SetWindowPos(
                hwnd,
                None,
                0,
                0,
                0,
                0,
                SWP_NOMOVE
                    | SWP_NOSIZE
                    | SWP_NOZORDER
                    | SWP_NOOWNERZORDER
                    | SWP_NOACTIVATE
                    | SWP_FRAMECHANGED,
            );
        }
    }
}

/// Applies native Windows 11 DWM Mica / Mica Alt / Acrylic backdrop, rounded corners,
/// extended glass frame margins, and dark/light titlebar immersion to `hwnd`.
pub fn apply_window_backdrop(
    hwnd_raw: isize,
    backdrop: WindowBackdrop,
    is_dark: bool,
) -> WinResult<()> {
    if hwnd_raw == 0 {
        return Err(WinError::InvalidArgument("hwnd must be non-zero".into()));
    }
    let hwnd = HWND(hwnd_raw as *mut c_void);

    strip_native_caption_sysmenu(hwnd_raw);

    unsafe {
        // 1. Immersive dark mode attribute (synchronizes Mica tinting to dark/light).
        let dark_val: BOOL = if is_dark { BOOL(1) } else { BOOL(0) };
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            (&dark_val as *const BOOL).cast::<c_void>(),
            size_of::<BOOL>() as u32,
        );

        // 2. Native Windows 11 rounded corners.
        let corner = DWMWCP_ROUND;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            std::ptr::from_ref(&corner).cast::<c_void>(),
            size_of::<u32>() as u32,
        );

        // 3. Extend DWM frame across the full client area so Mica/Acrylic renders seamlessly.
        let margins = MARGINS {
            cxLeftWidth: -1,
            cxRightWidth: -1,
            cyTopHeight: -1,
            cyBottomHeight: -1,
        };
        let _ = DwmExtendFrameIntoClientArea(hwnd, &margins);

        // 4. System backdrop material (Windows 11 22H2+ build 22621+).
        // For Mica & MicaAlt we render our focus-invariant wallpaper-sampled Mica surface inside
        // the WebView so clicking the Taskbar never causes DWM to flash the window to flat gray.
        // Acrylic retains live DWM transient translucency.
        let backdrop_type = match backdrop {
            WindowBackdrop::Mica | WindowBackdrop::MicaAlt => DWMSBT_NONE,
            WindowBackdrop::Acrylic => DWMSBT_TRANSIENTWINDOW,
            WindowBackdrop::Auto => DWMSBT_AUTO,
        };
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_SYSTEMBACKDROP_TYPE,
            std::ptr::from_ref(&backdrop_type).cast::<c_void>(),
            size_of::<u32>() as u32,
        )?;
    }

    Ok(())
}

/// Handle for stopping background Windows theme & accent registry watchers.
pub struct ThemeWatcherHandle {
    stop: Arc<AtomicBool>,
    _threads: Vec<JoinHandle<()>>,
}

impl Drop for ThemeWatcherHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

/// Spawns lightweight OS registry notification threads on `Themes\Personalize` and `DWM`
/// so live Light/Dark toggles (including Auto Dark Mode) and Windows Accent Color edits
/// immediately invoke `on_change`.
pub fn spawn_system_theme_watcher<F>(on_change: F) -> ThemeWatcherHandle
where
    F: Fn(WindowsSystemTheme) + Send + Sync + 'static,
{
    let stop = Arc::new(AtomicBool::new(false));
    let cb = Arc::new(on_change);
    let keys = [
        r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
        r"Software\Microsoft\Windows\DWM",
        r"Control Panel\Desktop",
    ];

    let mut threads = Vec::new();
    for subkey in keys {
        let stop_flag = Arc::clone(&stop);
        let cb_ref = Arc::clone(&cb);
        let subkey_owned = subkey.to_string();
        if let Ok(handle) = std::thread::Builder::new()
            .name(format!("winlock-theme-watch-{}", threads.len()))
            .spawn(move || {
                let mut hkey = HKEY::default();
                let status = unsafe {
                    RegOpenKeyExW(
                        HKEY_CURRENT_USER,
                        &HSTRING::from(subkey_owned.as_str()),
                        0,
                        KEY_NOTIFY,
                        &mut hkey,
                    )
                };
                if status != ERROR_SUCCESS {
                    return;
                }
                let _guard = OwnedRegKey(hkey);

                while !stop_flag.load(Ordering::Relaxed) {
                    let wait = unsafe {
                        RegNotifyChangeKeyValue(
                            hkey,
                            false,
                            REG_NOTIFY_CHANGE_LAST_SET,
                            None,
                            false,
                        )
                    };
                    if wait != ERROR_SUCCESS || stop_flag.load(Ordering::Relaxed) {
                        break;
                    }
                    cb_ref(query_system_theme());
                }
            })
        {
            threads.push(handle);
        }
    }

    ThemeWatcherHandle {
        stop,
        _threads: threads,
    }
}

fn contrasting_fg(r: u8, g: u8, b: u8) -> &'static str {
    // WCAG relative luminance check for crisp legibility on Fluent accent controls.
    let to_lin = |c: u8| {
        let s = f64::from(c) / 255.0;
        if s <= 0.03928 {
            s / 12.92
        } else {
            ((s + 0.055) / 1.055).powf(2.4)
        }
    };
    let lum = 0.2126 * to_lin(r) + 0.7152 * to_lin(g) + 0.0722 * to_lin(b);
    if lum > 0.36 {
        "#000000"
    } else {
        "#ffffff"
    }
}

fn rgb_to_hsl(r: u8, g: u8, b: u8) -> (f64, f64, f64) {
    let rf = f64::from(r) / 255.0;
    let gf = f64::from(g) / 255.0;
    let bf = f64::from(b) / 255.0;
    let max = rf.max(gf).max(bf);
    let min = rf.min(gf).min(bf);
    let l = (max + min) / 2.0;

    if (max - min).abs() < f64::EPSILON {
        return (0.0, 0.0, l);
    }

    let d = max - min;
    let s = if l > 0.5 {
        d / (2.0 - max - min)
    } else {
        d / (max + min)
    };

    let mut h = if (max - rf).abs() < f64::EPSILON {
        (gf - bf) / d + if gf < bf { 6.0 } else { 0.0 }
    } else if (max - gf).abs() < f64::EPSILON {
        (bf - rf) / d + 2.0
    } else {
        (rf - gf) / d + 4.0
    };
    h /= 6.0;

    (h, s, l)
}

fn hsl_to_rgb(h: f64, s: f64, l: f64) -> (u8, u8, u8) {
    if s <= f64::EPSILON {
        let v = (l * 255.0).round().clamp(0.0, 255.0) as u8;
        return (v, v, v);
    }

    let q = if l < 0.5 {
        l * (1.0 + s)
    } else {
        l + s - l * s
    };
    let p = 2.0 * l - q;

    let hue_to_rgb = |mut t: f64| {
        if t < 0.0 {
            t += 1.0;
        }
        if t > 1.0 {
            t -= 1.0;
        }
        if t < 1.0 / 6.0 {
            return p + (q - p) * 6.0 * t;
        }
        if t < 0.5 {
            return q;
        }
        if t < 2.0 / 3.0 {
            return p + (q - p) * (2.0 / 3.0 - t) * 6.0;
        }
        p
    };

    let r = (hue_to_rgb(h + 1.0 / 3.0) * 255.0)
        .round()
        .clamp(0.0, 255.0) as u8;
    let g = (hue_to_rgb(h) * 255.0).round().clamp(0.0, 255.0) as u8;
    let b = (hue_to_rgb(h - 1.0 / 3.0) * 255.0)
        .round()
        .clamp(0.0, 255.0) as u8;
    (r, g, b)
}
