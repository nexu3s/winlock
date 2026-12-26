//! Native Windows integration layer for WinLock.
//!
//! Provides DPAPI key wrapping, Win32/UWP process suspension/termination and window hiding,
//! real-time ETW/WMI process monitoring, Win32/UWP/running app discovery, HWND-bound Windows Hello,
//! and process/window hardening.

pub mod apps;
pub mod dpapi;
pub mod error;
pub mod hardening;
pub mod hello;
pub mod monitor;
pub mod pe_identity;
pub mod process;
pub mod stream_guard;
pub mod theme;

pub use apps::{
    extract_icon_data_uri, list_running_apps, list_running_processes, list_running_processes_fast,
    resolve_lnk_target, scan_uwp_apps, scan_win32_apps, AppKind, DiscoveredApp, RunningProcess,
};
pub use dpapi::{protect_bytes, unprotect_bytes, DpapiScope};
pub use error::{WinError, WinResult};
pub use hardening::{
    exclude_window_from_capture, get_window_display_affinity, harden_current_process_dacl,
};
pub use hello::{
    check_hello_availability, request_hello_verification_for_window,
    request_hello_verification_for_window_blocking, HelloAvailability, HelloVerifyOutcome,
};
pub use monitor::{
    start_process_monitor, start_process_monitor_with_capacity, MonitorBackend, ProcessEvent,
    ProcessMonitorHandle,
};
pub use pe_identity::{inspect_pe_identity, inspect_pe_version_only, PeIdentity};
pub use process::{
    exe_name_from_path, get_process_image_path, get_process_package_family_name,
    get_process_session_id, get_user_idle_duration_secs, hide_process_windows,
    hide_process_windows_cross_session, is_process_minimized, is_process_minimized_cross_session,
    list_visible_window_pids, list_visible_window_pids_cross_session, restore_process_windows,
    restore_process_windows_cross_session, resume_process, suspend_process, terminate_process,
};
pub use stream_guard::{
    check_bitlocker_status, detect_active_stream_triggers, parse_hotkey_chord,
    restore_windows_toasts, set_windows_toasts_suppressed, spawn_global_hotkey, BitLockerStatus,
    GlobalHotkeyHandle,
};
pub use theme::{
    apply_window_backdrop, build_theme_from_rgb, get_windows_autostart_enabled, query_system_theme,
    set_windows_autostart_enabled, spawn_system_theme_watcher, strip_native_caption_sysmenu,
    ThemeWatcherHandle, WindowBackdrop, WindowsSystemTheme,
};

pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crate_version_is_present() {
        assert!(!CRATE_VERSION.is_empty());
    }

    #[test]
    fn dpapi_roundtrip_and_wrong_entropy_fails() {
        let secret = b"winlock-master-key-32-byte-value";
        let entropy = b"winlock-vault-v1";

        let protected =
            protect_bytes(secret, entropy, DpapiScope::CurrentUser).expect("DPAPI protect failed");
        assert_ne!(protected.as_slice(), secret);

        let unprotected = unprotect_bytes(&protected, entropy).expect("DPAPI unprotect failed");
        assert_eq!(unprotected.as_slice(), secret);

        let wrong_entropy = unprotect_bytes(&protected, b"wrong-entropy");
        assert!(wrong_entropy.is_err());

        let empty_blob = unprotect_bytes(&[], entropy);
        assert!(matches!(empty_blob, Err(WinError::Dpapi(_))));
    }

    #[test]
    fn idle_duration_returns_sane_value() {
        let secs = get_user_idle_duration_secs();
        assert!(secs < 365 * 24 * 3600);
    }

    #[test]
    fn current_process_inspection_and_running_apps() {
        let pid = std::process::id();
        let path = get_process_image_path(pid).expect("current process path");
        assert!(!path.is_empty());

        let pfn = get_process_package_family_name(pid).expect("package family name query");
        assert!(pfn.is_none());

        let procs = list_running_processes().expect("list_running_processes");
        assert!(procs.iter().any(|p| p.pid == pid));

        let apps = list_running_apps().expect("list_running_apps");
        assert!(!apps.is_empty());
    }

    #[test]
    fn resolve_lnk_target_errors_on_missing_file() {
        let res = resolve_lnk_target(r"C:\nonexistent_winlock_path_12345\missing.lnk");
        assert!(matches!(res, Err(WinError::InvalidArgument(_))));
    }

    #[test]
    fn icon_extraction_handles_missing_and_valid_binaries() {
        assert!(extract_icon_data_uri(r"C:\nonexistent_winlock_path_12345\missing.exe").is_none());

        let notepad = r"C:\Windows\System32\notepad.exe";
        if std::path::Path::new(notepad).exists() {
            let uri = extract_icon_data_uri(notepad).expect("notepad icon");
            assert!(uri.starts_with("data:image/png;base64,"));
        }
    }

    #[test]
    fn null_hwnd_hardening_and_zero_pid_guards() {
        assert!(matches!(
            exclude_window_from_capture(0),
            Err(WinError::InvalidArgument(_))
        ));
        assert!(matches!(
            get_window_display_affinity(0),
            Err(WinError::InvalidArgument(_))
        ));
        assert!(hide_process_windows(0).is_empty());
        assert!(!is_process_minimized(0));
        assert!(matches!(
            suspend_process(0),
            Err(WinError::InvalidArgument(_))
        ));
        assert!(matches!(
            resume_process(0),
            Err(WinError::InvalidArgument(_))
        ));
        assert!(matches!(
            terminate_process(0, 1),
            Err(WinError::InvalidArgument(_))
        ));
    }

    #[test]
    fn hello_availability_check_does_not_panic() {
        let _avail = check_hello_availability();
    }

    #[test]
    fn kb_noise_filter_requires_non_empty_digit_suffix() {
        assert!(!apps::is_noise_uninstall_entry("KB"));
        assert!(!apps::is_noise_uninstall_entry("kb"));
        assert!(!apps::is_noise_uninstall_entry("KB Home Studio"));
        assert!(!apps::is_noise_uninstall_entry("KB123"));
        assert!(apps::is_noise_uninstall_entry("KB5034441"));
        assert!(apps::is_noise_uninstall_entry("KB5034441 Security Update"));
        assert!(apps::is_noise_uninstall_entry(
            "Microsoft Visual C++ 2022 Redistributable"
        ));
    }

    #[test]
    fn win32_app_id_is_collision_free_and_deterministic() {
        let id_a = apps::win32_app_id("app.exe", Some(r"C:\Program Files\VendorA\app.exe"));
        let id_b = apps::win32_app_id("app.exe", Some(r"C:\Program Files\VendorB\app.exe"));
        assert_ne!(id_a, id_b);
        assert!(id_a.starts_with("win32:app.exe:"));

        let id_a_norm = apps::win32_app_id("APP.EXE", Some("c:/program files/vendora/app.exe"));
        assert_eq!(id_a, id_a_norm);
    }

    #[test]
    fn oversized_png_icon_is_resized_to_max_64x64() {
        use base64::Engine as _;
        use image::{DynamicImage, ImageFormat, Rgba, RgbaImage};
        use std::io::Cursor;

        let big = RgbaImage::from_pixel(256, 128, Rgba([30, 120, 220, 255]));
        let mut raw_png = Vec::new();
        DynamicImage::ImageRgba8(big)
            .write_to(&mut Cursor::new(&mut raw_png), ImageFormat::Png)
            .expect("encode test png");

        let uri = apps::cap_png_bytes_to_data_uri(&raw_png).expect("capped icon data uri");
        let b64 = uri
            .strip_prefix("data:image/png;base64,")
            .expect("png data uri prefix");
        let decoded_bytes = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .expect("decode base64 png");
        assert!(decoded_bytes.len() <= 128 * 1024);

        let decoded_img = image::load_from_memory_with_format(&decoded_bytes, ImageFormat::Png)
            .expect("load resized png");
        assert!(decoded_img.width() <= 64);
        assert!(decoded_img.height() <= 64);
    }

    #[test]
    fn nt_device_path_maps_to_dos_drive_cleanly() {
        let mappings = [
            ("C:", r"\Device\HarddiskVolume1"),
            ("D:", r"\Device\HarddiskVolume10"),
        ];
        assert_eq!(
            monitor::map_nt_device_prefix_with(
                r"\Device\HarddiskVolume1\Windows\System32\notepad.exe",
                &mappings
            ),
            r"C:\Windows\System32\notepad.exe"
        );
        assert_eq!(
            monitor::map_nt_device_prefix_with(
                r"\Device\HarddiskVolume10\Games\tool.exe",
                &mappings
            ),
            r"D:\Games\tool.exe"
        );
        assert_eq!(
            monitor::map_nt_device_prefix_with(r"C:\AlreadyDos\app.exe", &mappings),
            r"C:\AlreadyDos\app.exe"
        );
    }

    #[test]
    fn system_theme_query_and_accent_ramp_work() {
        let sys = query_system_theme();
        assert!(sys.accent_hex.starts_with('#') && sys.accent_hex.len() == 7);
        assert!(sys.accent_light_2.starts_with('#') && sys.accent_dark_1.starts_with('#'));
        if let Some(ref uri) = sys.wallpaper_mica_data_uri {
            assert!(uri.starts_with("data:image/png;base64,"));
        }
        assert!(get_process_session_id(std::process::id()).is_some());

        let blue = build_theme_from_rgb(false, 0x00, 0x67, 0xC0);
        assert_eq!(blue.accent_hex, "#0067c0");
        assert_eq!(blue.accent_fg_light_mode, "#ffffff");
    }

    #[test]
    fn pe_identity_extracts_sha256_and_original_filename_for_notepad() {
        let notepad = r"C:\Windows\System32\notepad.exe";
        if std::path::Path::new(notepad).exists() {
            let id = inspect_pe_identity(notepad);
            assert!(id.sha256.as_ref().is_some_and(|h| h.len() == 64));
            assert!(id
                .original_filename
                .as_deref()
                .is_some_and(|n| n.contains("notepad")));
        }
        assert_eq!(
            parse_hotkey_chord("Ctrl+Shift+H"),
            Some((0x4000 | 0x0002 | 0x0004, 0x48))
        );
        assert!(parse_hotkey_chord("H").is_none());
    }
}
