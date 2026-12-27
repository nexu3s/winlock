//! Hardened GitHub Releases auto-updater for WinLock.
//!
//! Security guarantees:
//! - Strictly contacts only allowlisted GitHub HTTPS hosts (`api.github.com`, `github.com`,
//!   `objects.githubusercontent.com`, `release-assets.githubusercontent.com`, `releases.githubusercontent.com`).
//! - Disables automatic WinHTTP redirects and validates every redirect hop against the allowlist.
//! - Verifies downloaded installer bytes against the official release SHA-256 digest before execution;
//!   any hash mismatch immediately deletes the temporary file and aborts.
//! - Zero telemetry or tracking identifiers are transmitted.

use serde::Serialize;
use std::ffi::c_void;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter};

const ALLOWED_HTTPS_HOSTS: &[&str] = &[
    "api.github.com",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "releases.githubusercontent.com",
];

const MAX_API_BYTES: usize = 512 * 1024;
const MAX_INSTALLER_BYTES: u64 = 150 * 1024 * 1024;
const MAX_REDIRECT_HOPS: usize = 5;

#[derive(Debug, Clone, Serialize)]
pub struct UpdateCheckResult {
    pub status: String, // "up_to_date" | "update_available" | "offline"
    pub current_version: String,
    pub latest_version: Option<String>,
    pub release_url: Option<String>,
    pub release_notes: Option<String>,
    pub published_at: Option<String>,
    pub installer_name: Option<String>,
    pub installer_url: Option<String>,
    pub installer_size_bytes: Option<u64>,
    pub installer_sha256: Option<String>,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateProgressPayload {
    pub stage: String, // "downloading" | "verifying" | "launching" | "error"
    pub downloaded_bytes: u64,
    pub total_bytes: u64,
    pub percent: u8,
    pub message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedHttpsUrl {
    host: String,
    path_and_query: String,
}

pub fn parse_semver_tuple(raw: &str) -> Option<(u32, u32, u32)> {
    let clean = raw.trim().trim_start_matches(['v', 'V']);
    let core = clean.split('-').next().unwrap_or(clean);
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().unwrap_or("0").parse().ok()?;
    let patch = parts.next().unwrap_or("0").parse().ok()?;
    Some((major, minor, patch))
}

fn parse_and_validate_github_url(url: &str) -> Result<ParsedHttpsUrl, String> {
    let trimmed = url.trim();
    let rest = trimmed
        .strip_prefix("https://")
        .ok_or_else(|| "Only HTTPS GitHub URLs are permitted.".to_string())?;
    let (authority, path_part) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.contains('@') || authority.contains(':') {
        return Err("URL authority must not contain credentials or custom ports.".into());
    }
    let host_lower = authority.to_ascii_lowercase();
    if !ALLOWED_HTTPS_HOSTS.contains(&host_lower.as_str()) {
        return Err(format!(
            "Host '{host_lower}' is not in WinLock's GitHub HTTPS allowlist."
        ));
    }
    if path_part.contains('\r') || path_part.contains('\n') {
        return Err("Invalid characters in URL path.".into());
    }
    Ok(ParsedHttpsUrl {
        host: host_lower,
        path_and_query: path_part.to_string(),
    })
}

pub fn sanitize_installer_filename(name: &str) -> Result<String, String> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.contains(['/', '\\', ':', '*', '?', '"', '<', '>', '|'])
        || trimmed.contains("..")
    {
        return Err("Invalid installer filename.".into());
    }
    let lower = trimmed.to_ascii_lowercase();
    if !lower.starts_with("winlock-setup-") || !lower.ends_with(".exe") {
        return Err(format!("Unexpected installer filename '{trimmed}'."));
    }
    Ok(trimmed.to_string())
}

pub fn parse_sha256sums_for_file(contents: &str, filename: &str) -> Option<String> {
    let target_lower = filename.trim().to_ascii_lowercase();
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let hash = parts.next()?;
        let fname = parts.next()?.trim_start_matches('*').to_ascii_lowercase();
        if fname == target_lower && hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

fn normalize_sha256(raw: &str) -> Option<String> {
    let stripped = raw.trim().strip_prefix("sha256:").unwrap_or(raw.trim());
    if stripped.len() == 64 && stripped.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(stripped.to_ascii_lowercase())
    } else {
        None
    }
}

#[derive(Debug, Clone)]
struct SelectedAsset {
    name: String,
    url: String,
    size: Option<u64>,
    sha256: Option<String>,
    checksums_url: Option<String>,
}

fn select_installer_asset_for_arch(
    release: &serde_json::Value,
    target_arch: &str,
) -> Option<SelectedAsset> {
    let assets = release.get("assets")?.as_array()?;
    let suffix = if target_arch.eq_ignore_ascii_case("aarch64") {
        "-arm64.exe"
    } else {
        "-x64.exe"
    };

    let checksums_url = assets.iter().find_map(|a| {
        let n = a.get("name")?.as_str()?;
        if n.eq_ignore_ascii_case("SHA256SUMS.txt") {
            a.get("browser_download_url")
                .and_then(|v| v.as_str())
                .map(String::from)
        } else {
            None
        }
    });

    for asset in assets {
        let name = asset.get("name").and_then(|v| v.as_str()).unwrap_or("");
        let lower = name.to_ascii_lowercase();
        if lower.starts_with("winlock-setup-") && lower.ends_with(suffix) {
            let url = asset
                .get("browser_download_url")
                .and_then(|v| v.as_str())?
                .to_string();
            let size = asset.get("size").and_then(|v| v.as_u64());
            let sha256 = asset
                .get("digest")
                .and_then(|v| v.as_str())
                .and_then(normalize_sha256);
            return Some(SelectedAsset {
                name: name.to_string(),
                url,
                size,
                sha256,
                checksums_url,
            });
        }
    }
    None
}

#[link(name = "winhttp")]
extern "system" {
    fn WinHttpOpen(
        agent: *const u16,
        access_type: u32,
        proxy: *const u16,
        proxy_bypass: *const u16,
        flags: u32,
    ) -> *mut c_void;
    fn WinHttpConnect(
        session: *mut c_void,
        server_name: *const u16,
        server_port: u16,
        reserved: u32,
    ) -> *mut c_void;
    fn WinHttpOpenRequest(
        connect: *mut c_void,
        verb: *const u16,
        object_name: *const u16,
        version: *const u16,
        referrer: *const u16,
        accept_types: *const *const u16,
        flags: u32,
    ) -> *mut c_void;
    fn WinHttpSetOption(
        handle: *mut c_void,
        option: u32,
        buffer: *const c_void,
        buffer_len: u32,
    ) -> i32;
    fn WinHttpAddRequestHeaders(
        request: *mut c_void,
        headers: *const u16,
        headers_length: u32,
        modifiers: u32,
    ) -> i32;
    fn WinHttpSetTimeouts(
        handle: *mut c_void,
        resolve_ms: i32,
        connect_ms: i32,
        send_ms: i32,
        receive_ms: i32,
    ) -> i32;
    fn WinHttpSendRequest(
        request: *mut c_void,
        headers: *const u16,
        headers_length: u32,
        optional: *mut c_void,
        optional_length: u32,
        total_length: u32,
        context: usize,
    ) -> i32;
    fn WinHttpReceiveResponse(request: *mut c_void, reserved: *mut c_void) -> i32;
    fn WinHttpQueryHeaders(
        request: *mut c_void,
        info_level: u32,
        name: *const u16,
        buffer: *mut c_void,
        buffer_length: *mut u32,
        index: *mut u32,
    ) -> i32;
    fn WinHttpQueryDataAvailable(request: *mut c_void, available: *mut u32) -> i32;
    fn WinHttpReadData(request: *mut c_void, buffer: *mut u8, to_read: u32, read: *mut u32) -> i32;
    fn WinHttpCloseHandle(handle: *mut c_void) -> i32;
}

const WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY: u32 = 4;
const WINHTTP_FLAG_SECURE: u32 = 0x0080_0000;
const WINHTTP_ADDREQ_FLAG_ADD: u32 = 0x2000_0000;
const WINHTTP_OPTION_DISABLE_FEATURE: u32 = 63;
const WINHTTP_DISABLE_REDIRECTS: u32 = 0x0000_0002;
const WINHTTP_QUERY_STATUS_CODE: u32 = 19;
const WINHTTP_QUERY_CONTENT_LENGTH: u32 = 5;
const WINHTTP_QUERY_LOCATION: u32 = 33;
const WINHTTP_QUERY_FLAG_NUMBER: u32 = 0x2000_0000;
const INTERNET_DEFAULT_HTTPS_PORT: u16 = 443;

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

unsafe fn query_header_u32(req: *mut c_void, query: u32) -> Option<u32> {
    let mut val: u32 = 0;
    let mut len: u32 = std::mem::size_of::<u32>() as u32;
    let ok = WinHttpQueryHeaders(
        req,
        query | WINHTTP_QUERY_FLAG_NUMBER,
        std::ptr::null(),
        (&mut val as *mut u32).cast::<c_void>(),
        &mut len,
        std::ptr::null_mut(),
    );
    if ok != 0 {
        Some(val)
    } else {
        None
    }
}

unsafe fn query_header_string(req: *mut c_void, query: u32) -> Option<String> {
    let mut buf = vec![0u16; 2048];
    let mut len: u32 = (buf.len() * 2) as u32;
    let ok = WinHttpQueryHeaders(
        req,
        query,
        std::ptr::null(),
        buf.as_mut_ptr().cast::<c_void>(),
        &mut len,
        std::ptr::null_mut(),
    );
    if ok == 0 || len == 0 {
        return None;
    }
    let u16_len = (len as usize) / 2;
    let slice = &buf[..u16_len.min(buf.len())];
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    Some(String::from_utf16_lossy(&slice[..end]))
}

/// Performs an allowlisted HTTPS GET following at most `MAX_REDIRECT_HOPS` allowlisted redirects,
/// invoking `on_chunk(chunk, total_expected_bytes)` for each received chunk.
fn winhttp_https_get_stream<F>(
    initial_url: &str,
    extra_headers: &str,
    receive_timeout_ms: i32,
    max_bytes: u64,
    mut on_chunk: F,
) -> Result<u64, String>
where
    F: FnMut(&[u8], u64) -> Result<(), String>,
{
    let mut current_url = initial_url.to_string();
    let agent = to_wide(&format!("WinLock-Desktop/{}", env!("CARGO_PKG_VERSION")));
    let verb = to_wide("GET");

    unsafe {
        let session = WinHttpOpen(
            agent.as_ptr(),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        if session.is_null() {
            return Err("WinHttpOpen failed".into());
        }
        let _ = WinHttpSetTimeouts(session, 5000, 6000, 6000, receive_timeout_ms);

        let result = (|| -> Result<u64, String> {
            for _hop in 0..=MAX_REDIRECT_HOPS {
                let parsed = parse_and_validate_github_url(&current_url)?;
                let host_w = to_wide(&parsed.host);
                let path_w = to_wide(&parsed.path_and_query);

                let connect =
                    WinHttpConnect(session, host_w.as_ptr(), INTERNET_DEFAULT_HTTPS_PORT, 0);
                if connect.is_null() {
                    return Err("WinHttpConnect failed".into());
                }

                let req = WinHttpOpenRequest(
                    connect,
                    verb.as_ptr(),
                    path_w.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                    WINHTTP_FLAG_SECURE,
                );
                if req.is_null() {
                    let _ = WinHttpCloseHandle(connect);
                    return Err("WinHttpOpenRequest failed".into());
                }

                // Disable automatic redirects so every hop passes our strict host allowlist.
                let disable_flag = WINHTTP_DISABLE_REDIRECTS;
                let _ = WinHttpSetOption(
                    req,
                    WINHTTP_OPTION_DISABLE_FEATURE,
                    (&disable_flag as *const u32).cast::<c_void>(),
                    std::mem::size_of::<u32>() as u32,
                );

                if !extra_headers.is_empty() {
                    let hdrs_w = to_wide(extra_headers);
                    let _ = WinHttpAddRequestHeaders(
                        req,
                        hdrs_w.as_ptr(),
                        u32::MAX,
                        WINHTTP_ADDREQ_FLAG_ADD,
                    );
                }

                let sent =
                    WinHttpSendRequest(req, std::ptr::null(), 0, std::ptr::null_mut(), 0, 0, 0);
                let received = if sent != 0 {
                    WinHttpReceiveResponse(req, std::ptr::null_mut())
                } else {
                    0
                };

                if received == 0 {
                    let _ = WinHttpCloseHandle(req);
                    let _ = WinHttpCloseHandle(connect);
                    return Err("Unable to reach GitHub Releases".into());
                }

                let status = query_header_u32(req, WINHTTP_QUERY_STATUS_CODE).unwrap_or(0);
                if matches!(status, 301 | 302 | 303 | 307 | 308) {
                    let location = query_header_string(req, WINHTTP_QUERY_LOCATION);
                    let _ = WinHttpCloseHandle(req);
                    let _ = WinHttpCloseHandle(connect);
                    let next = location
                        .ok_or_else(|| "Redirect response missing Location header.".to_string())?;
                    // Validate redirect target immediately before looping.
                    let _ = parse_and_validate_github_url(&next)?;
                    current_url = next;
                    continue;
                }

                if status != 200 {
                    let _ = WinHttpCloseHandle(req);
                    let _ = WinHttpCloseHandle(connect);
                    return Err(format!("GitHub returned HTTP {status}."));
                }

                let total_expected = query_header_string(req, WINHTTP_QUERY_CONTENT_LENGTH)
                    .and_then(|s| s.trim().parse::<u64>().ok())
                    .unwrap_or(0);
                if total_expected > max_bytes {
                    let _ = WinHttpCloseHandle(req);
                    let _ = WinHttpCloseHandle(connect);
                    return Err("Remote file exceeds maximum allowed size.".into());
                }

                let mut total_read: u64 = 0;
                let mut stream_err: Option<String> = None;
                loop {
                    let mut avail: u32 = 0;
                    if WinHttpQueryDataAvailable(req, &mut avail) == 0 || avail == 0 {
                        break;
                    }
                    let to_read = avail.min(32_768);
                    let mut chunk = vec![0u8; to_read as usize];
                    let mut read: u32 = 0;
                    if WinHttpReadData(req, chunk.as_mut_ptr(), to_read, &mut read) == 0
                        || read == 0
                    {
                        break;
                    }
                    total_read = total_read.saturating_add(read as u64);
                    if total_read > max_bytes {
                        stream_err = Some("Download exceeded maximum permitted size.".into());
                        break;
                    }
                    if let Err(e) = on_chunk(&chunk[..read as usize], total_expected) {
                        stream_err = Some(e);
                        break;
                    }
                }

                let _ = WinHttpCloseHandle(req);
                let _ = WinHttpCloseHandle(connect);

                if let Some(err) = stream_err {
                    return Err(err);
                }
                return Ok(total_read);
            }

            Err("Too many redirects while contacting GitHub.".into())
        })();

        let _ = WinHttpCloseHandle(session);
        result
    }
}

fn fetch_text_allowlisted(url: &str, extra_headers: &str) -> Result<String, String> {
    let mut body = Vec::new();
    winhttp_https_get_stream(
        url,
        extra_headers,
        8_000,
        MAX_API_BYTES as u64,
        |chunk, _| {
            body.extend_from_slice(chunk);
            Ok(())
        },
    )?;
    if body.is_empty() {
        return Err("Empty response from GitHub.".into());
    }
    String::from_utf8(body).map_err(|e| format!("Invalid UTF-8 response: {e}"))
}

fn trim_release_notes(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.chars().count() <= 3000 {
        trimmed.to_string()
    } else {
        let mut s: String = trimmed.chars().take(3000).collect();
        s.push_str("\n...");
        s
    }
}

pub fn check_github_updates_blocking() -> UpdateCheckResult {
    let current = env!("CARGO_PKG_VERSION").to_string();
    let offline = |detail: String| UpdateCheckResult {
        status: "offline".into(),
        current_version: current.clone(),
        latest_version: None,
        release_url: Some("https://github.com/nexu3s/winlock/releases".into()),
        release_notes: None,
        published_at: None,
        installer_name: None,
        installer_url: None,
        installer_size_bytes: None,
        installer_sha256: None,
        detail: Some(detail),
    };

    let json_str = match fetch_text_allowlisted(
        "https://api.github.com/repos/nexu3s/winlock/releases/latest",
        "Accept: application/vnd.github+json\r\n",
    ) {
        Ok(s) => s,
        Err(e) => return offline(e),
    };

    let val: serde_json::Value = match serde_json::from_str(&json_str) {
        Ok(v) => v,
        Err(_) => return offline("Unexpected response from GitHub Releases.".into()),
    };

    let Some(tag) = val.get("tag_name").and_then(|v| v.as_str()) else {
        let msg = val
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("Unexpected response from GitHub Releases.")
            .to_string();
        return offline(msg);
    };

    let release_url = val
        .get("html_url")
        .and_then(|v| v.as_str())
        .map(String::from);
    let release_notes = val
        .get("body")
        .and_then(|v| v.as_str())
        .map(trim_release_notes)
        .filter(|s| !s.is_empty());
    let published_at = val
        .get("published_at")
        .and_then(|v| v.as_str())
        .map(String::from);

    let cur_v = parse_semver_tuple(&current).unwrap_or((1, 0, 0));
    let lat_v = parse_semver_tuple(tag).unwrap_or(cur_v);

    if lat_v <= cur_v {
        return UpdateCheckResult {
            status: "up_to_date".into(),
            current_version: current,
            latest_version: Some(tag.to_string()),
            release_url,
            release_notes,
            published_at,
            installer_name: None,
            installer_url: None,
            installer_size_bytes: None,
            installer_sha256: None,
            detail: None,
        };
    }

    let selected = select_installer_asset_for_arch(&val, std::env::consts::ARCH);
    let (installer_name, installer_url, installer_size_bytes, mut installer_sha256) = match selected
    {
        Some(a) => {
            let mut sha = a.sha256;
            if sha.is_none() {
                if let Some(sums_url) = a.checksums_url {
                    if let Ok(sums_txt) = fetch_text_allowlisted(&sums_url, "") {
                        sha = parse_sha256sums_for_file(&sums_txt, &a.name);
                    }
                }
            }
            (Some(a.name), Some(a.url), a.size, sha)
        }
        None => (None, None, None, None),
    };

    // Ensure installer_sha256 is clean lowercase 64-char hex if present.
    installer_sha256 = installer_sha256.and_then(|h| normalize_sha256(&h));

    UpdateCheckResult {
        status: "update_available".into(),
        current_version: current,
        latest_version: Some(tag.to_string()),
        release_url,
        release_notes,
        published_at,
        installer_name,
        installer_url,
        installer_size_bytes,
        installer_sha256,
        detail: None,
    }
}

fn updates_staging_dir() -> Result<PathBuf, String> {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .ok_or_else(|| "LOCALAPPDATA environment variable is unavailable.".to_string())?;
    let dir = base.join("WinLock").join("Updates");
    std::fs::create_dir_all(&dir)
        .map_err(|e| format!("Failed to create updates directory: {e}"))?;
    Ok(dir)
}

fn shell_execute_open(target: &str) -> Result<(), String> {
    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteW(
            hwnd: *mut c_void,
            operation: *const u16,
            file: *const u16,
            parameters: *const u16,
            directory: *const u16,
            show_cmd: i32,
        ) -> isize;
    }

    let op = to_wide("open");
    let file = to_wide(target);
    let res = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            op.as_ptr(),
            file.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1, // SW_SHOWNORMAL
        )
    };
    if res <= 32 {
        return Err(format!("Windows ShellExecuteW failed (code {res})."));
    }
    Ok(())
}

pub fn open_allowed_project_url(url: &str) -> Result<(), String> {
    let trimmed = url.trim();
    let ok = trimmed.starts_with("https://github.com/nexu3s/winlock")
        || trimmed.starts_with("https://nexu3s.github.io/winlock");
    if !ok {
        return Err("Only official WinLock GitHub and website URLs may be opened.".into());
    }
    shell_execute_open(trimmed)
}

fn emit_progress(
    app: &AppHandle,
    stage: &str,
    downloaded_bytes: u64,
    total_bytes: u64,
    message: Option<String>,
) {
    let percent = downloaded_bytes
        .saturating_mul(100)
        .checked_div(total_bytes)
        .unwrap_or(0)
        .min(100) as u8;
    let _ = app.emit(
        "winlock://update-progress",
        UpdateProgressPayload {
            stage: stage.to_string(),
            downloaded_bytes,
            total_bytes,
            percent,
            message,
        },
    );
}

pub fn download_and_launch_update_blocking(
    app: &AppHandle,
    installer_url: &str,
    expected_sha256: &str,
    installer_name: &str,
) -> Result<String, String> {
    let _ = parse_and_validate_github_url(installer_url)?;
    let expected_hash = normalize_sha256(expected_sha256).ok_or_else(|| {
        "Missing or invalid expected SHA-256 checksum; aborting update.".to_string()
    })?;
    let safe_name = sanitize_installer_filename(installer_name)?;

    let dir = updates_staging_dir()?;
    let part_path = dir.join(format!("{safe_name}.part"));
    let final_path = dir.join(&safe_name);

    let _ = std::fs::remove_file(&part_path);
    let mut file = File::create(&part_path)
        .map_err(|e| format!("Failed to create temporary update file: {e}"))?;

    emit_progress(app, "downloading", 0, 0, None);

    let mut downloaded: u64 = 0;
    let mut last_emit = Instant::now();
    let dl_res = winhttp_https_get_stream(
        installer_url,
        "",
        30_000,
        MAX_INSTALLER_BYTES,
        |chunk, total_expected| {
            file.write_all(chunk)
                .map_err(|e| format!("Failed writing update chunk: {e}"))?;
            downloaded = downloaded.saturating_add(chunk.len() as u64);
            if last_emit.elapsed() >= Duration::from_millis(120) {
                emit_progress(app, "downloading", downloaded, total_expected, None);
                last_emit = Instant::now();
            }
            Ok(())
        },
    );

    drop(file);
    if let Err(e) = dl_res {
        let _ = std::fs::remove_file(&part_path);
        emit_progress(app, "error", downloaded, 0, Some(e.clone()));
        return Err(e);
    }

    emit_progress(app, "verifying", downloaded, downloaded, None);

    let pe = winlock_windows::inspect_pe_identity(&part_path.to_string_lossy());
    let actual_hash = pe
        .sha256
        .as_deref()
        .and_then(normalize_sha256)
        .ok_or_else(|| {
            let _ = std::fs::remove_file(&part_path);
            "Failed to compute SHA-256 digest of downloaded installer.".to_string()
        })?;

    if actual_hash != expected_hash {
        let _ = std::fs::remove_file(&part_path);
        let msg = format!(
            "SHA-256 verification failed! Expected {expected_hash}, got {actual_hash}. Download deleted."
        );
        emit_progress(app, "error", downloaded, downloaded, Some(msg.clone()));
        return Err(msg);
    }

    let _ = std::fs::remove_file(&final_path);
    std::fs::rename(&part_path, &final_path).map_err(|e| {
        let _ = std::fs::remove_file(&part_path);
        format!("Failed to finalize verified installer: {e}")
    })?;

    emit_progress(app, "launching", downloaded, downloaded, None);

    let final_str = final_path.to_string_lossy().to_string();
    if !Path::new(&final_str).exists() {
        return Err("Verified installer disappeared before launch.".into());
    }
    shell_execute_open(&final_str)?;
    Ok(final_str)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_parsing_handles_tags_and_prereleases() {
        assert_eq!(parse_semver_tuple("v1.0.4"), Some((1, 0, 4)));
        assert_eq!(parse_semver_tuple("1.2.3-rc1"), Some((1, 2, 3)));
        assert_eq!(parse_semver_tuple("V2.10"), Some((2, 10, 0)));
        assert!(parse_semver_tuple("v1.0.4") > parse_semver_tuple("1.0.3"));
        assert_eq!(parse_semver_tuple("not-a-version"), None);
    }

    #[test]
    fn url_allowlist_blocks_http_and_spoofed_hosts() {
        assert!(parse_and_validate_github_url(
            "https://api.github.com/repos/nexu3s/winlock/releases/latest"
        )
        .is_ok());
        assert!(parse_and_validate_github_url(
            "https://objects.githubusercontent.com/github-production-release-asset/123"
        )
        .is_ok());
        assert!(parse_and_validate_github_url(
            "http://github.com/nexu3s/winlock/releases/download/v1.0.4/WinLock-Setup-1.0.4-x64.exe"
        )
        .is_err());
        assert!(parse_and_validate_github_url("https://github.com.evil.example/a.exe").is_err());
        assert!(parse_and_validate_github_url("https://user@github.com/a.exe").is_err());
        assert!(parse_and_validate_github_url("https://github.com:8443/a.exe").is_err());
    }

    #[test]
    fn installer_filename_sanitization_blocks_traversal() {
        assert_eq!(
            sanitize_installer_filename("WinLock-Setup-1.0.4-x64.exe").unwrap(),
            "WinLock-Setup-1.0.4-x64.exe"
        );
        assert!(sanitize_installer_filename("..\\evil.exe").is_err());
        assert!(sanitize_installer_filename("WinLock-Setup-1.0.4-x64.bat").is_err());
        assert!(sanitize_installer_filename("other-app.exe").is_err());
    }

    #[test]
    fn sha256sums_parser_matches_case_insensitively() {
        let content = "\
5D4B4F84470A1096F8191981A0FC78EEAF00574ED25C94B0724601A3C05DBF51  WinLock-Setup-1.0.3-x64.exe\r\n\
ee0f590e51681687b0394230311c397d7a89607b6a9076902224f2788989624f *WinLock-Setup-1.0.3-arm64.exe\r\n";
        assert_eq!(
            parse_sha256sums_for_file(content, "WinLock-Setup-1.0.3-x64.exe").as_deref(),
            Some("5d4b4f84470a1096f8191981a0fc78eeaf00574ed25c94b0724601a3c05dbf51")
        );
        assert_eq!(
            parse_sha256sums_for_file(content, "WinLock-Setup-1.0.3-arm64.exe").as_deref(),
            Some("ee0f590e51681687b0394230311c397d7a89607b6a9076902224f2788989624f")
        );
        assert!(parse_sha256sums_for_file(content, "missing.exe").is_none());
    }

    #[test]
    fn arch_asset_selector_picks_matching_binary_and_digest() {
        let json = serde_json::json!({
            "assets": [
                {
                    "name": "WinLock-Setup-1.0.4-x64.exe",
                    "browser_download_url": "https://github.com/nexu3s/winlock/releases/download/v1.0.4/WinLock-Setup-1.0.4-x64.exe",
                    "size": 9432548,
                    "digest": "sha256:5d4b4f84470a1096f8191981a0fc78eeaf00574ed25c94b0724601a3c05dbf51"
                },
                {
                    "name": "WinLock-Setup-1.0.4-arm64.exe",
                    "browser_download_url": "https://github.com/nexu3s/winlock/releases/download/v1.0.4/WinLock-Setup-1.0.4-arm64.exe",
                    "size": 9116614,
                    "digest": "sha256:ee0f590e51681687b0394230311c397d7a89607b6a9076902224f2788989624f"
                }
            ]
        });

        let x64 = select_installer_asset_for_arch(&json, "x86_64").expect("x64 asset");
        assert_eq!(x64.name, "WinLock-Setup-1.0.4-x64.exe");
        assert_eq!(
            x64.sha256.as_deref(),
            Some("5d4b4f84470a1096f8191981a0fc78eeaf00574ed25c94b0724601a3c05dbf51")
        );

        let arm = select_installer_asset_for_arch(&json, "aarch64").expect("arm64 asset");
        assert_eq!(arm.name, "WinLock-Setup-1.0.4-arm64.exe");
        assert_eq!(
            arm.sha256.as_deref(),
            Some("ee0f590e51681687b0394230311c397d7a89607b6a9076902224f2788989624f")
        );
    }
}
