//! PE binary identity extraction (SHA-256 hash + Win32 VersionInfo OriginalFilename/ProductName)
//! with size+mtime caching to defeat `.exe` rename/copy lock bypasses.

use std::collections::HashMap;
use std::ffi::c_void;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use windows::core::HSTRING;
use windows::Win32::Storage::FileSystem::{
    GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
};

const MAX_HASHED_FILE_BYTES: u64 = 256 * 1024 * 1024; // 256 MiB safety cap
const MAX_CACHE_ENTRIES: usize = 1024;

/// Cryptographic and PE metadata fingerprint for an executable file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeIdentity {
    pub sha256: Option<String>,
    pub original_filename: Option<String>,
    pub product_name: Option<String>,
}

type CacheKey = (String, u64, u64);

fn identity_cache() -> &'static Mutex<HashMap<CacheKey, PeIdentity>> {
    static CACHE: OnceLock<Mutex<HashMap<CacheKey, PeIdentity>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Inspects an executable on disk and returns its SHA-256 hash and PE `OriginalFilename` /
/// `ProductName`, using an in-memory `(path, size, mtime)` cache so repeated launches are sub-ms.
#[must_use]
pub fn inspect_pe_identity(path: &str) -> PeIdentity {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return PeIdentity::default();
    }

    let p = Path::new(trimmed);
    let Ok(meta) = std::fs::metadata(p) else {
        return PeIdentity::default();
    };
    if !meta.is_file() {
        return PeIdentity::default();
    }

    let size = meta.len();
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let key: CacheKey = (trimmed.to_ascii_lowercase(), size, mtime);

    if let Ok(cache) = identity_cache().lock() {
        if let Some(cached) = cache.get(&key) {
            return cached.clone();
        }
    }

    let sha256 = if size <= MAX_HASHED_FILE_BYTES {
        compute_file_sha256(p)
    } else {
        None
    };
    let (original_filename, product_name) = read_pe_version_strings(trimmed);

    let identity = PeIdentity {
        sha256,
        original_filename,
        product_name,
    };

    if let Ok(mut cache) = identity_cache().lock() {
        if cache.len() >= MAX_CACHE_ENTRIES {
            cache.clear();
        }
        cache.insert(key, identity.clone());
    }

    identity
}

/// Fast PE VersionInfo-only inspection (`OriginalFilename` / `ProductName`) without computing
/// a full-file SHA-256 hash. Used when scanning all currently running processes to avoid
/// hashing hundreds of megabytes of unrelated executables synchronously.
#[must_use]
pub fn inspect_pe_version_only(path: &str) -> PeIdentity {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return PeIdentity::default();
    }
    let p = Path::new(trimmed);
    let Ok(meta) = std::fs::metadata(p) else {
        return PeIdentity::default();
    };
    if !meta.is_file() {
        return PeIdentity::default();
    }
    let size = meta.len();
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let key: CacheKey = (trimmed.to_ascii_lowercase(), size, mtime);
    if let Ok(cache) = identity_cache().lock() {
        if let Some(cached) = cache.get(&key) {
            return cached.clone();
        }
    }
    let (original_filename, product_name) = read_pe_version_strings(trimmed);
    PeIdentity {
        sha256: None,
        original_filename,
        product_name,
    }
}

fn compute_file_sha256(path: &Path) -> Option<String> {
    let mut file = File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(hex::encode(hasher.finalize()))
}

fn read_pe_version_strings(path: &str) -> (Option<String>, Option<String>) {
    let wide_path = HSTRING::from(path);
    let mut handle: u32 = 0;
    let size = unsafe { GetFileVersionInfoSizeW(&wide_path, Some(&mut handle)) };
    if size == 0 || size > 4 * 1024 * 1024 {
        return (None, None);
    }

    let mut buffer = vec![0u8; size as usize];
    if unsafe {
        GetFileVersionInfoW(&wide_path, 0, size, buffer.as_mut_ptr().cast::<c_void>()).is_err()
    } {
        return (None, None);
    }

    // Query \VarFileInfo\Translation to discover the embedded (lang, codepage) pair.
    let mut trans_ptr: *mut c_void = std::ptr::null_mut();
    let mut trans_len: u32 = 0;
    let mut lang_cp_candidates: Vec<(u16, u16)> = Vec::new();

    if unsafe {
        VerQueryValueW(
            buffer.as_ptr().cast::<c_void>(),
            &HSTRING::from(r"\VarFileInfo\Translation"),
            &mut trans_ptr,
            &mut trans_len,
        )
        .as_bool()
    } && !trans_ptr.is_null()
        && trans_len >= 4
    {
        let count = (trans_len as usize) / 4;
        let pairs = unsafe { std::slice::from_raw_parts(trans_ptr.cast::<u16>(), count * 2) };
        for chunk in pairs.as_chunks::<2>().0 {
            lang_cp_candidates.push((chunk[0], chunk[1]));
        }
    }

    // Common English / Unicode fallbacks if translation table is omitted.
    lang_cp_candidates.push((0x0409, 0x04B0));
    lang_cp_candidates.push((0x0409, 0x04E4));
    lang_cp_candidates.push((0x0000, 0x04B0));

    let mut orig_name = None;
    let mut prod_name = None;

    for (lang, cp) in lang_cp_candidates {
        if orig_name.is_none() {
            orig_name = query_version_string(
                &buffer,
                &format!(r"\StringFileInfo\{lang:04x}{cp:04x}\OriginalFilename"),
            )
            .map(|s| s.to_ascii_lowercase());
        }
        if prod_name.is_none() {
            prod_name = query_version_string(
                &buffer,
                &format!(r"\StringFileInfo\{lang:04x}{cp:04x}\ProductName"),
            );
        }
        if orig_name.is_some() && prod_name.is_some() {
            break;
        }
    }

    (orig_name, prod_name)
}

fn query_version_string(block: &[u8], sub_block: &str) -> Option<String> {
    let mut value_ptr: *mut c_void = std::ptr::null_mut();
    let mut value_len: u32 = 0;
    let ok = unsafe {
        VerQueryValueW(
            block.as_ptr().cast::<c_void>(),
            &HSTRING::from(sub_block),
            &mut value_ptr,
            &mut value_len,
        )
        .as_bool()
    };
    if !ok || value_ptr.is_null() || value_len == 0 {
        return None;
    }

    let slice = unsafe { std::slice::from_raw_parts(value_ptr.cast::<u16>(), value_len as usize) };
    let trimmed_end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    let s = String::from_utf16_lossy(&slice[..trimmed_end])
        .trim()
        .to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}
