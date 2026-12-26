//! Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`) master key wrapping.

use std::ffi::c_void;
use std::slice;

use serde::{Deserialize, Serialize};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN,
    CRYPT_INTEGER_BLOB,
};

use crate::error::{WinError, WinResult};

/// DPAPI protection scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DpapiScope {
    /// Bound to the current interactive user credentials (`--dev` mode).
    CurrentUser,
    /// Bound to the local machine (`LocalSystem` Windows Service mode).
    LocalMachine,
}

impl DpapiScope {
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::CurrentUser => "current_user",
            Self::LocalMachine => "local_machine",
        }
    }
}

struct LocalFreeGuard(*mut u8);

impl Drop for LocalFreeGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = LocalFree(HLOCAL(self.0.cast::<c_void>()));
            }
        }
    }
}

/// Protects `plaintext` with Windows DPAPI and optional `entropy`, scoped to `scope`.
pub fn protect_bytes(plaintext: &[u8], entropy: &[u8], scope: DpapiScope) -> WinResult<Vec<u8>> {
    let data_in = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(plaintext.len())
            .map_err(|_| WinError::InvalidArgument("plaintext exceeds u32 length".into()))?,
        pbData: plaintext.as_ptr() as *mut u8,
    };

    let entropy_blob = if entropy.is_empty() {
        None
    } else {
        Some(CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(entropy.len())
                .map_err(|_| WinError::InvalidArgument("entropy exceeds u32 length".into()))?,
            pbData: entropy.as_ptr() as *mut u8,
        })
    };

    let flags = CRYPTPROTECT_UI_FORBIDDEN
        | match scope {
            DpapiScope::CurrentUser => 0,
            DpapiScope::LocalMachine => CRYPTPROTECT_LOCAL_MACHINE,
        };

    let mut data_out = CRYPT_INTEGER_BLOB::default();

    unsafe {
        CryptProtectData(
            &data_in,
            PCWSTR::null(),
            entropy_blob
                .as_ref()
                .map(|blob| blob as *const CRYPT_INTEGER_BLOB),
            None,
            None,
            flags,
            &mut data_out,
        )
        .map_err(|err| WinError::Dpapi(format!("CryptProtectData failed: {err}")))?;

        let _guard = LocalFreeGuard(data_out.pbData);
        if data_out.pbData.is_null() || data_out.cbData == 0 {
            return Err(WinError::Dpapi(
                "CryptProtectData returned an empty output buffer".into(),
            ));
        }

        let slice = slice::from_raw_parts(data_out.pbData, data_out.cbData as usize);
        Ok(slice.to_vec())
    }
}

/// Unprotects a DPAPI `blob` using the matching `entropy`.
pub fn unprotect_bytes(blob: &[u8], entropy: &[u8]) -> WinResult<Vec<u8>> {
    if blob.is_empty() {
        return Err(WinError::Dpapi("empty DPAPI ciphertext blob".into()));
    }

    let data_in = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(blob.len())
            .map_err(|_| WinError::InvalidArgument("blob exceeds u32 length".into()))?,
        pbData: blob.as_ptr() as *mut u8,
    };

    let entropy_blob = if entropy.is_empty() {
        None
    } else {
        Some(CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(entropy.len())
                .map_err(|_| WinError::InvalidArgument("entropy exceeds u32 length".into()))?,
            pbData: entropy.as_ptr() as *mut u8,
        })
    };

    let mut data_out = CRYPT_INTEGER_BLOB::default();

    unsafe {
        CryptUnprotectData(
            &data_in,
            None,
            entropy_blob
                .as_ref()
                .map(|b| b as *const CRYPT_INTEGER_BLOB),
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut data_out,
        )
        .map_err(|err| WinError::Dpapi(format!("CryptUnprotectData failed: {err}")))?;

        let _guard = LocalFreeGuard(data_out.pbData);
        if data_out.pbData.is_null() {
            return Ok(Vec::new());
        }

        let slice = slice::from_raw_parts(data_out.pbData, data_out.cbData as usize);
        Ok(slice.to_vec())
    }
}
