//! Error types for native Windows integration operations.

use thiserror::Error;
use windows::core::HRESULT;
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, ERROR_NOT_FOUND, E_ACCESSDENIED,
};

/// Errors produced by `winlock-windows` native Win32, COM, WinRT, ETW, and WMI wrappers.
#[derive(Debug, Error)]
pub enum WinError {
    #[error("access denied")]
    AccessDenied,

    #[error("process not found: {0}")]
    ProcessNotFound(u32),

    #[error("win32 error: {0}")]
    Win32(#[from] windows::core::Error),

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("Windows Hello unavailable: {0}")]
    HelloUnavailable(String),

    #[error("DPAPI error: {0}")]
    Dpapi(String),

    #[error("ETW error: {0}")]
    Etw(String),

    #[error("WMI error: {0}")]
    Wmi(String),
}

pub type WinResult<T> = Result<T, WinError>;

impl WinError {
    /// Returns `true` when this error represents an OS/COM access-denied failure.
    #[must_use]
    pub fn is_access_denied(&self) -> bool {
        match self {
            Self::AccessDenied => true,
            Self::Win32(err) => {
                err.code() == E_ACCESSDENIED
                    || err.code() == HRESULT::from_win32(ERROR_ACCESS_DENIED.0)
            }
            _ => false,
        }
    }

    /// Converts a `windows::core::Error` returned by process APIs into `AccessDenied`,
    /// `ProcessNotFound(pid)`, or `Win32(err)`.
    #[must_use]
    pub fn from_process_error(pid: u32, err: windows::core::Error) -> Self {
        let hr = err.code();
        if hr == E_ACCESSDENIED || hr == HRESULT::from_win32(ERROR_ACCESS_DENIED.0) {
            Self::AccessDenied
        } else if hr == HRESULT::from_win32(ERROR_INVALID_PARAMETER.0)
            || hr == HRESULT::from_win32(ERROR_NOT_FOUND.0)
        {
            Self::ProcessNotFound(pid)
        } else {
            Self::Win32(err)
        }
    }
}
