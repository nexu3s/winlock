//! Error types for WinLock IPC framing, protocol validation, and Windows Named Pipe transport.

use thiserror::Error;

/// Errors returned by WinLock IPC protocol encoding/decoding and Named Pipe operations.
#[derive(Debug, Error)]
pub enum IpcError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("IPC frame size {len} bytes exceeds maximum allowed {max} bytes")]
    FrameTooLarge { len: usize, max: usize },

    #[error("empty IPC frame (0 bytes)")]
    EmptyFrame,

    #[error("protocol error: {0}")]
    Protocol(String),

    #[error("pipe security error: {0}")]
    Security(String),

    #[error("named pipe closed")]
    PipeClosed,

    #[error("Win32 error: {0}")]
    Win32(#[from] windows::core::Error),
}

/// Convenience result alias for WinLock IPC operations.
pub type IpcResult<T> = Result<T, IpcError>;
