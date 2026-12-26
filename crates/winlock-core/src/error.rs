//! Error types for `winlock-core`.

use thiserror::Error;

/// Unified error type returned by `winlock-core` operations.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("cryptographic operation failed: {0}")]
    Crypto(String),

    #[error("invalid credential format: {0}")]
    InvalidFormat(String),

    #[error("authentication failed")]
    AuthFailed,

    #[error("brute-force lockout active for {remaining_secs}s")]
    LockedOut { remaining_secs: u64 },

    #[error("vault not initialized")]
    NotInitialized,

    #[error("vault already initialized")]
    AlreadyInitialized,

    #[error("cannot disable last active primary authentication method")]
    CannotDisableLastAuthMethod,

    #[error("DPAPI scope mismatch: expected {expected}, found {actual}")]
    DpapiScopeMismatch { expected: String, actual: String },

    #[error("database error: {0}")]
    Database(#[from] rusqlite::Error),

    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("audit chain integrity violation at seq {seq}: {reason}")]
    AuditTampered { seq: i64, reason: String },

    #[error("not found: {0}")]
    NotFound(String),

    #[error("invalid backup or wrong passphrase")]
    BackupInvalid,
}

/// Result alias for `winlock-core`.
pub type CoreResult<T> = Result<T, CoreError>;
