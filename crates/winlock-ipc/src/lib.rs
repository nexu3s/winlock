//! Typed IPC protocol and SDDL-protected Windows Named Pipe transport for WinLock.

pub mod error;
pub mod pipe;
pub mod protocol;

pub use error::{IpcError, IpcResult};
pub use pipe::{
    build_sddl_string, create_secure_pipe_instance, inspect_client_peer, ClientPeerInfo,
    PipeEventSubscriber, PipeRpcClient, PipeSecurityMode, PipeServer, DEFAULT_PIPE_NAME,
};
pub use protocol::{
    encode_frame, read_frame, write_frame, AppGroup, AppKind, AuditEntry, AuditEventKind,
    AuditOutcome, AuthMethod, AuthProof, AuthResult, CredentialInput, IpcEnvelope, IpcEvent,
    IpcRequest, IpcResponse, LockPolicy, LockPromptPayload, LockedApp, PatternGridSize, Profile,
    RepairBlockedAttempt, RepairModeConfig, RepairModePreset, RepairModeStatus,
    RepairSessionReport, SecurityConfigSnapshot, ServiceStatus, StreamGuardConfig,
    StreamGuardStatus, UiAndSecuritySettings, UnlockOutcome, MAX_FRAME_SIZE,
};

/// Returns the underlying `winlock-core` crate version.
#[must_use]
pub fn core_version() -> &'static str {
    winlock_core::CRATE_VERSION
}

#[cfg(test)]
mod tests {
    use super::{core_version, DEFAULT_PIPE_NAME};

    #[test]
    fn ipc_defaults_are_valid() {
        assert_eq!(DEFAULT_PIPE_NAME, r"\\.\pipe\winlock-ipc");
        assert!(!core_version().is_empty());
    }
}
