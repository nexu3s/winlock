//! Typed IPC protocol schemas and length-prefixed JSON framing helpers.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub use winlock_core::{
    AppGroup, AppKind, AuditEntry, AuditEventKind, AuditOutcome, AuthMethod, CredentialInput,
    LockPolicy, LockedApp, PatternGridSize, Profile, RepairBlockedAttempt, RepairModeConfig,
    RepairModePreset, RepairSessionReport, SecurityConfigSnapshot, StreamGuardConfig,
    UiAndSecuritySettings,
};

use crate::error::{IpcError, IpcResult};

/// Maximum permitted payload length for a single length-prefixed IPC JSON frame (16 MiB).
pub const MAX_FRAME_SIZE: usize = 16 * 1024 * 1024;

/// Top-level framed message exchanged over the WinLock Named Pipe.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum IpcEnvelope {
    Request { id: u64, payload: IpcRequest },
    Response { id: u64, payload: IpcResponse },
    Event { event: IpcEvent },
}

/// Authentication proof required for privileged control-plane IPC operations.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "proof_kind", rename_all = "snake_case")]
pub enum AuthProof {
    Credential {
        credential: CredentialInput,
        totp_code: Option<String>,
    },
    AdminToken {
        token: String,
    },
}

/// Current runtime status snapshot reported by `winlock-service`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceStatus {
    pub initialized: bool,
    pub protection_active: bool,
    pub paused_until: Option<DateTime<Utc>>,
    pub active_profile_id: Option<String>,
    pub locked_app_count: usize,
    pub active_session_count: usize,
    pub monitor_backend: String,
    pub hello_available: bool,
    pub brute_force_locked_until: Option<DateTime<Utc>>,
    #[serde(default)]
    pub stream_guard_armed: bool,
    #[serde(default)]
    pub repair_mode_active: bool,
}

/// Live runtime status of Auto-Arm Stream Guard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamGuardStatus {
    pub config: StreamGuardConfig,
    pub armed: bool,
    pub manual_override: bool,
    pub detected_triggers: Vec<String>,
    pub protected_app_count: usize,
    pub notifications_suppressed: bool,
}

/// Live runtime status of 1-Click Repair / Lend My PC Mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepairModeStatus {
    pub active: bool,
    pub config: RepairModeConfig,
    pub started_at: Option<DateTime<Utc>>,
    pub blocked_attempts_count: usize,
    pub last_report: Option<RepairSessionReport>,
}

/// Payload pushed to the UI lock overlay when a protected application is intercepted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockPromptPayload {
    pub challenge_id: String,
    pub app_id: String,
    pub app_name: String,
    pub exe_name: String,
    pub icon_data_uri: Option<String>,
    pub pids: Vec<u32>,
    pub allowed_methods: Vec<AuthMethod>,
    pub require_totp_2fa: bool,
    pub pin_scramble: bool,
    pub pattern_grid: PatternGridSize,
    pub pattern_stealth: bool,
    pub hello_available: bool,
    pub lockout_remaining_secs: u64,
    pub timeout_secs: u64,
}

/// Result of submitting an unlock attempt for an intercepted process challenge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnlockOutcome {
    pub challenge_id: String,
    pub granted: bool,
    pub terminated: bool,
    pub require_totp_step: bool,
    pub locked_out_secs: Option<u64>,
    pub error: Option<String>,
}

/// Result of verifying administrative authentication credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthResult {
    pub verified: bool,
    pub admin_token: Option<String>,
    pub locked_out_secs: Option<u64>,
    pub remaining_attempts: Option<u32>,
}

/// Typed RPC requests sent from `winlock-ui` (or CLI tools) to `winlock-service`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum IpcRequest {
    Ping,
    GetStatus,
    InitializeVault {
        master_password: String,
        pin: Option<String>,
        pattern: Option<(PatternGridSize, Vec<u8>)>,
        language: String,
        theme: String,
    },
    VerifyAuth {
        credential: CredentialInput,
        totp_code: Option<String>,
    },
    SubmitUnlock {
        challenge_id: String,
        credential: CredentialInput,
        totp_code: Option<String>,
    },
    CancelUnlock {
        challenge_id: String,
    },
    ResetCredentialsWithRecoveryKey {
        recovery_key: String,
        new_master_password: String,
        clear_pin: bool,
        clear_pattern: bool,
    },
    ListLockedApps,
    UpsertLockedApp {
        auth: AuthProof,
        app: LockedApp,
    },
    RemoveLockedApp {
        auth: AuthProof,
        app_id: String,
    },
    ListGroups,
    UpsertGroup {
        auth: AuthProof,
        group: AppGroup,
    },
    RemoveGroup {
        auth: AuthProof,
        group_id: String,
    },
    ListProfiles,
    SetActiveProfile {
        auth: AuthProof,
        profile_id: String,
    },
    UpsertProfile {
        auth: AuthProof,
        profile: Profile,
    },
    RemoveProfile {
        auth: AuthProof,
        profile_id: String,
    },
    GetSecurityConfig,
    UpdateAuthMethod {
        auth: AuthProof,
        credential: CredentialInput,
    },
    BeginTotpSetup {
        auth: AuthProof,
        account_label: String,
    },
    ConfirmTotpSetup {
        auth: AuthProof,
        secret_base32: String,
        code: String,
    },
    DisableAuthMethod {
        auth: AuthProof,
        method: AuthMethod,
    },
    RegenerateRecoveryKeys {
        auth: AuthProof,
    },
    GetSettings,
    UpdateSettings {
        auth: AuthProof,
        settings: UiAndSecuritySettings,
    },
    LockAllNow,
    PauseProtection {
        auth: AuthProof,
        duration_secs: Option<u64>,
    },
    ResumeProtection {
        auth: AuthProof,
    },
    QueryAuditLogs {
        limit: usize,
        offset: usize,
        event_kind: Option<AuditEventKind>,
        search: Option<String>,
    },
    VerifyAuditChain,
    ExportEncryptedBackup {
        auth: AuthProof,
        passphrase: String,
    },
    ImportEncryptedBackup {
        auth: AuthProof,
        backup_bytes_b64: String,
        passphrase: String,
    },
    GetStreamGuardStatus,
    SetStreamGuardManual {
        auth: Option<AuthProof>,
        armed: bool,
    },
    TriggerPanicVeil,
    GetRepairModeStatus,
    EnableRepairMode {
        auth: AuthProof,
        config: RepairModeConfig,
    },
    DisableRepairMode {
        auth: AuthProof,
    },
    SubscribeEvents,
}

/// Typed RPC responses returned by `winlock-service`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum IpcResponse {
    Ok,
    Pong {
        version: String,
        dev_mode: bool,
    },
    Status(ServiceStatus),
    VaultInitialized {
        recovery_keys: Vec<String>,
        admin_token: String,
    },
    AuthResult(AuthResult),
    UnlockOutcome(UnlockOutcome),
    LockedApps(Vec<LockedApp>),
    Groups(Vec<AppGroup>),
    Profiles(Vec<Profile>),
    SecurityConfig(SecurityConfigSnapshot),
    TotpEnrollment {
        secret_base32: String,
        otpauth_uri: String,
        qr_svg: String,
    },
    RecoveryKeys(Vec<String>),
    Settings(UiAndSecuritySettings),
    AuditLogs {
        entries: Vec<AuditEntry>,
        total: usize,
    },
    AuditChainStatus {
        valid: bool,
        checked_count: usize,
        error: Option<String>,
    },
    BackupData {
        backup_bytes_b64: String,
    },
    StreamGuardStatus(StreamGuardStatus),
    RepairModeStatus(RepairModeStatus),
    Subscribed {
        session_nonce: String,
    },
    Error {
        code: String,
        message: String,
    },
}

/// Server-pushed asynchronous events delivered on a `SubscribeEvents` pipe connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum IpcEvent {
    LockPrompt(LockPromptPayload),
    LockDismissed {
        challenge_id: String,
        reason: String,
    },
    StatusChanged(ServiceStatus),
    AuditRecorded(AuditEntry),
    StreamGuardChanged(StreamGuardStatus),
    RepairModeChanged(RepairModeStatus),
}

/// Encode an [`IpcEnvelope`] as `[u32 little-endian length][UTF-8 JSON payload]`.
pub fn encode_frame(envelope: &IpcEnvelope) -> IpcResult<Vec<u8>> {
    let payload = serde_json::to_vec(envelope)?;
    if payload.is_empty() {
        return Err(IpcError::EmptyFrame);
    }
    if payload.len() > MAX_FRAME_SIZE {
        return Err(IpcError::FrameTooLarge {
            len: payload.len(),
            max: MAX_FRAME_SIZE,
        });
    }
    let len_u32 = u32::try_from(payload.len()).map_err(|_| IpcError::FrameTooLarge {
        len: payload.len(),
        max: MAX_FRAME_SIZE,
    })?;
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&len_u32.to_le_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

fn map_io_error(err: std::io::Error) -> IpcError {
    if matches!(
        err.kind(),
        std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::ConnectionReset
    ) {
        IpcError::PipeClosed
    } else {
        IpcError::Io(err)
    }
}

/// Write a single length-prefixed [`IpcEnvelope`] frame to an async writer and flush it.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    envelope: &IpcEnvelope,
) -> IpcResult<()> {
    let frame = encode_frame(envelope)?;
    writer.write_all(&frame).await.map_err(map_io_error)?;
    writer.flush().await.map_err(map_io_error)?;
    Ok(())
}

/// Read a single length-prefixed [`IpcEnvelope`] frame from an async reader.
///
/// Rejects `0`-byte frames and frames exceeding [`MAX_FRAME_SIZE`] before allocating a buffer.
pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> IpcResult<IpcEnvelope> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .await
        .map_err(map_io_error)?;

    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 {
        return Err(IpcError::EmptyFrame);
    }
    if len > MAX_FRAME_SIZE {
        return Err(IpcError::FrameTooLarge {
            len,
            max: MAX_FRAME_SIZE,
        });
    }

    let mut payload = vec![0u8; len];
    reader
        .read_exact(&mut payload)
        .await
        .map_err(map_io_error)?;

    let envelope = serde_json::from_slice(&payload)?;
    Ok(envelope)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use serde_json::json;

    use super::*;

    fn sample_status() -> ServiceStatus {
        ServiceStatus {
            initialized: true,
            protection_active: true,
            paused_until: Some(Utc::now()),
            active_profile_id: Some("default".into()),
            locked_app_count: 3,
            active_session_count: 1,
            monitor_backend: "etw_kernel_process".into(),
            hello_available: true,
            brute_force_locked_until: None,
            stream_guard_armed: false,
            repair_mode_active: false,
        }
    }

    fn sample_app() -> LockedApp {
        LockedApp {
            id: "app-1".into(),
            display_name: "Notepad".into(),
            kind: AppKind::Win32,
            exe_path: Some(r"C:\Windows\System32\notepad.exe".into()),
            exe_name: "notepad.exe".into(),
            package_family_name: None,
            aumid: None,
            group_id: Some("grp-1".into()),
            enabled: true,
            custom_policy: Some(LockPolicy::default()),
            icon_data_uri: Some("data:image/png;base64,AA==".into()),
            sha256: None,
            pe_original_filename: None,
            stream_sensitive: false,
            created_at: Utc::now(),
        }
    }

    fn sample_group() -> AppGroup {
        AppGroup {
            id: "grp-1".into(),
            name: "Work".into(),
            policy: LockPolicy::default(),
            enabled: true,
        }
    }

    fn sample_profile() -> Profile {
        Profile {
            id: "prof-1".into(),
            name: "Focus".into(),
            is_active: true,
            lock_all_groups: false,
            active_group_ids: vec!["grp-1".into()],
        }
    }

    fn sample_audit_entry() -> AuditEntry {
        AuditEntry {
            seq: 1,
            timestamp: Utc::now(),
            prev_hash: winlock_core::GENESIS_HASH.into(),
            event_kind: AuditEventKind::AppLocked,
            target: "notepad.exe".into(),
            outcome: AuditOutcome::Info,
            details: json!({"pids": [1234]}),
            entry_hash: "abcd".repeat(16),
        }
    }

    fn roundtrip_envelope(env: &IpcEnvelope) -> IpcEnvelope {
        let encoded = encode_frame(env).expect("encode_frame succeeds");
        let len = u32::from_le_bytes(encoded[..4].try_into().expect("4-byte len")) as usize;
        assert_eq!(len, encoded.len() - 4);
        serde_json::from_slice(&encoded[4..]).expect("JSON deserializes")
    }

    #[test]
    fn protocol_serde_roundtrips_all_request_variants() {
        let cred_proof = AuthProof::Credential {
            credential: CredentialInput::Password {
                value: "CorrectHorseBatteryStaple".into(),
            },
            totp_code: Some("123456".into()),
        };
        let token_proof = AuthProof::AdminToken {
            token: "admin-tok-1".into(),
        };

        let requests = vec![
            IpcRequest::Ping,
            IpcRequest::GetStatus,
            IpcRequest::InitializeVault {
                master_password: "StrongPassword!123".into(),
                pin: Some("1234".into()),
                pattern: Some((PatternGridSize::Grid3x3, vec![0, 1, 2, 5])),
                language: "en".into(),
                theme: "dark".into(),
            },
            IpcRequest::VerifyAuth {
                credential: CredentialInput::Pin {
                    value: "123456".into(),
                },
                totp_code: None,
            },
            IpcRequest::SubmitUnlock {
                challenge_id: "ch-1".into(),
                credential: CredentialInput::WindowsHello {
                    ui_session_nonce: "nonce-1".into(),
                },
                totp_code: Some("654321".into()),
            },
            IpcRequest::CancelUnlock {
                challenge_id: "ch-1".into(),
            },
            IpcRequest::ResetCredentialsWithRecoveryKey {
                recovery_key: "ABCD-EFGH-JKLM-NPQR".into(),
                new_master_password: "NewMasterPassword!99".into(),
                clear_pin: true,
                clear_pattern: false,
            },
            IpcRequest::ListLockedApps,
            IpcRequest::UpsertLockedApp {
                auth: cred_proof.clone(),
                app: sample_app(),
            },
            IpcRequest::RemoveLockedApp {
                auth: token_proof.clone(),
                app_id: "app-1".into(),
            },
            IpcRequest::ListGroups,
            IpcRequest::UpsertGroup {
                auth: cred_proof.clone(),
                group: sample_group(),
            },
            IpcRequest::RemoveGroup {
                auth: token_proof.clone(),
                group_id: "grp-1".into(),
            },
            IpcRequest::ListProfiles,
            IpcRequest::SetActiveProfile {
                auth: token_proof.clone(),
                profile_id: "prof-1".into(),
            },
            IpcRequest::UpsertProfile {
                auth: cred_proof.clone(),
                profile: sample_profile(),
            },
            IpcRequest::RemoveProfile {
                auth: token_proof.clone(),
                profile_id: "prof-1".into(),
            },
            IpcRequest::GetSecurityConfig,
            IpcRequest::UpdateAuthMethod {
                auth: cred_proof.clone(),
                credential: CredentialInput::Pattern {
                    grid: PatternGridSize::Grid4x4,
                    nodes: vec![0, 1, 5, 6, 10],
                },
            },
            IpcRequest::BeginTotpSetup {
                auth: token_proof.clone(),
                account_label: "user@winlock".into(),
            },
            IpcRequest::ConfirmTotpSetup {
                auth: token_proof.clone(),
                secret_base32: "JBSWY3DPEHPK3PXP".into(),
                code: "123456".into(),
            },
            IpcRequest::DisableAuthMethod {
                auth: cred_proof.clone(),
                method: AuthMethod::Pin,
            },
            IpcRequest::RegenerateRecoveryKeys {
                auth: token_proof.clone(),
            },
            IpcRequest::GetSettings,
            IpcRequest::UpdateSettings {
                auth: token_proof.clone(),
                settings: UiAndSecuritySettings::default(),
            },
            IpcRequest::LockAllNow,
            IpcRequest::PauseProtection {
                auth: cred_proof.clone(),
                duration_secs: Some(300),
            },
            IpcRequest::ResumeProtection { auth: cred_proof },
            IpcRequest::QueryAuditLogs {
                limit: 50,
                offset: 10,
                event_kind: Some(AuditEventKind::UnlockFailed),
                search: Some("notepad".into()),
            },
            IpcRequest::VerifyAuditChain,
            IpcRequest::ExportEncryptedBackup {
                auth: token_proof.clone(),
                passphrase: "backup-passphrase".into(),
            },
            IpcRequest::ImportEncryptedBackup {
                auth: token_proof,
                backup_bytes_b64: "V0xCSzE=".into(),
                passphrase: "backup-passphrase".into(),
            },
            IpcRequest::SubscribeEvents,
        ];

        assert_eq!(requests.len(), 33);
        for (idx, req) in requests.into_iter().enumerate() {
            let env = IpcEnvelope::Request {
                id: (idx + 1) as u64,
                payload: req,
            };
            let decoded = roundtrip_envelope(&env);
            assert!(matches!(
                decoded,
                IpcEnvelope::Request { id, .. } if id == (idx + 1) as u64
            ));
        }
    }

    #[test]
    fn protocol_serde_roundtrips_all_response_and_event_variants() {
        let responses = vec![
            IpcResponse::Ok,
            IpcResponse::Pong {
                version: "0.1.0".into(),
                dev_mode: true,
            },
            IpcResponse::Status(sample_status()),
            IpcResponse::VaultInitialized {
                recovery_keys: vec!["AAAA-BBBB-CCCC-DDDD".into()],
                admin_token: "init-admin-token-1".into(),
            },
            IpcResponse::AuthResult(AuthResult {
                verified: true,
                admin_token: Some("tok".into()),
                locked_out_secs: None,
                remaining_attempts: Some(3),
            }),
            IpcResponse::UnlockOutcome(UnlockOutcome {
                challenge_id: "ch-1".into(),
                granted: false,
                terminated: false,
                require_totp_step: true,
                locked_out_secs: Some(30),
                error: Some("totp required".into()),
            }),
            IpcResponse::LockedApps(vec![sample_app()]),
            IpcResponse::Groups(vec![sample_group()]),
            IpcResponse::Profiles(vec![sample_profile()]),
            IpcResponse::SecurityConfig(SecurityConfigSnapshot {
                password_configured: true,
                pin_configured: true,
                pattern_configured: false,
                pattern_grid: PatternGridSize::Grid3x3,
                windows_hello_enabled: true,
                totp_enabled: false,
                unused_recovery_keys: 8,
                pin_scramble: true,
                pattern_stealth: false,
            }),
            IpcResponse::TotpEnrollment {
                secret_base32: "JBSWY3DPEHPK3PXP".into(),
                otpauth_uri: "otpauth://totp/WinLock:user?secret=JBSWY3DPEHPK3PXP".into(),
                qr_svg: "<svg></svg>".into(),
            },
            IpcResponse::RecoveryKeys(vec!["1111-2222-3333-4444".into()]),
            IpcResponse::Settings(UiAndSecuritySettings::default()),
            IpcResponse::AuditLogs {
                entries: vec![sample_audit_entry()],
                total: 1,
            },
            IpcResponse::AuditChainStatus {
                valid: true,
                checked_count: 1,
                error: None,
            },
            IpcResponse::BackupData {
                backup_bytes_b64: "AQID".into(),
            },
            IpcResponse::Subscribed {
                session_nonce: "nonce-xyz".into(),
            },
            IpcResponse::Error {
                code: "auth_failed".into(),
                message: "invalid credentials".into(),
            },
        ];

        assert_eq!(responses.len(), 18);
        for (idx, resp) in responses.into_iter().enumerate() {
            let env = IpcEnvelope::Response {
                id: (idx + 1) as u64,
                payload: resp.clone(),
            };
            let decoded = roundtrip_envelope(&env);
            match decoded {
                IpcEnvelope::Response { id, payload } => {
                    assert_eq!(id, (idx + 1) as u64);
                    assert_eq!(payload, resp);
                }
                other => panic!("unexpected envelope: {other:?}"),
            }
        }

        let events = vec![
            IpcEvent::LockPrompt(LockPromptPayload {
                challenge_id: "ch-99".into(),
                app_id: "app-1".into(),
                app_name: "Notepad".into(),
                exe_name: "notepad.exe".into(),
                icon_data_uri: None,
                pids: vec![101, 102],
                allowed_methods: vec![AuthMethod::Password, AuthMethod::Pin],
                require_totp_2fa: true,
                pin_scramble: true,
                pattern_grid: PatternGridSize::Grid5x5,
                pattern_stealth: true,
                hello_available: false,
                lockout_remaining_secs: 0,
                timeout_secs: 120,
            }),
            IpcEvent::LockDismissed {
                challenge_id: "ch-99".into(),
                reason: "unlocked".into(),
            },
            IpcEvent::StatusChanged(sample_status()),
            IpcEvent::AuditRecorded(sample_audit_entry()),
        ];

        assert_eq!(events.len(), 4);
        for ev in events {
            let env = IpcEnvelope::Event { event: ev.clone() };
            let decoded = roundtrip_envelope(&env);
            match decoded {
                IpcEnvelope::Event { event } => assert_eq!(event, ev),
                other => panic!("unexpected envelope: {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn frame_size_boundaries_reject_empty_and_oversized_before_allocation() {
        assert_eq!(MAX_FRAME_SIZE, 16 * 1024 * 1024);

        // 0-byte header -> EmptyFrame (only 4 bytes provided, no body needed)
        let mut empty_cursor = Cursor::new(0u32.to_le_bytes().to_vec());
        assert!(matches!(
            read_frame(&mut empty_cursor).await,
            Err(IpcError::EmptyFrame)
        ));

        // Oversized header (MAX_FRAME_SIZE + 1) -> FrameTooLarge without needing body bytes
        let oversized_len = u32::try_from(MAX_FRAME_SIZE + 1).expect("fits u32");
        let mut oversized_cursor = Cursor::new(oversized_len.to_le_bytes().to_vec());
        assert!(matches!(
            read_frame(&mut oversized_cursor).await,
            Err(IpcError::FrameTooLarge { len, max })
                if len == MAX_FRAME_SIZE + 1 && max == MAX_FRAME_SIZE
        ));

        // Frames > 4 MiB and <= 16 MiB (e.g. large icon payloads) succeed
        let large_payload_env = IpcEnvelope::Response {
            id: 7,
            payload: IpcResponse::BackupData {
                backup_bytes_b64: "B".repeat(5 * 1024 * 1024),
            },
        };
        let mut large_buf = Vec::new();
        write_frame(&mut large_buf, &large_payload_env)
            .await
            .expect("5 MiB frame writes cleanly under 16 MiB limit");
        let mut large_reader = Cursor::new(large_buf);
        assert!(matches!(
            read_frame(&mut large_reader).await,
            Ok(IpcEnvelope::Response {
                id: 7,
                payload: IpcResponse::BackupData { .. }
            })
        ));

        // Encode rejects oversized envelopes (> 16 MiB) as well
        let huge_env = IpcEnvelope::Request {
            id: 1,
            payload: IpcRequest::ImportEncryptedBackup {
                auth: AuthProof::AdminToken {
                    token: "tok".into(),
                },
                backup_bytes_b64: "A".repeat(MAX_FRAME_SIZE + 16),
                passphrase: "pw".into(),
            },
        };
        assert!(matches!(
            encode_frame(&huge_env),
            Err(IpcError::FrameTooLarge { max, .. }) if max == MAX_FRAME_SIZE
        ));

        // Valid write_frame / read_frame async roundtrip
        let mut buf = Vec::new();
        let ping = IpcEnvelope::Request {
            id: 42,
            payload: IpcRequest::Ping,
        };
        write_frame(&mut buf, &ping)
            .await
            .expect("write_frame succeeds");
        let mut reader = Cursor::new(buf);
        let read_back = read_frame(&mut reader).await.expect("read_frame succeeds");
        assert!(matches!(
            read_back,
            IpcEnvelope::Request {
                id: 42,
                payload: IpcRequest::Ping
            }
        ));
    }
}
