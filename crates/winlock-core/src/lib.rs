//! Core cryptography, authentication, policy engine, SQLite vault, and audit log for WinLock.

pub mod audit;
pub mod auth;
pub mod crypto;
pub mod error;
pub mod policy;
pub mod vault;

pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

pub use audit::{
    canonicalize_json, compute_entry_hash, verify_chain, AuditChainHead, AuditEntry,
    AuditEventKind, AuditOutcome, AuditQuery, GENESIS_HASH, META_KEY_AUDIT_CHAIN_HEAD,
};
pub use auth::{
    canonicalize_pattern, compute_totp_code, generate_totp_secret, validate_password, validate_pin,
    verify_totp_code, verify_totp_code_with_config, AuthMethod, CredentialInput, PatternGridSize,
    TotpConfig, TotpEnrollment,
};
pub use crypto::{
    aad_for, constant_time_eq, derive_kek, generate_recovery_keys, hash_secret,
    normalize_recovery_key, open, seal, verify_secret, Argon2Params, MasterKey,
};
pub use error::{CoreError, CoreResult};
pub use policy::{
    AppGroup, AppKind, AutoRelockPolicy, BruteForceGuard, LockPolicy, LockedApp, PolicyEvaluator,
    Profile, RelockTrigger, RepairBlockedAttempt, RepairModeConfig, RepairModePreset,
    RepairSessionReport, SessionStore, SessionTicket, StreamGuardConfig, UiAndSecuritySettings,
};
pub use vault::{
    DpapiScope, InitializeParams, PrimaryTotpStatus, SecurityConfigSnapshot, Vault,
    VAULT_DPAPI_ENTROPY,
};

#[cfg(test)]
mod tests {
    use super::CRATE_VERSION;

    #[test]
    fn crate_version_is_present() {
        assert!(!CRATE_VERSION.is_empty());
    }
}
