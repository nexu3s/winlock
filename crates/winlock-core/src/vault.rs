//! Encrypted SQLite vault (`vault.db`) persistence, credential verification,
//! DPAPI metadata management, and encrypted backup export/import.

use std::path::Path;

use chrono::Utc;
use rand::rngs::OsRng;
use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::audit::{
    append_entry_in_tx, load_all_entries, query_entries, verify_chain, verify_sealed_chain_head,
    AuditEntry, AuditEventKind, AuditOutcome, AuditQuery,
};
use crate::auth::{
    canonicalize_pattern, validate_password, validate_pin, verify_totp_code_with_config,
    AuthMethod, CredentialInput, PatternGridSize, TotpConfig,
};
use crate::crypto::{
    aad_for, derive_kek, generate_recovery_keys, hash_secret, normalize_recovery_key, open, seal,
    verify_secret, Argon2Params, MasterKey,
};
use crate::error::{CoreError, CoreResult};
use crate::policy::{
    AppGroup, AppKind, BruteForceGuard, LockedApp, Profile, UiAndSecuritySettings,
};

type CredentialBlobRow = (Vec<u8>, Option<Vec<u8>>);

/// Entropy passed to Windows DPAPI when wrapping/unwrapping the vault `MasterKey`.
pub const VAULT_DPAPI_ENTROPY: &[u8] = b"winlock-vault-v1";

const SCHEMA_VERSION: &str = "1";
const SETTINGS_KEY_UI_SECURITY: &str = "ui_and_security";
const META_KEY_BRUTE_FORCE: &str = "brute_force_state";
const BACKUP_MAGIC: &[u8; 5] = b"WLBK1";
const BACKUP_FORMAT_VERSION: u8 = 0x01;
const BACKUP_HEADER_LEN: usize = 5 + 1 + 16 + 4 + 4 + 4; // 34 bytes

/// Outcome of combined primary + optional TOTP 2FA verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrimaryTotpStatus {
    /// Primary credential (and TOTP if required) succeeded; brute-force counter was reset.
    Verified,
    /// Primary credential matched, TOTP 2FA is required, and no TOTP code was provided yet;
    /// brute-force failure counter was NOT reset.
    NeedsTotp,
    /// Primary or TOTP verification failed; brute-force failure counter was incremented & persisted.
    Failed,
}

/// Windows DPAPI protection scope recorded in `vault_meta`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DpapiScope {
    CurrentUser,
    LocalMachine,
}

impl DpapiScope {
    /// Canonical SQLite string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CurrentUser => "current_user",
            Self::LocalMachine => "local_machine",
        }
    }

    /// Parse from SQLite string representation.
    pub fn from_db_str(s: &str) -> CoreResult<Self> {
        match s {
            "current_user" => Ok(Self::CurrentUser),
            "local_machine" => Ok(Self::LocalMachine),
            other => Err(CoreError::InvalidFormat(format!(
                "unknown dpapi_scope: {other}"
            ))),
        }
    }
}

/// Parameters required to initialize a brand-new WinLock vault.
pub struct InitializeParams<'a> {
    pub master_password: &'a str,
    pub pin: Option<&'a str>,
    pub pattern: Option<(PatternGridSize, &'a [u8])>,
    pub language: &'a str,
    pub theme: &'a str,
    pub dpapi_scope: DpapiScope,
    pub master_key: MasterKey,
    pub wrapped_master_key: Vec<u8>,
    pub argon2_params: Argon2Params,
}

/// Snapshot of configured authentication methods and recovery key status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityConfigSnapshot {
    pub password_configured: bool,
    pub pin_configured: bool,
    pub pattern_configured: bool,
    pub pattern_grid: PatternGridSize,
    pub windows_hello_enabled: bool,
    pub totp_enabled: bool,
    pub unused_recovery_keys: usize,
    pub pin_scramble: bool,
    pub pattern_stealth: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct PatternMeta {
    grid: PatternGridSize,
}

#[derive(Debug, Serialize, Deserialize)]
struct WindowsHelloMeta {
    enabled: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct BackupCredential {
    method: String,
    secret_bytes: Vec<u8>,
    metadata: Option<Vec<u8>>,
    updated_at: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct BackupRecoveryKey {
    key_hash: String,
    used_at: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct BackupPayload {
    credentials: Vec<BackupCredential>,
    recovery_keys: Vec<BackupRecoveryKey>,
    app_groups: Vec<AppGroup>,
    locked_apps: Vec<LockedApp>,
    profiles: Vec<Profile>,
    settings: Vec<(String, serde_json::Value)>,
}

/// Encrypted SQLite vault managing credentials, policies, apps, settings, and audit logs.
pub struct Vault {
    conn: Connection,
    master_key: Option<MasterKey>,
    brute_force: BruteForceGuard,
}

impl Vault {
    /// Open or create an encrypted SQLite vault at `path` with WAL mode and foreign keys enabled.
    pub fn open_or_create(path: impl AsRef<Path>) -> CoreResult<Self> {
        if let Some(parent) = path.as_ref().parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    CoreError::Crypto(format!("failed to create vault directory: {e}"))
                })?;
            }
        }
        let conn = Connection::open(path)?;
        Self::from_connection(conn)
    }

    /// Open an ephemeral in-memory vault (primarily for unit/integration testing).
    pub fn open_in_memory() -> CoreResult<Self> {
        let conn = Connection::open_in_memory()?;
        Self::from_connection(conn)
    }

    fn from_connection(conn: Connection) -> CoreResult<Self> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;",
        )?;
        Self::apply_schema(&conn)?;
        Ok(Self {
            conn,
            master_key: None,
            brute_force: BruteForceGuard::new(),
        })
    }

    fn apply_schema(conn: &Connection) -> CoreResult<()> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS vault_meta (
                key TEXT PRIMARY KEY,
                value BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS credentials (
                method TEXT PRIMARY KEY,
                phc_or_secret BLOB NOT NULL,
                metadata_enc BLOB,
                updated_at TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS recovery_keys (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                key_hash TEXT NOT NULL,
                used_at TEXT
             );
             CREATE TABLE IF NOT EXISTS app_groups (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                policy_enc BLOB NOT NULL,
                enabled INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS locked_apps (
                id TEXT PRIMARY KEY,
                exe_name TEXT NOT NULL,
                exe_path TEXT,
                package_family_name TEXT,
                aumid TEXT,
                kind TEXT NOT NULL,
                group_id TEXT,
                enabled INTEGER NOT NULL,
                config_enc BLOB NOT NULL,
                created_at TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS profiles (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                is_active INTEGER NOT NULL,
                config_enc BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS app_settings (
                key TEXT PRIMARY KEY,
                value_enc BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS audit_logs (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                event_kind TEXT NOT NULL,
                target TEXT NOT NULL,
                outcome TEXT NOT NULL,
                details_enc BLOB NOT NULL,
                entry_hash TEXT NOT NULL
             );",
        )?;
        Ok(())
    }

    /// Returns `true` if the vault has completed initial setup.
    pub fn is_initialized(&self) -> CoreResult<bool> {
        let has_key: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM vault_meta WHERE key = 'wrapped_master_key'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let has_pw: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM credentials WHERE method = 'password'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        Ok(has_key.is_some() && has_pw.is_some())
    }

    /// Returns `true` if the master DEK is currently loaded in memory.
    #[must_use]
    pub const fn is_unlocked(&self) -> bool {
        self.master_key.is_some()
    }

    /// Read the stored DPAPI scope from `vault_meta`.
    pub fn stored_dpapi_scope(&self) -> CoreResult<Option<DpapiScope>> {
        let raw: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT value FROM vault_meta WHERE key = 'dpapi_scope'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        match raw {
            Some(bytes) => {
                let s = String::from_utf8(bytes).map_err(|_| {
                    CoreError::InvalidFormat("non-UTF8 dpapi_scope metadata".into())
                })?;
                Ok(Some(DpapiScope::from_db_str(&s)?))
            }
            None => Ok(None),
        }
    }

    /// Read the DPAPI-wrapped `MasterKey` blob from `vault_meta`.
    pub fn stored_wrapped_master_key(&self) -> CoreResult<Option<Vec<u8>>> {
        let blob: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT value FROM vault_meta WHERE key = 'wrapped_master_key'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        Ok(blob)
    }

    /// Load the unwrapped `MasterKey` into this `Vault` instance after verifying `dpapi_scope`
    /// and checking that the key decrypts the stored `password` credential row.
    pub fn unlock_with_master_key(
        &mut self,
        master_key: MasterKey,
        expected_scope: DpapiScope,
    ) -> CoreResult<()> {
        if !self.is_initialized()? {
            return Err(CoreError::NotInitialized);
        }
        let actual_scope = self
            .stored_dpapi_scope()?
            .ok_or(CoreError::NotInitialized)?;
        if actual_scope != expected_scope {
            return Err(CoreError::DpapiScopeMismatch {
                expected: expected_scope.as_str().to_string(),
                actual: actual_scope.as_str().to_string(),
            });
        }

        // Verify the supplied MasterKey can actually open the primary password credential row.
        let pw_blob: Vec<u8> = self.conn.query_row(
            "SELECT phc_or_secret FROM credentials WHERE method = 'password'",
            [],
            |r| r.get(0),
        )?;
        let _ = open(
            &master_key,
            &pw_blob,
            &aad_for("credentials", AuthMethod::Password.as_str()),
        )?;

        let persisted_guard = Self::load_brute_force_state(&self.conn, &master_key)?;
        self.master_key = Some(master_key);
        self.brute_force = persisted_guard;
        Ok(())
    }

    /// Borrow the vault's anti-brute-force guard.
    #[must_use]
    pub const fn brute_force(&self) -> &BruteForceGuard {
        &self.brute_force
    }

    /// Explicitly record an authentication failure against [`BruteForceGuard`] and persist
    /// the updated lockout state in `vault_meta`. Returns the active lockout duration in seconds.
    pub fn record_auth_failure(&mut self) -> CoreResult<u64> {
        let secs = self.brute_force.record_failure(Utc::now());
        self.persist_brute_force_state()?;
        Ok(secs)
    }

    /// Explicitly reset [`BruteForceGuard`] after full authentication succeeds and persist
    /// the cleared state in `vault_meta`.
    pub fn record_auth_success(&mut self) -> CoreResult<()> {
        self.brute_force.record_success();
        self.persist_brute_force_state()?;
        Ok(())
    }

    fn load_brute_force_state(conn: &Connection, mk: &MasterKey) -> CoreResult<BruteForceGuard> {
        let blob: Option<Vec<u8>> = conn
            .query_row(
                "SELECT value FROM vault_meta WHERE key = ?1",
                params![META_KEY_BRUTE_FORCE],
                |r| r.get(0),
            )
            .optional()?;
        match blob {
            Some(bytes) => {
                let pt = open(mk, &bytes, &aad_for("vault_meta", META_KEY_BRUTE_FORCE))?;
                Ok(serde_json::from_slice(&pt)?)
            }
            None => Ok(BruteForceGuard::new()),
        }
    }

    fn persist_brute_force_state(&self) -> CoreResult<()> {
        let mk = self.require_master_key()?;
        let json_bytes = serde_json::to_vec(&self.brute_force)?;
        let enc = seal(
            mk,
            &json_bytes,
            &aad_for("vault_meta", META_KEY_BRUTE_FORCE),
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO vault_meta (key, value) VALUES (?1, ?2)",
            params![META_KEY_BRUTE_FORCE, enc],
        )?;
        Ok(())
    }

    fn persist_brute_force_in_tx(
        tx: &Transaction<'_>,
        mk: &MasterKey,
        guard: &BruteForceGuard,
    ) -> CoreResult<()> {
        let json_bytes = serde_json::to_vec(guard)?;
        let enc = seal(
            mk,
            &json_bytes,
            &aad_for("vault_meta", META_KEY_BRUTE_FORCE),
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO vault_meta (key, value) VALUES (?1, ?2)",
            params![META_KEY_BRUTE_FORCE, enc],
        )?;
        Ok(())
    }

    fn require_master_key(&self) -> CoreResult<&MasterKey> {
        self.master_key.as_ref().ok_or(CoreError::NotInitialized)
    }

    /// Initialize a new vault: sets Master Password, optional PIN & Pattern, generates 8
    /// one-time Recovery Keys, persists default profile/settings, and records the genesis audit entry.
    pub fn initialize(&mut self, params: InitializeParams<'_>) -> CoreResult<Vec<String>> {
        if self.is_initialized()? {
            return Err(CoreError::AlreadyInitialized);
        }

        validate_password(params.master_password)?;
        if let Some(pin) = params.pin {
            validate_pin(pin)?;
        }
        let canonical_pattern = match params.pattern {
            Some((grid, nodes)) => Some((grid, canonicalize_pattern(grid, nodes)?)),
            None => None,
        };

        let now_str = Utc::now().to_rfc3339();
        let mk = &params.master_key;

        let pw_hash = hash_secret(params.master_password.as_bytes(), params.argon2_params)?;
        let pw_enc = seal(
            mk,
            pw_hash.as_bytes(),
            &aad_for("credentials", AuthMethod::Password.as_str()),
        )?;

        let pin_enc = match params.pin {
            Some(pin) => {
                let pin_hash = hash_secret(pin.as_bytes(), params.argon2_params)?;
                Some(seal(
                    mk,
                    pin_hash.as_bytes(),
                    &aad_for("credentials", AuthMethod::Pin.as_str()),
                )?)
            }
            None => None,
        };

        let pattern_sealed = match &canonical_pattern {
            Some((grid, canonical)) => {
                let pat_hash = hash_secret(canonical.as_bytes(), params.argon2_params)?;
                let pat_enc = seal(
                    mk,
                    pat_hash.as_bytes(),
                    &aad_for("credentials", AuthMethod::Pattern.as_str()),
                )?;
                let meta_json = serde_json::to_vec(&PatternMeta { grid: *grid })?;
                let meta_enc = seal(mk, &meta_json, &aad_for("credentials", "pattern:meta"))?;
                Some((pat_enc, meta_enc))
            }
            None => None,
        };

        let recovery_keys = generate_recovery_keys(8);
        let mut recovery_hashes = Vec::with_capacity(recovery_keys.len());
        for key in &recovery_keys {
            let normalized = normalize_recovery_key(key);
            recovery_hashes.push(hash_secret(normalized.as_bytes(), params.argon2_params)?);
        }

        let mut settings = UiAndSecuritySettings::default();
        if !params.language.trim().is_empty() {
            settings.language = params.language.trim().to_string();
        }
        if !params.theme.trim().is_empty() {
            settings.theme = params.theme.trim().to_string();
        }
        if let Some((grid, _)) = canonical_pattern {
            settings.pattern_grid = grid;
        }
        let settings_bytes = serde_json::to_vec(&settings)?;
        let settings_enc = seal(
            mk,
            &settings_bytes,
            &aad_for("app_settings", SETTINGS_KEY_UI_SECURITY),
        )?;

        let default_profile = Profile {
            id: "default".to_string(),
            name: "Default".to_string(),
            is_active: true,
            lock_all_groups: true,
            active_group_ids: Vec::new(),
        };
        let profile_bytes = serde_json::to_vec(&default_profile)?;
        let profile_enc = seal(
            mk,
            &profile_bytes,
            &aad_for("profiles", &default_profile.id),
        )?;

        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT OR REPLACE INTO vault_meta (key, value) VALUES (?1, ?2)",
            params!["schema_version", SCHEMA_VERSION.as_bytes()],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO vault_meta (key, value) VALUES (?1, ?2)",
            params!["dpapi_scope", params.dpapi_scope.as_str().as_bytes()],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO vault_meta (key, value) VALUES (?1, ?2)",
            params!["wrapped_master_key", params.wrapped_master_key],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO vault_meta (key, value) VALUES (?1, ?2)",
            params!["created_at", now_str.as_bytes()],
        )?;

        tx.execute(
            "INSERT INTO credentials (method, phc_or_secret, metadata_enc, updated_at)
             VALUES (?1, ?2, NULL, ?3)",
            params![AuthMethod::Password.as_str(), pw_enc, now_str],
        )?;

        if let Some(pin_blob) = pin_enc {
            tx.execute(
                "INSERT INTO credentials (method, phc_or_secret, metadata_enc, updated_at)
                 VALUES (?1, ?2, NULL, ?3)",
                params![AuthMethod::Pin.as_str(), pin_blob, now_str],
            )?;
        }

        if let Some((pat_blob, meta_blob)) = pattern_sealed {
            tx.execute(
                "INSERT INTO credentials (method, phc_or_secret, metadata_enc, updated_at)
                 VALUES (?1, ?2, ?3, ?4)",
                params![AuthMethod::Pattern.as_str(), pat_blob, meta_blob, now_str],
            )?;
        }

        for hash in &recovery_hashes {
            tx.execute(
                "INSERT INTO recovery_keys (key_hash, used_at) VALUES (?1, NULL)",
                params![hash],
            )?;
        }

        tx.execute(
            "INSERT INTO app_settings (key, value_enc) VALUES (?1, ?2)",
            params![SETTINGS_KEY_UI_SECURITY, settings_enc],
        )?;

        tx.execute(
            "INSERT INTO profiles (id, name, is_active, config_enc) VALUES (?1, ?2, 1, ?3)",
            params![default_profile.id, default_profile.name, profile_enc],
        )?;

        let fresh_guard = BruteForceGuard::new();
        Self::persist_brute_force_in_tx(&tx, mk, &fresh_guard)?;

        append_entry_in_tx(
            &tx,
            mk,
            AuditEventKind::VaultInitialized,
            "vault",
            AuditOutcome::Success,
            serde_json::json!({
                "dpapi_scope": params.dpapi_scope.as_str(),
                "pin_configured": params.pin.is_some(),
                "pattern_configured": params.pattern.is_some(),
                "recovery_keys_count": recovery_keys.len(),
            }),
        )?;

        tx.commit()?;
        self.master_key = Some(params.master_key);
        self.brute_force = fresh_guard;
        Ok(recovery_keys)
    }

    fn read_credential_blob(&self, method: AuthMethod) -> CoreResult<Option<CredentialBlobRow>> {
        let row: Option<CredentialBlobRow> = self
            .conn
            .query_row(
                "SELECT phc_or_secret, metadata_enc FROM credentials WHERE method = ?1",
                params![method.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        Ok(row)
    }

    /// Verify a single [`CredentialInput`] against the stored credentials, enforcing
    /// persisted [`BruteForceGuard`] lockouts and resetting failures on match.
    pub fn verify_credential(&mut self, input: &CredentialInput) -> CoreResult<bool> {
        let matched = self.verify_credential_without_reset(input)?;
        if matched {
            self.record_auth_success()?;
        }
        Ok(matched)
    }

    /// Verify a [`CredentialInput`] while enforcing [`BruteForceGuard`]. On mismatch, records
    /// and persists a failure. On match, leaves the failure counter unchanged until the caller
    /// explicitly invokes [`Vault::record_auth_success`] (used when TOTP 2FA is still pending).
    pub fn verify_credential_without_reset(&mut self, input: &CredentialInput) -> CoreResult<bool> {
        let now = Utc::now();
        self.brute_force.check_allowed(now)?;
        let mk = self.require_master_key()?.clone();

        let matched = self.check_credential_inner(&mk, input, now, true)?;
        if !matched {
            self.brute_force.record_failure(now);
            self.persist_brute_force_state()?;
        }
        Ok(matched)
    }

    /// Verify primary authentication and optional TOTP 2FA atomically with respect to
    /// [`BruteForceGuard`]: the failure counter is **only** reset if BOTH primary and TOTP
    /// (when `require_totp` is `true`) succeed.
    pub fn verify_primary_and_totp(
        &mut self,
        primary: &CredentialInput,
        totp_code: Option<&str>,
        require_totp: bool,
    ) -> CoreResult<PrimaryTotpStatus> {
        if matches!(primary, CredentialInput::Totp { .. }) {
            return Err(CoreError::InvalidFormat(
                "TOTP input cannot be used as primary credential".into(),
            ));
        }

        let now = Utc::now();
        self.brute_force.check_allowed(now)?;
        let mk = self.require_master_key()?.clone();

        // Defer consuming RecoveryKey until TOTP also succeeds (if TOTP is required).
        let consume_recovery_now = !require_totp;
        let primary_matched =
            self.check_credential_inner(&mk, primary, now, consume_recovery_now)?;
        if !primary_matched {
            self.brute_force.record_failure(now);
            self.persist_brute_force_state()?;
            return Ok(PrimaryTotpStatus::Failed);
        }

        if !require_totp {
            self.brute_force.record_success();
            self.persist_brute_force_state()?;
            return Ok(PrimaryTotpStatus::Verified);
        }

        let Some(code) = totp_code else {
            // Primary matched, TOTP step still pending: do NOT reset brute_force counter.
            return Ok(PrimaryTotpStatus::NeedsTotp);
        };

        let totp_input = CredentialInput::Totp {
            code: code.to_string(),
        };
        let totp_matched = self.check_credential_inner(&mk, &totp_input, now, false)?;
        if !totp_matched {
            self.brute_force.record_failure(now);
            self.persist_brute_force_state()?;
            return Ok(PrimaryTotpStatus::Failed);
        }

        // Both primary and TOTP succeeded; if primary was RecoveryKey, consume it now.
        if matches!(primary, CredentialInput::RecoveryKey { .. }) {
            let consumed = self.check_credential_inner(&mk, primary, now, true)?;
            if !consumed {
                self.brute_force.record_failure(now);
                self.persist_brute_force_state()?;
                return Ok(PrimaryTotpStatus::Failed);
            }
        }

        self.brute_force.record_success();
        self.persist_brute_force_state()?;
        Ok(PrimaryTotpStatus::Verified)
    }

    fn check_credential_inner(
        &mut self,
        mk: &MasterKey,
        input: &CredentialInput,
        now: chrono::DateTime<Utc>,
        consume_recovery: bool,
    ) -> CoreResult<bool> {
        match input {
            CredentialInput::Password { value } => {
                let (blob, _) = self
                    .read_credential_blob(AuthMethod::Password)?
                    .ok_or(CoreError::NotInitialized)?;
                let phc_bytes = open(
                    mk,
                    &blob,
                    &aad_for("credentials", AuthMethod::Password.as_str()),
                )?;
                let phc = std::str::from_utf8(&phc_bytes)
                    .map_err(|_| CoreError::Crypto("invalid UTF-8 password hash".into()))?;
                verify_secret(value.as_bytes(), phc)
            }
            CredentialInput::Pin { value } => {
                let Some((blob, _)) = self.read_credential_blob(AuthMethod::Pin)? else {
                    return Err(CoreError::NotFound("PIN is not configured".into()));
                };
                let phc_bytes = open(mk, &blob, &aad_for("credentials", AuthMethod::Pin.as_str()))?;
                let phc = std::str::from_utf8(&phc_bytes)
                    .map_err(|_| CoreError::Crypto("invalid UTF-8 PIN hash".into()))?;
                verify_secret(value.as_bytes(), phc)
            }
            CredentialInput::Pattern { grid, nodes } => {
                let Some((blob, _)) = self.read_credential_blob(AuthMethod::Pattern)? else {
                    return Err(CoreError::NotFound("Pattern is not configured".into()));
                };
                let phc_bytes = open(
                    mk,
                    &blob,
                    &aad_for("credentials", AuthMethod::Pattern.as_str()),
                )?;
                let phc = std::str::from_utf8(&phc_bytes)
                    .map_err(|_| CoreError::Crypto("invalid UTF-8 pattern hash".into()))?;
                match canonicalize_pattern(*grid, nodes) {
                    Ok(canonical) => verify_secret(canonical.as_bytes(), phc),
                    Err(_) => Ok(false),
                }
            }
            CredentialInput::Totp { code } => {
                let Some((blob, _)) = self.read_credential_blob(AuthMethod::Totp)? else {
                    return Err(CoreError::NotFound("TOTP is not configured".into()));
                };
                let cfg_bytes = open(
                    mk,
                    &blob,
                    &aad_for("credentials", AuthMethod::Totp.as_str()),
                )?;
                let cfg: TotpConfig = serde_json::from_slice(&cfg_bytes)?;
                let unix_secs = u64::try_from(now.timestamp().max(0)).unwrap_or(0);
                verify_totp_code_with_config(&cfg, code, unix_secs)
            }
            CredentialInput::WindowsHello { ui_session_nonce } => {
                if ui_session_nonce.trim().is_empty() {
                    return Err(CoreError::InvalidFormat(
                        "Windows Hello ui_session_nonce cannot be empty".into(),
                    ));
                }
                let Some((blob, _)) = self.read_credential_blob(AuthMethod::WindowsHello)? else {
                    return Err(CoreError::NotFound(
                        "Windows Hello is not enabled in vault".into(),
                    ));
                };
                let meta_bytes = open(
                    mk,
                    &blob,
                    &aad_for("credentials", AuthMethod::WindowsHello.as_str()),
                )?;
                let meta: WindowsHelloMeta = serde_json::from_slice(&meta_bytes)?;
                Ok(meta.enabled)
            }
            CredentialInput::RecoveryKey { key } => {
                let normalized = normalize_recovery_key(key);
                if normalized.is_empty() {
                    return Ok(false);
                }
                if consume_recovery {
                    let tx = self.conn.transaction()?;
                    let found = Self::consume_recovery_key_in_tx(&tx, &normalized)?;
                    if found {
                        tx.commit()?;
                    }
                    Ok(found)
                } else {
                    let mut stmt = self
                        .conn
                        .prepare("SELECT key_hash FROM recovery_keys WHERE used_at IS NULL")?;
                    let mut rows = stmt.query([])?;
                    while let Some(row) = rows.next()? {
                        let hash: String = row.get(0)?;
                        if verify_secret(normalized.as_bytes(), &hash)? {
                            return Ok(true);
                        }
                    }
                    Ok(false)
                }
            }
        }
    }

    fn consume_recovery_key_in_tx(tx: &Transaction<'_>, normalized_key: &str) -> CoreResult<bool> {
        let mut candidates: Vec<(i64, String)> = Vec::new();
        {
            let mut stmt =
                tx.prepare("SELECT id, key_hash FROM recovery_keys WHERE used_at IS NULL")?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                candidates.push((row.get(0)?, row.get(1)?));
            }
        }

        for (id, hash) in candidates {
            if verify_secret(normalized_key.as_bytes(), &hash)? {
                let used_at = Utc::now().to_rfc3339();
                let updated = tx.execute(
                    "UPDATE recovery_keys SET used_at = ?1 WHERE id = ?2 AND used_at IS NULL",
                    params![used_at, id],
                )?;
                if updated == 1 {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Atomically verify and consume a one-time Recovery Key, update the Master Password,
    /// optionally clear PIN/Pattern credentials, and preserve the existing `MasterKey`.
    pub fn reset_credentials_with_recovery_key(
        &mut self,
        recovery_key: &str,
        new_password: &str,
        clear_pin: bool,
        clear_pattern: bool,
        params: Argon2Params,
    ) -> CoreResult<()> {
        let now = Utc::now();
        self.brute_force.check_allowed(now)?;
        let mk = self.require_master_key()?.clone();

        // Validate the new password BEFORE touching/consuming any recovery key.
        validate_password(new_password)?;
        let normalized = normalize_recovery_key(recovery_key);
        if normalized.is_empty() {
            self.brute_force.record_failure(now);
            self.persist_brute_force_state()?;
            return Err(CoreError::AuthFailed);
        }

        let new_pw_hash = hash_secret(new_password.as_bytes(), params)?;
        let new_pw_enc = seal(
            &mk,
            new_pw_hash.as_bytes(),
            &aad_for("credentials", AuthMethod::Password.as_str()),
        )?;
        let updated_at = now.to_rfc3339();

        let tx = self.conn.transaction()?;
        if !Self::consume_recovery_key_in_tx(&tx, &normalized)? {
            drop(tx);
            self.brute_force.record_failure(now);
            self.persist_brute_force_state()?;
            return Err(CoreError::AuthFailed);
        }

        tx.execute(
            "INSERT OR REPLACE INTO credentials (method, phc_or_secret, metadata_enc, updated_at)
             VALUES (?1, ?2, NULL, ?3)",
            params![AuthMethod::Password.as_str(), new_pw_enc, updated_at],
        )?;

        if clear_pin {
            tx.execute(
                "DELETE FROM credentials WHERE method = ?1",
                params![AuthMethod::Pin.as_str()],
            )?;
        }
        if clear_pattern {
            tx.execute(
                "DELETE FROM credentials WHERE method = ?1",
                params![AuthMethod::Pattern.as_str()],
            )?;
        }

        let fresh_guard = BruteForceGuard::new();
        Self::persist_brute_force_in_tx(&tx, &mk, &fresh_guard)?;

        append_entry_in_tx(
            &tx,
            &mk,
            AuditEventKind::RecoveryKeyUsed,
            "credentials",
            AuditOutcome::Success,
            serde_json::json!({
                "cleared_pin": clear_pin,
                "cleared_pattern": clear_pattern,
            }),
        )?;

        tx.commit()?;
        self.brute_force = fresh_guard;
        Ok(())
    }

    /// Add or update a primary credential (`Password`, `Pin`, `Pattern`, or `WindowsHello`).
    pub fn update_credential(
        &mut self,
        input: &CredentialInput,
        params: Argon2Params,
    ) -> CoreResult<()> {
        let mk = self.require_master_key()?.clone();
        let now_str = Utc::now().to_rfc3339();

        match input {
            CredentialInput::Password { value } => {
                validate_password(value)?;
                let hash = hash_secret(value.as_bytes(), params)?;
                let enc = seal(
                    &mk,
                    hash.as_bytes(),
                    &aad_for("credentials", AuthMethod::Password.as_str()),
                )?;
                let tx = self.conn.transaction()?;
                tx.execute(
                    "INSERT OR REPLACE INTO credentials (method, phc_or_secret, metadata_enc, updated_at)
                     VALUES (?1, ?2, NULL, ?3)",
                    params![AuthMethod::Password.as_str(), enc, now_str],
                )?;
                append_entry_in_tx(
                    &tx,
                    &mk,
                    AuditEventKind::AuthMethodUpdated,
                    "password",
                    AuditOutcome::Success,
                    serde_json::json!({"action": "updated"}),
                )?;
                tx.commit()?;
                Ok(())
            }
            CredentialInput::Pin { value } => {
                validate_pin(value)?;
                let hash = hash_secret(value.as_bytes(), params)?;
                let enc = seal(
                    &mk,
                    hash.as_bytes(),
                    &aad_for("credentials", AuthMethod::Pin.as_str()),
                )?;
                let tx = self.conn.transaction()?;
                tx.execute(
                    "INSERT OR REPLACE INTO credentials (method, phc_or_secret, metadata_enc, updated_at)
                     VALUES (?1, ?2, NULL, ?3)",
                    params![AuthMethod::Pin.as_str(), enc, now_str],
                )?;
                append_entry_in_tx(
                    &tx,
                    &mk,
                    AuditEventKind::AuthMethodUpdated,
                    "pin",
                    AuditOutcome::Success,
                    serde_json::json!({"action": "updated"}),
                )?;
                tx.commit()?;
                Ok(())
            }
            CredentialInput::Pattern { grid, nodes } => {
                let canonical = canonicalize_pattern(*grid, nodes)?;
                let hash = hash_secret(canonical.as_bytes(), params)?;
                let enc = seal(
                    &mk,
                    hash.as_bytes(),
                    &aad_for("credentials", AuthMethod::Pattern.as_str()),
                )?;
                let meta_bytes = serde_json::to_vec(&PatternMeta { grid: *grid })?;
                let meta_enc = seal(&mk, &meta_bytes, &aad_for("credentials", "pattern:meta"))?;

                let tx = self.conn.transaction()?;
                tx.execute(
                    "INSERT OR REPLACE INTO credentials (method, phc_or_secret, metadata_enc, updated_at)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![AuthMethod::Pattern.as_str(), enc, meta_enc, now_str],
                )?;
                append_entry_in_tx(
                    &tx,
                    &mk,
                    AuditEventKind::AuthMethodUpdated,
                    "pattern",
                    AuditOutcome::Success,
                    serde_json::json!({"action": "updated", "grid": grid}),
                )?;
                tx.commit()?;
                Ok(())
            }
            CredentialInput::WindowsHello { .. } => {
                let meta_bytes = serde_json::to_vec(&WindowsHelloMeta { enabled: true })?;
                let enc = seal(
                    &mk,
                    &meta_bytes,
                    &aad_for("credentials", AuthMethod::WindowsHello.as_str()),
                )?;
                let tx = self.conn.transaction()?;
                tx.execute(
                    "INSERT OR REPLACE INTO credentials (method, phc_or_secret, metadata_enc, updated_at)
                     VALUES (?1, ?2, NULL, ?3)",
                    params![AuthMethod::WindowsHello.as_str(), enc, now_str],
                )?;
                append_entry_in_tx(
                    &tx,
                    &mk,
                    AuditEventKind::AuthMethodUpdated,
                    "windows_hello",
                    AuditOutcome::Success,
                    serde_json::json!({"action": "enabled"}),
                )?;
                tx.commit()?;
                Ok(())
            }
            CredentialInput::Totp { .. } | CredentialInput::RecoveryKey { .. } => {
                Err(CoreError::InvalidFormat(
                    "use enable_totp or regenerate_recovery_keys for TOTP/RecoveryKey".into(),
                ))
            }
        }
    }

    /// Persist a confirmed TOTP configuration in the vault.
    pub fn enable_totp(&mut self, config: &TotpConfig) -> CoreResult<()> {
        let mk = self.require_master_key()?.clone();
        let cfg_bytes = Zeroizing::new(serde_json::to_vec(config)?);
        let enc = seal(
            &mk,
            &cfg_bytes,
            &aad_for("credentials", AuthMethod::Totp.as_str()),
        )?;
        let now_str = Utc::now().to_rfc3339();

        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT OR REPLACE INTO credentials (method, phc_or_secret, metadata_enc, updated_at)
             VALUES (?1, ?2, NULL, ?3)",
            params![AuthMethod::Totp.as_str(), enc, now_str],
        )?;
        append_entry_in_tx(
            &tx,
            &mk,
            AuditEventKind::AuthMethodUpdated,
            "totp",
            AuditOutcome::Success,
            serde_json::json!({"action": "enabled"}),
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Read the decrypted [`TotpConfig`] if TOTP is configured.
    pub fn get_totp_config(&self) -> CoreResult<Option<TotpConfig>> {
        let mk = self.require_master_key()?;
        let Some((blob, _)) = self.read_credential_blob(AuthMethod::Totp)? else {
            return Ok(None);
        };
        let bytes = open(
            mk,
            &blob,
            &aad_for("credentials", AuthMethod::Totp.as_str()),
        )?;
        let cfg: TotpConfig = serde_json::from_slice(&bytes)?;
        Ok(Some(cfg))
    }

    /// Disable an optional authentication method (`Pin`, `Pattern`, `WindowsHello`, `Totp`).
    ///
    /// Rejects disabling `Password`, `RecoveryKey`, or the last active primary method with
    /// [`CoreError::CannotDisableLastAuthMethod`].
    pub fn disable_auth_method(&mut self, method: AuthMethod) -> CoreResult<()> {
        let mk = self.require_master_key()?.clone();

        if matches!(method, AuthMethod::Password | AuthMethod::RecoveryKey) {
            return Err(CoreError::CannotDisableLastAuthMethod);
        }

        let tx = self.conn.transaction()?;
        if method.is_primary() {
            let mut active_primary: Vec<String> = Vec::new();
            {
                let mut stmt = tx.prepare("SELECT method FROM credentials")?;
                let mut rows = stmt.query([])?;
                while let Some(row) = rows.next()? {
                    let m: String = row.get(0)?;
                    if let Ok(parsed) = AuthMethod::from_db_str(&m) {
                        if parsed.is_primary() {
                            active_primary.push(m);
                        }
                    }
                }
            }
            let remaining = active_primary
                .iter()
                .filter(|m| m.as_str() != method.as_str())
                .count();
            if remaining == 0 {
                return Err(CoreError::CannotDisableLastAuthMethod);
            }
        }

        tx.execute(
            "DELETE FROM credentials WHERE method = ?1",
            params![method.as_str()],
        )?;
        append_entry_in_tx(
            &tx,
            &mk,
            AuditEventKind::AuthMethodUpdated,
            method.as_str(),
            AuditOutcome::Success,
            serde_json::json!({"action": "disabled"}),
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Replace all existing recovery keys with 8 freshly generated one-time keys.
    pub fn regenerate_recovery_keys(&mut self, params: Argon2Params) -> CoreResult<Vec<String>> {
        let mk = self.require_master_key()?.clone();
        let keys = generate_recovery_keys(8);
        let mut hashes = Vec::with_capacity(keys.len());
        for k in &keys {
            let norm = normalize_recovery_key(k);
            hashes.push(hash_secret(norm.as_bytes(), params)?);
        }

        let tx = self.conn.transaction()?;
        tx.execute("DELETE FROM recovery_keys", [])?;
        for h in &hashes {
            tx.execute(
                "INSERT INTO recovery_keys (key_hash, used_at) VALUES (?1, NULL)",
                params![h],
            )?;
        }
        append_entry_in_tx(
            &tx,
            &mk,
            AuditEventKind::AuthMethodUpdated,
            "recovery_keys",
            AuditOutcome::Success,
            serde_json::json!({"action": "regenerated", "count": keys.len()}),
        )?;
        tx.commit()?;
        Ok(keys)
    }

    /// Return a summary of configured auth methods, grid size, and unused recovery key count.
    pub fn get_security_config(&self) -> CoreResult<SecurityConfigSnapshot> {
        let mk = self.require_master_key()?;
        let settings = self.get_settings()?;

        let password_configured = self.read_credential_blob(AuthMethod::Password)?.is_some();
        let pin_configured = self.read_credential_blob(AuthMethod::Pin)?.is_some();
        let pattern_row = self.read_credential_blob(AuthMethod::Pattern)?;
        let pattern_configured = pattern_row.is_some();
        let pattern_grid = match pattern_row {
            Some((_, Some(meta_blob))) => {
                let bytes = open(mk, &meta_blob, &aad_for("credentials", "pattern:meta"))?;
                let meta: PatternMeta = serde_json::from_slice(&bytes)?;
                meta.grid
            }
            _ => settings.pattern_grid,
        };
        let windows_hello_enabled = match self.read_credential_blob(AuthMethod::WindowsHello)? {
            Some((blob, _)) => {
                let bytes = open(
                    mk,
                    &blob,
                    &aad_for("credentials", AuthMethod::WindowsHello.as_str()),
                )?;
                let meta: WindowsHelloMeta = serde_json::from_slice(&bytes)?;
                meta.enabled
            }
            None => false,
        };
        let totp_enabled = self.read_credential_blob(AuthMethod::Totp)?.is_some();
        let unused_count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM recovery_keys WHERE used_at IS NULL",
            [],
            |r| r.get(0),
        )?;

        Ok(SecurityConfigSnapshot {
            password_configured,
            pin_configured,
            pattern_configured,
            pattern_grid,
            windows_hello_enabled,
            totp_enabled,
            unused_recovery_keys: usize::try_from(unused_count.max(0)).unwrap_or(0),
            pin_scramble: settings.pin_scramble,
            pattern_stealth: settings.pattern_stealth,
        })
    }

    // -------------------------------------------------------------------------
    // Locked Apps CRUD
    // -------------------------------------------------------------------------

    /// Insert or update a [`LockedApp`] with `MasterKey`-sealed `config_enc`.
    pub fn upsert_locked_app(&mut self, app: &LockedApp) -> CoreResult<()> {
        let mk = self.require_master_key()?.clone();
        let json_bytes = serde_json::to_vec(app)?;
        let enc = seal(&mk, &json_bytes, &aad_for("locked_apps", &app.id))?;
        let created_at = app.created_at.to_rfc3339();
        let enabled_int = i64::from(app.enabled);

        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT OR REPLACE INTO locked_apps
             (id, exe_name, exe_path, package_family_name, aumid, kind, group_id, enabled, config_enc, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                app.id,
                app.exe_name,
                app.exe_path,
                app.package_family_name,
                app.aumid,
                app.kind.as_str(),
                app.group_id,
                enabled_int,
                enc,
                created_at,
            ],
        )?;
        append_entry_in_tx(
            &tx,
            &mk,
            AuditEventKind::PolicyUpdated,
            &app.exe_name,
            AuditOutcome::Success,
            serde_json::json!({"resource": "locked_app", "app_id": app.id, "enabled": app.enabled}),
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Fetch and decrypt a single [`LockedApp`] by `id`.
    pub fn get_locked_app(&self, id: &str) -> CoreResult<Option<LockedApp>> {
        let mk = self.require_master_key()?;
        let row: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT config_enc FROM locked_apps WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()?;
        match row {
            Some(blob) => {
                let bytes = open(mk, &blob, &aad_for("locked_apps", id))?;
                Ok(Some(serde_json::from_slice(&bytes)?))
            }
            None => Ok(None),
        }
    }

    /// List and decrypt all [`LockedApp`] rules.
    pub fn list_locked_apps(&self) -> CoreResult<Vec<LockedApp>> {
        let mk = self.require_master_key()?;
        let mut stmt = self
            .conn
            .prepare("SELECT id, config_enc FROM locked_apps ORDER BY created_at ASC, id ASC")?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let id: String = row.get(0)?;
            let blob: Vec<u8> = row.get(1)?;
            let bytes = open(mk, &blob, &aad_for("locked_apps", &id))?;
            out.push(serde_json::from_slice(&bytes)?);
        }
        Ok(out)
    }

    /// Remove a [`LockedApp`] by `id`. Returns `true` if a row was deleted.
    pub fn remove_locked_app(&mut self, id: &str) -> CoreResult<bool> {
        let mk = self.require_master_key()?.clone();
        let tx = self.conn.transaction()?;
        let deleted = tx.execute("DELETE FROM locked_apps WHERE id = ?1", params![id])?;
        if deleted > 0 {
            append_entry_in_tx(
                &tx,
                &mk,
                AuditEventKind::PolicyUpdated,
                id,
                AuditOutcome::Success,
                serde_json::json!({"resource": "locked_app", "action": "removed"}),
            )?;
        }
        tx.commit()?;
        Ok(deleted > 0)
    }

    // -------------------------------------------------------------------------
    // App Groups CRUD
    // -------------------------------------------------------------------------

    /// Insert or update an [`AppGroup`] with `MasterKey`-sealed `policy_enc`.
    pub fn upsert_group(&mut self, group: &AppGroup) -> CoreResult<()> {
        let mk = self.require_master_key()?.clone();
        let policy_bytes = serde_json::to_vec(&group.policy)?;
        let enc = seal(&mk, &policy_bytes, &aad_for("app_groups", &group.id))?;
        let enabled_int = i64::from(group.enabled);

        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT OR REPLACE INTO app_groups (id, name, policy_enc, enabled)
             VALUES (?1, ?2, ?3, ?4)",
            params![group.id, group.name, enc, enabled_int],
        )?;
        append_entry_in_tx(
            &tx,
            &mk,
            AuditEventKind::PolicyUpdated,
            &group.name,
            AuditOutcome::Success,
            serde_json::json!({"resource": "app_group", "group_id": group.id}),
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Fetch and decrypt an [`AppGroup`] by `id`.
    pub fn get_group(&self, id: &str) -> CoreResult<Option<AppGroup>> {
        let mk = self.require_master_key()?;
        let row: Option<(String, Vec<u8>, i64)> = self
            .conn
            .query_row(
                "SELECT name, policy_enc, enabled FROM app_groups WHERE id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        match row {
            Some((name, blob, enabled)) => {
                let bytes = open(mk, &blob, &aad_for("app_groups", id))?;
                let policy = serde_json::from_slice(&bytes)?;
                Ok(Some(AppGroup {
                    id: id.to_string(),
                    name,
                    policy,
                    enabled: enabled != 0,
                }))
            }
            None => Ok(None),
        }
    }

    /// List and decrypt all [`AppGroup`] records.
    pub fn list_groups(&self) -> CoreResult<Vec<AppGroup>> {
        let mk = self.require_master_key()?;
        let mut stmt = self
            .conn
            .prepare("SELECT id, name, policy_enc, enabled FROM app_groups ORDER BY name ASC")?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let id: String = row.get(0)?;
            let name: String = row.get(1)?;
            let blob: Vec<u8> = row.get(2)?;
            let enabled: i64 = row.get(3)?;
            let bytes = open(mk, &blob, &aad_for("app_groups", &id))?;
            let policy = serde_json::from_slice(&bytes)?;
            out.push(AppGroup {
                id,
                name,
                policy,
                enabled: enabled != 0,
            });
        }
        Ok(out)
    }

    /// Delete an [`AppGroup`] and clear `group_id` on any member [`LockedApp`] rows.
    pub fn remove_group(&mut self, id: &str) -> CoreResult<bool> {
        let mk = self.require_master_key()?.clone();
        let tx = self.conn.transaction()?;
        let deleted = tx.execute("DELETE FROM app_groups WHERE id = ?1", params![id])?;
        if deleted > 0 {
            let mut affected: Vec<(String, Vec<u8>)> = Vec::new();
            {
                let mut stmt =
                    tx.prepare("SELECT id, config_enc FROM locked_apps WHERE group_id = ?1")?;
                let mut rows = stmt.query(params![id])?;
                while let Some(row) = rows.next()? {
                    affected.push((row.get(0)?, row.get(1)?));
                }
            }
            for (app_id, blob) in affected {
                let bytes = open(&mk, &blob, &aad_for("locked_apps", &app_id))?;
                let mut app: LockedApp = serde_json::from_slice(&bytes)?;
                app.group_id = None;
                let updated_bytes = serde_json::to_vec(&app)?;
                let new_enc = seal(&mk, &updated_bytes, &aad_for("locked_apps", &app_id))?;
                tx.execute(
                    "UPDATE locked_apps SET group_id = NULL, config_enc = ?1 WHERE id = ?2",
                    params![new_enc, app_id],
                )?;
            }
            append_entry_in_tx(
                &tx,
                &mk,
                AuditEventKind::PolicyUpdated,
                id,
                AuditOutcome::Success,
                serde_json::json!({"resource": "app_group", "action": "removed"}),
            )?;
        }
        tx.commit()?;
        Ok(deleted > 0)
    }

    // -------------------------------------------------------------------------
    // Profiles CRUD
    // -------------------------------------------------------------------------

    /// Insert or update a [`Profile`]. If `profile.is_active` is `true`, other profiles are
    /// deactivated atomically so at most one profile is active.
    pub fn upsert_profile(&mut self, profile: &Profile) -> CoreResult<()> {
        let mk = self.require_master_key()?.clone();
        let tx = self.conn.transaction()?;

        if profile.is_active {
            Self::deactivate_other_profiles_in_tx(&tx, &mk, &profile.id)?;
        }

        let profile_bytes = serde_json::to_vec(profile)?;
        let enc = seal(&mk, &profile_bytes, &aad_for("profiles", &profile.id))?;
        let active_int = i64::from(profile.is_active);
        tx.execute(
            "INSERT OR REPLACE INTO profiles (id, name, is_active, config_enc)
             VALUES (?1, ?2, ?3, ?4)",
            params![profile.id, profile.name, active_int, enc],
        )?;
        append_entry_in_tx(
            &tx,
            &mk,
            AuditEventKind::PolicyUpdated,
            &profile.name,
            AuditOutcome::Success,
            serde_json::json!({"resource": "profile", "profile_id": profile.id, "is_active": profile.is_active}),
        )?;
        tx.commit()?;
        Ok(())
    }

    fn deactivate_other_profiles_in_tx(
        tx: &Transaction<'_>,
        mk: &MasterKey,
        keep_id: &str,
    ) -> CoreResult<()> {
        let mut others: Vec<(String, Vec<u8>)> = Vec::new();
        {
            let mut stmt =
                tx.prepare("SELECT id, config_enc FROM profiles WHERE id != ?1 AND is_active = 1")?;
            let mut rows = stmt.query(params![keep_id])?;
            while let Some(row) = rows.next()? {
                others.push((row.get(0)?, row.get(1)?));
            }
        }
        for (pid, blob) in others {
            let bytes = open(mk, &blob, &aad_for("profiles", &pid))?;
            let mut p: Profile = serde_json::from_slice(&bytes)?;
            p.is_active = false;
            let new_enc = seal(mk, &serde_json::to_vec(&p)?, &aad_for("profiles", &pid))?;
            tx.execute(
                "UPDATE profiles SET is_active = 0, config_enc = ?1 WHERE id = ?2",
                params![new_enc, pid],
            )?;
        }
        Ok(())
    }

    /// Switch the active [`Profile`] to `profile_id`.
    pub fn set_active_profile(&mut self, profile_id: &str) -> CoreResult<()> {
        let mk = self.require_master_key()?.clone();
        let tx = self.conn.transaction()?;

        let target_blob: Option<Vec<u8>> = tx
            .query_row(
                "SELECT config_enc FROM profiles WHERE id = ?1",
                params![profile_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(blob) = target_blob else {
            return Err(CoreError::NotFound(format!(
                "profile '{profile_id}' not found"
            )));
        };

        Self::deactivate_other_profiles_in_tx(&tx, &mk, profile_id)?;
        let bytes = open(&mk, &blob, &aad_for("profiles", profile_id))?;
        let mut profile: Profile = serde_json::from_slice(&bytes)?;
        profile.is_active = true;
        let new_enc = seal(
            &mk,
            &serde_json::to_vec(&profile)?,
            &aad_for("profiles", profile_id),
        )?;
        tx.execute(
            "UPDATE profiles SET is_active = 1, config_enc = ?1 WHERE id = ?2",
            params![new_enc, profile_id],
        )?;
        append_entry_in_tx(
            &tx,
            &mk,
            AuditEventKind::PolicyUpdated,
            &profile.name,
            AuditOutcome::Success,
            serde_json::json!({"resource": "profile", "action": "activated", "profile_id": profile_id}),
        )?;
        tx.commit()?;
        Ok(())
    }

    /// List and decrypt all [`Profile`] entries.
    pub fn list_profiles(&self) -> CoreResult<Vec<Profile>> {
        let mk = self.require_master_key()?;
        let mut stmt = self
            .conn
            .prepare("SELECT id, config_enc FROM profiles ORDER BY name ASC")?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let id: String = row.get(0)?;
            let blob: Vec<u8> = row.get(1)?;
            let bytes = open(mk, &blob, &aad_for("profiles", &id))?;
            out.push(serde_json::from_slice(&bytes)?);
        }
        Ok(out)
    }

    /// Return the currently active [`Profile`], if any.
    pub fn get_active_profile(&self) -> CoreResult<Option<Profile>> {
        let mk = self.require_master_key()?;
        let row: Option<(String, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT id, config_enc FROM profiles WHERE is_active = 1 LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match row {
            Some((id, blob)) => {
                let bytes = open(mk, &blob, &aad_for("profiles", &id))?;
                Ok(Some(serde_json::from_slice(&bytes)?))
            }
            None => Ok(None),
        }
    }

    /// Remove a [`Profile`] by `profile_id`.
    pub fn remove_profile(&mut self, profile_id: &str) -> CoreResult<bool> {
        let mk = self.require_master_key()?.clone();
        let tx = self.conn.transaction()?;
        let deleted = tx.execute("DELETE FROM profiles WHERE id = ?1", params![profile_id])?;
        if deleted > 0 {
            append_entry_in_tx(
                &tx,
                &mk,
                AuditEventKind::PolicyUpdated,
                profile_id,
                AuditOutcome::Success,
                serde_json::json!({"resource": "profile", "action": "removed"}),
            )?;
        }
        tx.commit()?;
        Ok(deleted > 0)
    }

    // -------------------------------------------------------------------------
    // Encrypted Settings
    // -------------------------------------------------------------------------

    /// Store an arbitrary serializable setting under `key` encrypted with `MasterKey`.
    pub fn set_setting<T: Serialize>(&mut self, key: &str, value: &T) -> CoreResult<()> {
        let mk = self.require_master_key()?;
        let bytes = serde_json::to_vec(value)?;
        let enc = seal(mk, &bytes, &aad_for("app_settings", key))?;
        self.conn.execute(
            "INSERT OR REPLACE INTO app_settings (key, value_enc) VALUES (?1, ?2)",
            params![key, enc],
        )?;
        Ok(())
    }

    /// Read and decrypt a setting stored under `key`.
    pub fn get_setting<T: DeserializeOwned>(&self, key: &str) -> CoreResult<Option<T>> {
        let mk = self.require_master_key()?;
        let row: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT value_enc FROM app_settings WHERE key = ?1",
                params![key],
                |r| r.get(0),
            )
            .optional()?;
        match row {
            Some(blob) => {
                let bytes = open(mk, &blob, &aad_for("app_settings", key))?;
                Ok(Some(serde_json::from_slice(&bytes)?))
            }
            None => Ok(None),
        }
    }

    /// Read [`UiAndSecuritySettings`], falling back to defaults if not yet persisted.
    pub fn get_settings(&self) -> CoreResult<UiAndSecuritySettings> {
        Ok(self
            .get_setting(SETTINGS_KEY_UI_SECURITY)?
            .unwrap_or_default())
    }

    /// Update [`UiAndSecuritySettings`] and record a policy update audit log entry.
    pub fn update_settings(&mut self, settings: &UiAndSecuritySettings) -> CoreResult<()> {
        let mk = self.require_master_key()?.clone();
        let bytes = serde_json::to_vec(settings)?;
        let enc = seal(
            &mk,
            &bytes,
            &aad_for("app_settings", SETTINGS_KEY_UI_SECURITY),
        )?;
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT OR REPLACE INTO app_settings (key, value_enc) VALUES (?1, ?2)",
            params![SETTINGS_KEY_UI_SECURITY, enc],
        )?;
        append_entry_in_tx(
            &tx,
            &mk,
            AuditEventKind::PolicyUpdated,
            SETTINGS_KEY_UI_SECURITY,
            AuditOutcome::Success,
            serde_json::json!({
                "language": settings.language,
                "theme": settings.theme,
            }),
        )?;
        tx.commit()?;
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Audit Log Operations
    // -------------------------------------------------------------------------

    /// Append a tamper-evident encrypted audit entry.
    pub fn append_audit(
        &mut self,
        event_kind: AuditEventKind,
        target: &str,
        outcome: AuditOutcome,
        details: serde_json::Value,
    ) -> CoreResult<AuditEntry> {
        let mk = self.require_master_key()?.clone();
        let tx = self.conn.transaction()?;
        let entry = append_entry_in_tx(&tx, &mk, event_kind, target, outcome, details)?;
        tx.commit()?;
        Ok(entry)
    }

    /// Query decrypted audit log entries newest-first with filtering and pagination.
    pub fn query_audit_logs(&self, query: &AuditQuery) -> CoreResult<(Vec<AuditEntry>, usize)> {
        let mk = self.require_master_key()?;
        query_entries(&self.conn, mk, query)
    }

    /// Verify the entire audit log SHA-256 hash chain, AEAD ciphertexts, and sealed
    /// `audit_chain_head` anchor, returning the number of verified entries.
    pub fn verify_audit_chain(&self) -> CoreResult<usize> {
        let mk = self.require_master_key()?;
        let entries = load_all_entries(&self.conn, mk)?;
        verify_chain(&entries)?;
        verify_sealed_chain_head(&self.conn, mk, &entries)?;
        Ok(entries.len())
    }

    // -------------------------------------------------------------------------
    // Encrypted Backup Export / Import (`WLBK1`)
    // -------------------------------------------------------------------------

    /// Export all vault credentials, recovery keys, groups, locked apps, profiles, and settings
    /// into a passphrase-protected `WLBK1` binary backup using production Argon2id parameters.
    pub fn export_encrypted_backup(&self, passphrase: &str) -> CoreResult<Vec<u8>> {
        self.export_encrypted_backup_with_params(passphrase, Argon2Params::default())
    }

    /// Export an encrypted `WLBK1` backup with explicit [`Argon2Params`].
    pub fn export_encrypted_backup_with_params(
        &self,
        passphrase: &str,
        params: Argon2Params,
    ) -> CoreResult<Vec<u8>> {
        if passphrase.is_empty() {
            return Err(CoreError::InvalidFormat(
                "backup passphrase cannot be empty".into(),
            ));
        }
        let mk = self.require_master_key()?;

        let mut credentials = Vec::new();
        {
            let mut stmt = self.conn.prepare(
                "SELECT method, phc_or_secret, metadata_enc, updated_at FROM credentials",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let method: String = row.get(0)?;
                let blob: Vec<u8> = row.get(1)?;
                let meta_blob: Option<Vec<u8>> = row.get(2)?;
                let updated_at: String = row.get(3)?;

                let secret_bytes = open(mk, &blob, &aad_for("credentials", &method))?.to_vec();
                let metadata = match meta_blob {
                    Some(mb) => {
                        let meta_aad = format!("{method}:meta");
                        Some(open(mk, &mb, &aad_for("credentials", &meta_aad))?.to_vec())
                    }
                    None => None,
                };
                credentials.push(BackupCredential {
                    method,
                    secret_bytes,
                    metadata,
                    updated_at,
                });
            }
        }

        let mut recovery_keys = Vec::new();
        {
            let mut stmt = self
                .conn
                .prepare("SELECT key_hash, used_at FROM recovery_keys ORDER BY id ASC")?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                recovery_keys.push(BackupRecoveryKey {
                    key_hash: row.get(0)?,
                    used_at: row.get(1)?,
                });
            }
        }

        let app_groups = self.list_groups()?;
        let locked_apps = self.list_locked_apps()?;
        let profiles = self.list_profiles()?;

        let mut settings = Vec::new();
        {
            let mut stmt = self
                .conn
                .prepare("SELECT key, value_enc FROM app_settings ORDER BY key ASC")?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let key: String = row.get(0)?;
                let blob: Vec<u8> = row.get(1)?;
                let pt = open(mk, &blob, &aad_for("app_settings", &key))?;
                let val: serde_json::Value = serde_json::from_slice(&pt)?;
                settings.push((key, val));
            }
        }

        let payload = BackupPayload {
            credentials,
            recovery_keys,
            app_groups,
            locked_apps,
            profiles,
            settings,
        };
        let payload_json = Zeroizing::new(serde_json::to_vec(&payload)?);

        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        let kek = derive_kek(passphrase, &salt, params)?;
        let ciphertext = seal(&kek, &payload_json, BACKUP_MAGIC)?;

        let mut out = Vec::with_capacity(BACKUP_HEADER_LEN + ciphertext.len());
        out.extend_from_slice(BACKUP_MAGIC);
        out.push(BACKUP_FORMAT_VERSION);
        out.extend_from_slice(&salt);
        out.extend_from_slice(&params.m_cost.to_le_bytes());
        out.extend_from_slice(&params.t_cost.to_le_bytes());
        out.extend_from_slice(&params.p_cost.to_le_bytes());
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Decrypt and restore a `WLBK1` backup into this initialized & unlocked vault, re-sealing
    /// all records under the vault's active [`MasterKey`].
    pub fn import_encrypted_backup(&mut self, bytes: &[u8], passphrase: &str) -> CoreResult<()> {
        if passphrase.is_empty() || bytes.len() < BACKUP_HEADER_LEN + 29 {
            return Err(CoreError::BackupInvalid);
        }
        if &bytes[0..5] != BACKUP_MAGIC || bytes[5] != BACKUP_FORMAT_VERSION {
            return Err(CoreError::BackupInvalid);
        }

        let mk = self.require_master_key()?.clone();

        let mut salt = [0u8; 16];
        salt.copy_from_slice(&bytes[6..22]);
        let m_cost = u32::from_le_bytes(
            bytes[22..26]
                .try_into()
                .map_err(|_| CoreError::BackupInvalid)?,
        );
        let t_cost = u32::from_le_bytes(
            bytes[26..30]
                .try_into()
                .map_err(|_| CoreError::BackupInvalid)?,
        );
        let p_cost = u32::from_le_bytes(
            bytes[30..34]
                .try_into()
                .map_err(|_| CoreError::BackupInvalid)?,
        );

        // Guard against abusive KDF cost parameters in untrusted backup headers.
        if !(8..=1_048_576).contains(&m_cost)
            || !(1..=64).contains(&t_cost)
            || !(1..=64).contains(&p_cost)
        {
            return Err(CoreError::BackupInvalid);
        }

        let params = Argon2Params {
            m_cost,
            t_cost,
            p_cost,
        };
        let kek = derive_kek(passphrase, &salt, params).map_err(|_| CoreError::BackupInvalid)?;
        let plaintext = open(&kek, &bytes[BACKUP_HEADER_LEN..], BACKUP_MAGIC)
            .map_err(|_| CoreError::BackupInvalid)?;
        let payload: BackupPayload =
            serde_json::from_slice(&plaintext).map_err(|_| CoreError::BackupInvalid)?;

        // Ensure backup contains at least a primary password credential.
        if !payload
            .credentials
            .iter()
            .any(|c| c.method == AuthMethod::Password.as_str())
        {
            return Err(CoreError::BackupInvalid);
        }

        let tx = self.conn.transaction()?;
        tx.execute("DELETE FROM credentials", [])?;
        tx.execute("DELETE FROM recovery_keys", [])?;
        tx.execute("DELETE FROM app_groups", [])?;
        tx.execute("DELETE FROM locked_apps", [])?;
        tx.execute("DELETE FROM profiles", [])?;
        tx.execute("DELETE FROM app_settings", [])?;

        for cred in &payload.credentials {
            let phc_enc = seal(
                &mk,
                &cred.secret_bytes,
                &aad_for("credentials", &cred.method),
            )?;
            let meta_enc = match &cred.metadata {
                Some(meta) => {
                    let meta_aad = format!("{}:meta", cred.method);
                    Some(seal(&mk, meta, &aad_for("credentials", &meta_aad))?)
                }
                None => None,
            };
            tx.execute(
                "INSERT INTO credentials (method, phc_or_secret, metadata_enc, updated_at)
                 VALUES (?1, ?2, ?3, ?4)",
                params![cred.method, phc_enc, meta_enc, cred.updated_at],
            )?;
        }

        for rk in &payload.recovery_keys {
            tx.execute(
                "INSERT INTO recovery_keys (key_hash, used_at) VALUES (?1, ?2)",
                params![rk.key_hash, rk.used_at],
            )?;
        }

        for grp in &payload.app_groups {
            let enc = seal(
                &mk,
                &serde_json::to_vec(&grp.policy)?,
                &aad_for("app_groups", &grp.id),
            )?;
            tx.execute(
                "INSERT INTO app_groups (id, name, policy_enc, enabled) VALUES (?1, ?2, ?3, ?4)",
                params![grp.id, grp.name, enc, i64::from(grp.enabled)],
            )?;
        }

        for app in &payload.locked_apps {
            let enc = seal(
                &mk,
                &serde_json::to_vec(app)?,
                &aad_for("locked_apps", &app.id),
            )?;
            tx.execute(
                "INSERT INTO locked_apps
                 (id, exe_name, exe_path, package_family_name, aumid, kind, group_id, enabled, config_enc, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    app.id,
                    app.exe_name,
                    app.exe_path,
                    app.package_family_name,
                    app.aumid,
                    app.kind.as_str(),
                    app.group_id,
                    i64::from(app.enabled),
                    enc,
                    app.created_at.to_rfc3339(),
                ],
            )?;
        }

        for profile in &payload.profiles {
            let enc = seal(
                &mk,
                &serde_json::to_vec(profile)?,
                &aad_for("profiles", &profile.id),
            )?;
            tx.execute(
                "INSERT INTO profiles (id, name, is_active, config_enc) VALUES (?1, ?2, ?3, ?4)",
                params![profile.id, profile.name, i64::from(profile.is_active), enc],
            )?;
        }

        for (key, val) in &payload.settings {
            let enc = seal(
                &mk,
                &serde_json::to_vec(val)?,
                &aad_for("app_settings", key),
            )?;
            tx.execute(
                "INSERT INTO app_settings (key, value_enc) VALUES (?1, ?2)",
                params![key, enc],
            )?;
        }

        let fresh_guard = BruteForceGuard::new();
        Self::persist_brute_force_in_tx(&tx, &mk, &fresh_guard)?;

        append_entry_in_tx(
            &tx,
            &mk,
            AuditEventKind::BackupRestored,
            "vault",
            AuditOutcome::Success,
            serde_json::json!({
                "apps_count": payload.locked_apps.len(),
                "groups_count": payload.app_groups.len(),
                "profiles_count": payload.profiles.len(),
            }),
        )?;

        tx.commit()?;
        self.brute_force = fresh_guard;
        Ok(())
    }

    /// Filter locked apps by [`AppKind`].
    pub fn list_locked_apps_by_kind(&self, kind: AppKind) -> CoreResult<Vec<LockedApp>> {
        Ok(self
            .list_locked_apps()?
            .into_iter()
            .filter(|a| a.kind == kind)
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{compute_totp_code, generate_totp_secret};
    use crate::policy::LockPolicy;

    fn init_test_vault() -> (Vault, MasterKey, Vec<String>) {
        let mut vault = Vault::open_in_memory().expect("open in-memory vault");
        let mk = MasterKey::generate();
        let wrapped = mk.as_bytes().to_vec();
        let keys = vault
            .initialize(InitializeParams {
                master_password: "MasterPassword#2026",
                pin: Some("4829"),
                pattern: Some((PatternGridSize::Grid3x3, &[0, 1, 2, 5, 8])),
                language: "en",
                theme: "dark",
                dpapi_scope: DpapiScope::CurrentUser,
                master_key: mk.clone(),
                wrapped_master_key: wrapped,
                argon2_params: Argon2Params::fast_for_tests(),
            })
            .expect("vault initialize ok");
        (vault, mk, keys)
    }

    #[test]
    fn vault_initialization_and_credential_verification() {
        let (mut vault, _mk, keys) = init_test_vault();
        assert!(vault.is_initialized().expect("initialized"));
        assert!(vault.is_unlocked());
        assert_eq!(keys.len(), 8);

        // Password, PIN, Pattern verify
        assert!(vault
            .verify_credential(&CredentialInput::Password {
                value: "MasterPassword#2026".into()
            })
            .expect("pw verify"));
        assert!(vault
            .verify_credential(&CredentialInput::Pin {
                value: "4829".into()
            })
            .expect("pin verify"));
        assert!(vault
            .verify_credential(&CredentialInput::Pattern {
                grid: PatternGridSize::Grid3x3,
                nodes: vec![0, 1, 2, 5, 8],
            })
            .expect("pattern verify"));

        // Wrong password triggers brute-force guard after 3 failures
        for _ in 0..3 {
            assert!(!vault
                .verify_credential(&CredentialInput::Password {
                    value: "WrongPass".into()
                })
                .expect("wrong pw returns false"));
        }
        assert!(matches!(
            vault.verify_credential(&CredentialInput::Password {
                value: "MasterPassword#2026".into()
            }),
            Err(CoreError::LockedOut { .. })
        ));
    }

    #[test]
    fn recovery_key_single_use_and_password_reset_preserves_vault() {
        let (mut vault, mk, keys) = init_test_vault();

        // Add an encrypted locked app before resetting password
        let app = LockedApp {
            id: "app-notepad".into(),
            display_name: "Notepad".into(),
            kind: AppKind::Win32,
            exe_path: Some(r"C:\Windows\System32\notepad.exe".into()),
            exe_name: "notepad.exe".into(),
            package_family_name: None,
            aumid: None,
            group_id: None,
            enabled: true,
            custom_policy: None,
            icon_data_uri: None,
            sha256: None,
            pe_original_filename: None,
            stream_sensitive: false,
            created_at: Utc::now(),
        };
        vault.upsert_locked_app(&app).expect("upsert app");

        // Invalid new password must NOT consume recovery key
        assert!(vault
            .reset_credentials_with_recovery_key(
                &keys[0],
                "short",
                true,
                false,
                Argon2Params::fast_for_tests()
            )
            .is_err());

        // Reset with keys[0], clearing PIN but keeping Pattern
        vault
            .reset_credentials_with_recovery_key(
                &keys[0].to_lowercase(),
                "NewMasterPass#999",
                true,
                false,
                Argon2Params::fast_for_tests(),
            )
            .expect("recovery reset succeeds");

        // keys[0] cannot be reused
        assert!(matches!(
            vault.reset_credentials_with_recovery_key(
                &keys[0],
                "AnotherPass#123",
                false,
                false,
                Argon2Params::fast_for_tests()
            ),
            Err(CoreError::AuthFailed)
        ));

        // New password works, old password fails, PIN cleared, Pattern kept, MasterKey preserved
        assert!(vault
            .verify_credential(&CredentialInput::Password {
                value: "NewMasterPass#999".into()
            })
            .expect("new pw works"));
        assert!(!vault
            .verify_credential(&CredentialInput::Password {
                value: "MasterPassword#2026".into()
            })
            .expect("old pw fails"));
        assert!(matches!(
            vault.verify_credential(&CredentialInput::Pin {
                value: "4829".into()
            }),
            Err(CoreError::NotFound(_))
        ));
        assert!(vault
            .verify_credential(&CredentialInput::Pattern {
                grid: PatternGridSize::Grid3x3,
                nodes: vec![0, 1, 2, 5, 8],
            })
            .expect("pattern preserved"));

        // Existing encrypted locked app still decrypts with same MasterKey
        let loaded = vault
            .get_locked_app("app-notepad")
            .expect("read ok")
            .expect("app exists");
        assert_eq!(loaded.exe_name, "notepad.exe");
        assert_eq!(
            vault
                .stored_wrapped_master_key()
                .expect("meta")
                .expect("blob"),
            mk.as_bytes().to_vec()
        );
    }

    #[test]
    fn cannot_disable_password_or_last_primary_method() {
        let (mut vault, _mk, _keys) = init_test_vault();
        assert!(matches!(
            vault.disable_auth_method(AuthMethod::Password),
            Err(CoreError::CannotDisableLastAuthMethod)
        ));
        assert!(matches!(
            vault.disable_auth_method(AuthMethod::RecoveryKey),
            Err(CoreError::CannotDisableLastAuthMethod)
        ));
        // PIN and Pattern can be disabled because Password remains active
        vault
            .disable_auth_method(AuthMethod::Pin)
            .expect("disable pin");
        vault
            .disable_auth_method(AuthMethod::Pattern)
            .expect("disable pattern");
        let snap = vault.get_security_config().expect("snapshot");
        assert!(snap.password_configured);
        assert!(!snap.pin_configured);
        assert!(!snap.pattern_configured);
    }

    #[test]
    fn totp_and_windows_hello_and_crud_operations() {
        let (mut vault, _mk, _keys) = init_test_vault();

        // Enable TOTP
        let enroll = generate_totp_secret("admin@winlock").expect("totp secret");
        let cfg = TotpConfig {
            secret_base32: enroll.secret_base32.clone(),
            ..TotpConfig::default()
        };
        vault.enable_totp(&cfg).expect("enable totp");
        let now_unix = u64::try_from(Utc::now().timestamp().max(0)).unwrap_or(0);
        let code = compute_totp_code(&enroll.secret_base32, now_unix, 30, 6).expect("code");
        assert!(vault
            .verify_credential(&CredentialInput::Totp { code })
            .expect("totp verify"));

        // Enable Windows Hello
        vault
            .update_credential(
                &CredentialInput::WindowsHello {
                    ui_session_nonce: "nonce".into(),
                },
                Argon2Params::fast_for_tests(),
            )
            .expect("enable hello");
        assert!(vault
            .verify_credential(&CredentialInput::WindowsHello {
                ui_session_nonce: "active-session-nonce".into()
            })
            .expect("hello ok"));

        // Groups, Apps, Profiles CRUD
        let group = AppGroup {
            id: "grp-work".into(),
            name: "Work".into(),
            policy: LockPolicy::default(),
            enabled: true,
        };
        vault.upsert_group(&group).expect("upsert group");
        assert_eq!(vault.list_groups().expect("groups").len(), 1);

        let app = LockedApp {
            id: "app-calc".into(),
            display_name: "Calculator".into(),
            kind: AppKind::UwpMsix,
            exe_path: None,
            exe_name: "CalculatorApp.exe".into(),
            package_family_name: Some("Microsoft.WindowsCalculator_8wekyb3d8bbwe".into()),
            aumid: Some("Microsoft.WindowsCalculator_8wekyb3d8bbwe!App".into()),
            group_id: Some("grp-work".into()),
            enabled: true,
            custom_policy: None,
            icon_data_uri: None,
            sha256: None,
            pe_original_filename: None,
            stream_sensitive: false,
            created_at: Utc::now(),
        };
        vault.upsert_locked_app(&app).expect("upsert app");
        assert_eq!(
            vault
                .list_locked_apps_by_kind(AppKind::UwpMsix)
                .expect("uwp")
                .len(),
            1
        );

        let profile2 = Profile {
            id: "focus".into(),
            name: "Focus".into(),
            is_active: true,
            lock_all_groups: false,
            active_group_ids: vec!["grp-work".into()],
        };
        vault.upsert_profile(&profile2).expect("upsert profile");
        assert_eq!(
            vault
                .get_active_profile()
                .expect("active")
                .expect("some")
                .id,
            "focus"
        );
        vault.set_active_profile("default").expect("switch back");
        assert_eq!(
            vault
                .get_active_profile()
                .expect("active")
                .expect("some")
                .id,
            "default"
        );

        // Removing group clears group_id on member apps cleanly
        assert!(vault.remove_group("grp-work").expect("remove group"));
        let reloaded_app = vault
            .get_locked_app("app-calc")
            .expect("get")
            .expect("some");
        assert_eq!(reloaded_app.group_id, None);
    }

    #[test]
    fn vault_audit_chain_verification_and_tamper_detection() {
        let (mut vault, _mk, _keys) = init_test_vault();
        vault
            .append_audit(
                AuditEventKind::AppLocked,
                "notepad.exe",
                AuditOutcome::Info,
                serde_json::json!({"pid": 1234}),
            )
            .expect("append 1");
        vault
            .append_audit(
                AuditEventKind::AppUnlocked,
                "notepad.exe",
                AuditOutcome::Success,
                serde_json::json!({"method": "password"}),
            )
            .expect("append 2");

        let count = vault.verify_audit_chain().expect("chain valid");
        assert_eq!(count, 3);

        let (entries, total) = vault
            .query_audit_logs(&AuditQuery {
                limit: 10,
                offset: 0,
                event_kind: None,
                search: Some("notepad".into()),
            })
            .expect("query ok");
        assert_eq!(total, 2);
        assert_eq!(entries.len(), 2);

        // Tamper directly in SQLite -> verify_audit_chain must fail with AuditTampered
        vault
            .conn
            .execute(
                "UPDATE audit_logs SET target = 'evil.exe' WHERE seq = 2",
                [],
            )
            .expect("tamper sql");
        assert!(matches!(
            vault.verify_audit_chain(),
            Err(CoreError::AuditTampered { seq: 2, .. })
        ));
    }

    #[test]
    fn encrypted_backup_export_import_and_wrong_passphrase() {
        let (mut vault, _mk, _keys) = init_test_vault();
        let app = LockedApp {
            id: "app-1".into(),
            display_name: "TestApp".into(),
            kind: AppKind::Win32,
            exe_path: Some(r"C:\Apps\test.exe".into()),
            exe_name: "test.exe".into(),
            package_family_name: None,
            aumid: None,
            group_id: None,
            enabled: true,
            custom_policy: None,
            icon_data_uri: None,
            sha256: None,
            pe_original_filename: None,
            stream_sensitive: false,
            created_at: Utc::now(),
        };
        vault.upsert_locked_app(&app).expect("upsert app");

        let backup = vault
            .export_encrypted_backup_with_params("BackupPass#123", Argon2Params::fast_for_tests())
            .expect("export ok");
        assert_eq!(&backup[0..5], b"WLBK1");

        // Wrong passphrase must fail with BackupInvalid
        assert!(matches!(
            vault.import_encrypted_backup(&backup, "WrongPass"),
            Err(CoreError::BackupInvalid)
        ));

        // Remove app, then restore from backup
        assert!(vault.remove_locked_app("app-1").expect("removed"));
        assert!(vault.list_locked_apps().expect("list").is_empty());

        vault
            .import_encrypted_backup(&backup, "BackupPass#123")
            .expect("import ok");
        let restored = vault.list_locked_apps().expect("list restored");
        assert_eq!(restored.len(), 1);
        assert_eq!(restored[0].id, "app-1");
    }

    #[test]
    fn dpapi_scope_mismatch_is_rejected_on_unlock() {
        let mut vault = Vault::open_in_memory().expect("open");
        let mk = MasterKey::generate();
        vault
            .initialize(InitializeParams {
                master_password: "MasterPassword#2026",
                pin: None,
                pattern: None,
                language: "en",
                theme: "dark",
                dpapi_scope: DpapiScope::LocalMachine,
                master_key: mk.clone(),
                wrapped_master_key: mk.as_bytes().to_vec(),
                argon2_params: Argon2Params::fast_for_tests(),
            })
            .expect("init");

        assert!(matches!(
            vault.unlock_with_master_key(mk, DpapiScope::CurrentUser),
            Err(CoreError::DpapiScopeMismatch { .. })
        ));
    }

    #[test]
    fn brute_force_state_persists_across_vault_reopen() {
        let dir = std::env::temp_dir().join(format!("winlock-bf-{}", uuid::Uuid::new_v4()));
        let db_path = dir.join("vault.db");
        let mk = MasterKey::generate();

        {
            let mut vault = Vault::open_or_create(&db_path).expect("create vault");
            vault
                .initialize(InitializeParams {
                    master_password: "MasterPassword#2026",
                    pin: None,
                    pattern: None,
                    language: "en",
                    theme: "dark",
                    dpapi_scope: DpapiScope::CurrentUser,
                    master_key: mk.clone(),
                    wrapped_master_key: mk.as_bytes().to_vec(),
                    argon2_params: Argon2Params::fast_for_tests(),
                })
                .expect("init");

            for _ in 0..3 {
                assert!(!vault
                    .verify_credential(&CredentialInput::Password {
                        value: "WrongPassword".into(),
                    })
                    .expect("wrong pw returns false"));
            }
            assert_eq!(vault.brute_force().consecutive_failures(), 3);
            assert!(vault.brute_force().remaining_lockout_secs(Utc::now()) > 0);
        }

        // Reopen on disk (simulating service restart) -> lockout must still be active
        {
            let mut reopened = Vault::open_or_create(&db_path).expect("reopen vault");
            reopened
                .unlock_with_master_key(mk, DpapiScope::CurrentUser)
                .expect("unlock");
            assert_eq!(reopened.brute_force().consecutive_failures(), 3);
            assert!(matches!(
                reopened.verify_credential(&CredentialInput::Password {
                    value: "MasterPassword#2026".into(),
                }),
                Err(CoreError::LockedOut { .. })
            ));
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn primary_plus_totp_does_not_reset_brute_force_until_both_succeed() {
        let (mut vault, _mk, _keys) = init_test_vault();
        let enroll = generate_totp_secret("admin@winlock").expect("totp");
        let cfg = TotpConfig {
            secret_base32: enroll.secret_base32.clone(),
            ..TotpConfig::default()
        };
        vault.enable_totp(&cfg).expect("enable totp");

        // Accumulate 2 failures first
        assert!(!vault
            .verify_credential(&CredentialInput::Password {
                value: "Wrong1".into(),
            })
            .expect("fail 1"));
        assert!(!vault
            .verify_credential(&CredentialInput::Password {
                value: "Wrong2".into(),
            })
            .expect("fail 2"));
        assert_eq!(vault.brute_force().consecutive_failures(), 2);

        // Two-step flow: primary matches without totp_code -> NeedsTotp, counter MUST stay at 2
        let step1 = vault
            .verify_primary_and_totp(
                &CredentialInput::Password {
                    value: "MasterPassword#2026".into(),
                },
                None,
                true,
            )
            .expect("step 1 ok");
        assert_eq!(step1, PrimaryTotpStatus::NeedsTotp);
        assert_eq!(vault.brute_force().consecutive_failures(), 2);

        // Single-step flow: primary matches + wrong TOTP -> Failed, counter increments to 3 & locks out
        let bad_step = vault
            .verify_primary_and_totp(
                &CredentialInput::Password {
                    value: "MasterPassword#2026".into(),
                },
                Some("000000"),
                true,
            )
            .expect("bad totp returns Failed");
        assert_eq!(bad_step, PrimaryTotpStatus::Failed);
        assert_eq!(vault.brute_force().consecutive_failures(), 3);
        assert!(matches!(
            vault.verify_primary_and_totp(
                &CredentialInput::Password {
                    value: "MasterPassword#2026".into(),
                },
                Some("000000"),
                true,
            ),
            Err(CoreError::LockedOut { .. })
        ));

        // Fresh vault: valid primary + valid TOTP resets failures back to 0
        let (mut vault2, _mk2, _keys2) = init_test_vault();
        let enroll2 = generate_totp_secret("admin2@winlock").expect("totp2");
        vault2
            .enable_totp(&TotpConfig {
                secret_base32: enroll2.secret_base32.clone(),
                ..TotpConfig::default()
            })
            .expect("enable totp2");
        assert!(!vault2
            .verify_credential(&CredentialInput::Password {
                value: "Wrong1".into(),
            })
            .expect("fail 1"));
        assert_eq!(vault2.brute_force().consecutive_failures(), 1);
        let now_unix = u64::try_from(Utc::now().timestamp().max(0)).unwrap_or(0);
        let valid_code = compute_totp_code(&enroll2.secret_base32, now_unix, 30, 6).expect("code");
        let ok = vault2
            .verify_primary_and_totp(
                &CredentialInput::Password {
                    value: "MasterPassword#2026".into(),
                },
                Some(&valid_code),
                true,
            )
            .expect("both valid");
        assert_eq!(ok, PrimaryTotpStatus::Verified);
        assert_eq!(vault2.brute_force().consecutive_failures(), 0);
    }

    #[test]
    fn audit_truncation_and_tail_deletion_detected_via_sealed_chain_head() {
        // Test 1: tail deletion (DELETE FROM audit_logs WHERE seq > 1)
        let (mut vault1, _mk1, _keys1) = init_test_vault();
        vault1
            .append_audit(
                AuditEventKind::AppLocked,
                "notepad.exe",
                AuditOutcome::Info,
                serde_json::json!({"pid": 100}),
            )
            .expect("append 2");
        vault1
            .append_audit(
                AuditEventKind::AppUnlocked,
                "notepad.exe",
                AuditOutcome::Success,
                serde_json::json!({"pid": 100}),
            )
            .expect("append 3");
        assert_eq!(vault1.verify_audit_chain().expect("valid"), 3);

        vault1
            .conn
            .execute("DELETE FROM audit_logs WHERE seq > 1", [])
            .expect("delete tail");
        assert!(matches!(
            vault1.verify_audit_chain(),
            Err(CoreError::AuditTampered { seq: 3, .. })
        ));
        // Even appending a new entry must detect the broken tail anchor rather than healing it
        assert!(matches!(
            vault1.append_audit(
                AuditEventKind::ServiceStarted,
                "service",
                AuditOutcome::Info,
                serde_json::json!({}),
            ),
            Err(CoreError::AuditTampered { .. })
        ));

        // Test 2: full truncation (DELETE FROM audit_logs)
        let (vault2, _mk2, _keys2) = init_test_vault();
        vault2
            .conn
            .execute("DELETE FROM audit_logs", [])
            .expect("truncate all");
        assert!(matches!(
            vault2.verify_audit_chain(),
            Err(CoreError::AuditTampered { seq: 1, .. })
        ));

        // Test 3: deleting audit_chain_head from vault_meta
        let (vault3, _mk3, _keys3) = init_test_vault();
        vault3
            .conn
            .execute("DELETE FROM vault_meta WHERE key = 'audit_chain_head'", [])
            .expect("delete head anchor");
        assert!(matches!(
            vault3.verify_audit_chain(),
            Err(CoreError::AuditTampered { seq: 1, .. })
        ));
    }
}
