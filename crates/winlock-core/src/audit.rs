//! Tamper-evident SHA-256 hash-chained audit log with AES-256-GCM encrypted details.

use std::collections::BTreeMap;

use chrono::{DateTime, SecondsFormat, Utc};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::crypto::{aad_for, open, seal, MasterKey};
use crate::error::{CoreError, CoreResult};

/// Genesis hash anchor for the first entry (`seq = 1`) in the audit chain.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// `vault_meta` key storing the AES-256-GCM sealed [`AuditChainHead`] anchor.
pub const META_KEY_AUDIT_CHAIN_HEAD: &str = "audit_chain_head";

/// Sealed chain-head anchor stored in `vault_meta` to detect full or tail `audit_logs` deletion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditChainHead {
    pub last_seq: i64,
    pub last_entry_hash: String,
}

/// Security-relevant audit event categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditEventKind {
    VaultInitialized,
    AppLocked,
    AppUnlocked,
    UnlockFailed,
    LockCanceled,
    ProcessTerminated,
    ProtectionPaused,
    ProtectionResumed,
    BruteForceLockout,
    AuthMethodUpdated,
    RecoveryKeyUsed,
    PolicyUpdated,
    BackupExported,
    BackupRestored,
    ServiceStarted,
    ServiceStopped,
}

impl AuditEventKind {
    /// Canonical string identifier stored in SQLite and hash preimage.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VaultInitialized => "vault_initialized",
            Self::AppLocked => "app_locked",
            Self::AppUnlocked => "app_unlocked",
            Self::UnlockFailed => "unlock_failed",
            Self::LockCanceled => "lock_canceled",
            Self::ProcessTerminated => "process_terminated",
            Self::ProtectionPaused => "protection_paused",
            Self::ProtectionResumed => "protection_resumed",
            Self::BruteForceLockout => "brute_force_lockout",
            Self::AuthMethodUpdated => "auth_method_updated",
            Self::RecoveryKeyUsed => "recovery_key_used",
            Self::PolicyUpdated => "policy_updated",
            Self::BackupExported => "backup_exported",
            Self::BackupRestored => "backup_restored",
            Self::ServiceStarted => "service_started",
            Self::ServiceStopped => "service_stopped",
        }
    }

    /// Parse from canonical SQLite string identifier.
    pub fn from_db_str(s: &str) -> CoreResult<Self> {
        match s {
            "vault_initialized" => Ok(Self::VaultInitialized),
            "app_locked" => Ok(Self::AppLocked),
            "app_unlocked" => Ok(Self::AppUnlocked),
            "unlock_failed" => Ok(Self::UnlockFailed),
            "lock_canceled" => Ok(Self::LockCanceled),
            "process_terminated" => Ok(Self::ProcessTerminated),
            "protection_paused" => Ok(Self::ProtectionPaused),
            "protection_resumed" => Ok(Self::ProtectionResumed),
            "brute_force_lockout" => Ok(Self::BruteForceLockout),
            "auth_method_updated" => Ok(Self::AuthMethodUpdated),
            "recovery_key_used" => Ok(Self::RecoveryKeyUsed),
            "policy_updated" => Ok(Self::PolicyUpdated),
            "backup_exported" => Ok(Self::BackupExported),
            "backup_restored" => Ok(Self::BackupRestored),
            "service_started" => Ok(Self::ServiceStarted),
            "service_stopped" => Ok(Self::ServiceStopped),
            other => Err(CoreError::InvalidFormat(format!(
                "unknown audit event kind: {other}"
            ))),
        }
    }
}

/// Outcome classification of an audited action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Success,
    Failure,
    Denied,
    Info,
}

impl AuditOutcome {
    /// Canonical string identifier stored in SQLite and hash preimage.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failure => "failure",
            Self::Denied => "denied",
            Self::Info => "info",
        }
    }

    /// Parse from canonical SQLite string identifier.
    pub fn from_db_str(s: &str) -> CoreResult<Self> {
        match s {
            "success" => Ok(Self::Success),
            "failure" => Ok(Self::Failure),
            "denied" => Ok(Self::Denied),
            "info" => Ok(Self::Info),
            other => Err(CoreError::InvalidFormat(format!(
                "unknown audit outcome: {other}"
            ))),
        }
    }
}

/// Decrypted audit log record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: i64,
    pub timestamp: DateTime<Utc>,
    pub prev_hash: String,
    pub event_kind: AuditEventKind,
    pub target: String,
    pub outcome: AuditOutcome,
    pub details: serde_json::Value,
    pub entry_hash: String,
}

/// Pagination and filter options for querying audit entries.
#[derive(Debug, Clone, Default)]
pub struct AuditQuery {
    pub limit: usize,
    pub offset: usize,
    pub event_kind: Option<AuditEventKind>,
    pub search: Option<String>,
}

/// Format a UTC timestamp deterministically for hash computation and storage.
#[must_use]
pub fn format_timestamp_canonical(ts: &DateTime<Utc>) -> String {
    ts.to_rfc3339_opts(SecondsFormat::Nanos, true)
}

/// Produce a deterministic canonical JSON string (recursively sorted object keys).
#[must_use]
pub fn canonicalize_json(value: &serde_json::Value) -> String {
    fn normalize(v: &serde_json::Value) -> serde_json::Value {
        match v {
            serde_json::Value::Array(items) => {
                serde_json::Value::Array(items.iter().map(normalize).collect())
            }
            serde_json::Value::Object(map) => {
                let sorted: BTreeMap<&String, serde_json::Value> =
                    map.iter().map(|(k, val)| (k, normalize(val))).collect();
                let mut out = serde_json::Map::new();
                for (k, val) in sorted {
                    out.insert(k.clone(), val);
                }
                serde_json::Value::Object(out)
            }
            other => other.clone(),
        }
    }

    let normalized = normalize(value);
    serde_json::to_string(&normalized).unwrap_or_else(|_| "null".to_string())
}

fn feed_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    hasher.update(len.to_le_bytes());
    hasher.update(bytes);
}

/// Compute the SHA-256 hex digest of an audit log entry using unambiguous length-prefixed framing.
#[must_use]
pub fn compute_entry_hash(
    seq: i64,
    timestamp: &DateTime<Utc>,
    prev_hash: &str,
    event_kind: AuditEventKind,
    target: &str,
    outcome: AuditOutcome,
    details_canonical_json: &str,
) -> String {
    let mut hasher = Sha256::new();
    feed_len_prefixed(&mut hasher, b"winlock:audit:v1");
    feed_len_prefixed(&mut hasher, &seq.to_le_bytes());
    let ts_str = format_timestamp_canonical(timestamp);
    feed_len_prefixed(&mut hasher, ts_str.as_bytes());
    feed_len_prefixed(&mut hasher, prev_hash.as_bytes());
    feed_len_prefixed(&mut hasher, event_kind.as_str().as_bytes());
    feed_len_prefixed(&mut hasher, target.as_bytes());
    feed_len_prefixed(&mut hasher, outcome.as_str().as_bytes());
    feed_len_prefixed(&mut hasher, details_canonical_json.as_bytes());

    let digest = hasher.finalize();
    hex::encode(digest)
}

/// Verify the cryptographic integrity of an ascending (`seq = 1, 2, ...`) audit log chain.
pub fn verify_chain(entries: &[AuditEntry]) -> CoreResult<()> {
    if entries.is_empty() {
        return Ok(());
    }

    for (idx, entry) in entries.iter().enumerate() {
        if idx == 0 {
            if entry.seq != 1 {
                return Err(CoreError::AuditTampered {
                    seq: entry.seq,
                    reason: format!("expected first audit entry seq 1, found {}", entry.seq),
                });
            }
            if entry.prev_hash != GENESIS_HASH {
                return Err(CoreError::AuditTampered {
                    seq: entry.seq,
                    reason: "first audit entry prev_hash does not match GENESIS_HASH".into(),
                });
            }
        } else {
            let prev = &entries[idx - 1];
            if entry.seq != prev.seq + 1 {
                return Err(CoreError::AuditTampered {
                    seq: entry.seq,
                    reason: format!(
                        "sequence discontinuity: expected {}, found {}",
                        prev.seq + 1,
                        entry.seq
                    ),
                });
            }
            if entry.prev_hash != prev.entry_hash {
                return Err(CoreError::AuditTampered {
                    seq: entry.seq,
                    reason: "prev_hash does not match preceding entry_hash".into(),
                });
            }
        }

        let details_canonical = canonicalize_json(&entry.details);
        let expected_hash = compute_entry_hash(
            entry.seq,
            &entry.timestamp,
            &entry.prev_hash,
            entry.event_kind,
            &entry.target,
            entry.outcome,
            &details_canonical,
        );
        if entry.entry_hash != expected_hash {
            return Err(CoreError::AuditTampered {
                seq: entry.seq,
                reason: "entry_hash mismatch (record content tampered)".into(),
            });
        }
    }

    Ok(())
}

/// Append a new encrypted, hash-chained audit entry inside an active SQLite transaction
/// and update the sealed `audit_chain_head` anchor in `vault_meta`.
pub(crate) fn append_entry_in_tx(
    tx: &Transaction<'_>,
    master_key: &MasterKey,
    event_kind: AuditEventKind,
    target: &str,
    outcome: AuditOutcome,
    details: serde_json::Value,
) -> CoreResult<AuditEntry> {
    let last: Option<(i64, String)> = tx
        .query_row(
            "SELECT seq, entry_hash FROM audit_logs ORDER BY seq DESC LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;

    // If a sealed chain-head anchor already exists, ensure the current tail matches it
    // before appending so offline truncation/tail-deletion cannot be silently healed.
    let existing_head_blob: Option<Vec<u8>> = tx
        .query_row(
            "SELECT value FROM vault_meta WHERE key = ?1",
            params![META_KEY_AUDIT_CHAIN_HEAD],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(blob) = existing_head_blob {
        let head = decrypt_chain_head(master_key, &blob, 1)?;
        match (&last, head.last_seq) {
            (None, 0) => {}
            (None, seq) => {
                return Err(CoreError::AuditTampered {
                    seq,
                    reason: "audit_logs truncated relative to sealed audit_chain_head".into(),
                });
            }
            (Some((seq, hash)), expected_seq) => {
                if *seq != expected_seq || *hash != head.last_entry_hash {
                    return Err(CoreError::AuditTampered {
                        seq: expected_seq,
                        reason: "audit_logs tail does not match sealed audit_chain_head".into(),
                    });
                }
            }
        }
    }

    let (next_seq, prev_hash) = match last {
        Some((seq, hash)) => (seq + 1, hash),
        None => (1_i64, GENESIS_HASH.to_string()),
    };

    let timestamp = Utc::now();
    let ts_str = format_timestamp_canonical(&timestamp);
    let details_canonical = canonicalize_json(&details);
    let aad = aad_for("audit_logs", &next_seq.to_string());
    let details_enc = seal(master_key, details_canonical.as_bytes(), &aad)?;
    let entry_hash = compute_entry_hash(
        next_seq,
        &timestamp,
        &prev_hash,
        event_kind,
        target,
        outcome,
        &details_canonical,
    );

    tx.execute(
        "INSERT INTO audit_logs (seq, timestamp, prev_hash, event_kind, target, outcome, details_enc, entry_hash)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            next_seq,
            ts_str,
            prev_hash,
            event_kind.as_str(),
            target,
            outcome.as_str(),
            details_enc,
            entry_hash,
        ],
    )?;

    let head = AuditChainHead {
        last_seq: next_seq,
        last_entry_hash: entry_hash.clone(),
    };
    let head_bytes = serde_json::to_vec(&head)?;
    let head_enc = seal(
        master_key,
        &head_bytes,
        &aad_for("vault_meta", META_KEY_AUDIT_CHAIN_HEAD),
    )?;
    tx.execute(
        "INSERT OR REPLACE INTO vault_meta (key, value) VALUES (?1, ?2)",
        params![META_KEY_AUDIT_CHAIN_HEAD, head_enc],
    )?;

    Ok(AuditEntry {
        seq: next_seq,
        timestamp,
        prev_hash,
        event_kind,
        target: target.to_string(),
        outcome,
        details,
        entry_hash,
    })
}

fn decrypt_chain_head(
    master_key: &MasterKey,
    blob: &[u8],
    fallback_seq: i64,
) -> CoreResult<AuditChainHead> {
    let aad = aad_for("vault_meta", META_KEY_AUDIT_CHAIN_HEAD);
    let pt = open(master_key, blob, &aad).map_err(|_| CoreError::AuditTampered {
        seq: fallback_seq,
        reason: "audit_chain_head failed AEAD verification".into(),
    })?;
    serde_json::from_slice(&pt).map_err(|e| CoreError::AuditTampered {
        seq: fallback_seq,
        reason: format!("corrupt audit_chain_head JSON: {e}"),
    })
}

/// Verify that the final entry of `entries` matches the sealed `audit_chain_head` anchor in `vault_meta`.
pub(crate) fn verify_sealed_chain_head(
    conn: &Connection,
    master_key: &MasterKey,
    entries: &[AuditEntry],
) -> CoreResult<()> {
    let head_blob: Option<Vec<u8>> = conn
        .query_row(
            "SELECT value FROM vault_meta WHERE key = ?1",
            params![META_KEY_AUDIT_CHAIN_HEAD],
            |row| row.get(0),
        )
        .optional()?;

    match (entries.last(), head_blob) {
        (None, None) => Ok(()),
        (None, Some(blob)) => {
            let head = decrypt_chain_head(master_key, &blob, 1)?;
            if head.last_seq != 0 {
                return Err(CoreError::AuditTampered {
                    seq: head.last_seq,
                    reason: "audit_logs is empty but sealed audit_chain_head expects entries"
                        .into(),
                });
            }
            Ok(())
        }
        (Some(last), None) => Err(CoreError::AuditTampered {
            seq: last.seq,
            reason: "missing sealed audit_chain_head anchor in vault_meta".into(),
        }),
        (Some(last), Some(blob)) => {
            let head = decrypt_chain_head(master_key, &blob, last.seq)?;
            if head.last_seq != last.seq || head.last_entry_hash != last.entry_hash {
                return Err(CoreError::AuditTampered {
                    seq: head.last_seq,
                    reason: format!(
                        "audit_chain_head mismatch: anchor expects seq {} hash {}, found seq {} hash {}",
                        head.last_seq, head.last_entry_hash, last.seq, last.entry_hash
                    ),
                });
            }
            Ok(())
        }
    }
}

fn decode_row(master_key: &MasterKey, row: &rusqlite::Row<'_>) -> CoreResult<AuditEntry> {
    let seq: i64 = row.get(0)?;
    let ts_str: String = row.get(1)?;
    let prev_hash: String = row.get(2)?;
    let event_kind_str: String = row.get(3)?;
    let target: String = row.get(4)?;
    let outcome_str: String = row.get(5)?;
    let details_enc: Vec<u8> = row.get(6)?;
    let entry_hash: String = row.get(7)?;

    let timestamp = DateTime::parse_from_rfc3339(&ts_str)
        .map_err(|e| CoreError::AuditTampered {
            seq,
            reason: format!("invalid timestamp '{ts_str}': {e}"),
        })?
        .with_timezone(&Utc);
    let event_kind =
        AuditEventKind::from_db_str(&event_kind_str).map_err(|e| CoreError::AuditTampered {
            seq,
            reason: e.to_string(),
        })?;
    let outcome =
        AuditOutcome::from_db_str(&outcome_str).map_err(|e| CoreError::AuditTampered {
            seq,
            reason: e.to_string(),
        })?;
    let aad = aad_for("audit_logs", &seq.to_string());
    let details_bytes =
        open(master_key, &details_enc, &aad).map_err(|_| CoreError::AuditTampered {
            seq,
            reason: "encrypted audit details failed AEAD verification".into(),
        })?;
    let details: serde_json::Value =
        serde_json::from_slice(&details_bytes).map_err(|e| CoreError::AuditTampered {
            seq,
            reason: format!("corrupt audit details JSON: {e}"),
        })?;

    Ok(AuditEntry {
        seq,
        timestamp,
        prev_hash,
        event_kind,
        target,
        outcome,
        details,
        entry_hash,
    })
}

/// Load and decrypt all audit entries in ascending `seq` order for chain verification.
pub(crate) fn load_all_entries(
    conn: &Connection,
    master_key: &MasterKey,
) -> CoreResult<Vec<AuditEntry>> {
    let mut stmt = conn.prepare(
        "SELECT seq, timestamp, prev_hash, event_kind, target, outcome, details_enc, entry_hash
         FROM audit_logs
         ORDER BY seq ASC",
    )?;
    let mut rows = stmt.query([])?;
    let mut entries = Vec::new();
    while let Some(row) = rows.next()? {
        entries.push(decode_row(master_key, row)?);
    }
    Ok(entries)
}

/// Query audit entries newest-first with optional `event_kind`, substring `search`, and pagination.
pub(crate) fn query_entries(
    conn: &Connection,
    master_key: &MasterKey,
    query: &AuditQuery,
) -> CoreResult<(Vec<AuditEntry>, usize)> {
    let mut all_matching = Vec::new();

    if let Some(kind) = query.event_kind {
        let mut stmt = conn.prepare(
            "SELECT seq, timestamp, prev_hash, event_kind, target, outcome, details_enc, entry_hash
             FROM audit_logs
             WHERE event_kind = ?1
             ORDER BY seq DESC",
        )?;
        let mut rows = stmt.query(params![kind.as_str()])?;
        while let Some(row) = rows.next()? {
            all_matching.push(decode_row(master_key, row)?);
        }
    } else {
        let mut stmt = conn.prepare(
            "SELECT seq, timestamp, prev_hash, event_kind, target, outcome, details_enc, entry_hash
             FROM audit_logs
             ORDER BY seq DESC",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            all_matching.push(decode_row(master_key, row)?);
        }
    }

    if let Some(search) = query
        .search
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let needle = search.to_lowercase();
        all_matching.retain(|entry| {
            entry.target.to_lowercase().contains(&needle)
                || entry.event_kind.as_str().contains(&needle)
                || entry.outcome.as_str().contains(&needle)
                || canonicalize_json(&entry.details)
                    .to_lowercase()
                    .contains(&needle)
        });
    }

    let total = all_matching.len();
    let limit = if query.limit == 0 { 100 } else { query.limit };
    let page = all_matching
        .into_iter()
        .skip(query.offset)
        .take(limit)
        .collect();
    Ok((page, total))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn make_entry(
        seq: i64,
        prev_hash: &str,
        kind: AuditEventKind,
        target: &str,
        outcome: AuditOutcome,
        details: serde_json::Value,
    ) -> AuditEntry {
        let timestamp = Utc::now();
        let canonical = canonicalize_json(&details);
        let entry_hash = compute_entry_hash(
            seq, &timestamp, prev_hash, kind, target, outcome, &canonical,
        );
        AuditEntry {
            seq,
            timestamp,
            prev_hash: prev_hash.to_string(),
            event_kind: kind,
            target: target.to_string(),
            outcome,
            details,
            entry_hash,
        }
    }

    #[test]
    fn hash_chain_verifies_and_detects_tampering() {
        let e1 = make_entry(
            1,
            GENESIS_HASH,
            AuditEventKind::VaultInitialized,
            "vault",
            AuditOutcome::Success,
            json!({"b": 2, "a": 1}),
        );
        let e2 = make_entry(
            2,
            &e1.entry_hash,
            AuditEventKind::AppLocked,
            "notepad.exe",
            AuditOutcome::Info,
            json!({"pid": 4242}),
        );
        let e3 = make_entry(
            3,
            &e2.entry_hash,
            AuditEventKind::AppUnlocked,
            "notepad.exe",
            AuditOutcome::Success,
            json!({"method": "pin"}),
        );

        let chain = vec![e1.clone(), e2.clone(), e3.clone()];
        assert!(verify_chain(&chain).is_ok());

        // Tamper payload in entry 2
        let mut tampered_target = chain.clone();
        tampered_target[1].target = "calc.exe".into();
        assert!(matches!(
            verify_chain(&tampered_target),
            Err(CoreError::AuditTampered { seq: 2, .. })
        ));

        // Tamper middle entry deletion (gap 1 -> 3)
        let deleted_mid = vec![e1, e3];
        assert!(matches!(
            verify_chain(&deleted_mid),
            Err(CoreError::AuditTampered { seq: 3, .. })
        ));

        // Tamper head deletion (starts at seq 2)
        let deleted_head = vec![e2];
        assert!(matches!(
            verify_chain(&deleted_head),
            Err(CoreError::AuditTampered { seq: 2, .. })
        ));
    }
}
