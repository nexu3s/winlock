//! Cryptographic primitives for WinLock: Master DEK, AES-256-GCM record sealing,
//! Argon2id credential hashing & KDF, and one-time Recovery Key generation.

use std::fmt;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use argon2::password_hash::rand_core::OsRng as ArgonOsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::rngs::OsRng;
use rand::{Rng, RngCore};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{CoreError, CoreResult};

/// Record envelope format version byte for AES-256-GCM sealed blobs.
pub const RECORD_VERSION: u8 = 0x01;
/// Length of the 96-bit AES-GCM nonce.
pub const NONCE_LEN: usize = 12;
/// Length of the 128-bit AES-GCM authentication tag.
pub const TAG_LEN: usize = 16;
/// Minimum valid length of a sealed record (`1 + 12 + 16 = 29` bytes).
pub const MIN_SEALED_BLOB_LEN: usize = 1 + NONCE_LEN + TAG_LEN;

/// Unambiguous 32-character Base32 alphabet for Recovery Keys (excludes 0, 1, I, O).
const RECOVERY_ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/// 256-bit Master Data Encryption Key (DEK) wrapped on disk via Windows DPAPI.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterKey([u8; 32]);

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("MasterKey").field(&"[REDACTED]").finish()
    }
}

impl MasterKey {
    /// Generate a fresh 256-bit master key using the OS CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    /// Construct a `MasterKey` from an exact 32-byte slice.
    pub fn from_bytes(bytes: &[u8]) -> CoreResult<Self> {
        if bytes.len() != 32 {
            return Err(CoreError::Crypto(format!(
                "invalid master key length: expected 32 bytes, got {}",
                bytes.len()
            )));
        }
        let mut buf = [0u8; 32];
        buf.copy_from_slice(bytes);
        Ok(Self(buf))
    }

    /// Borrow the raw 32-byte key material.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Construct the canonical SQLite row AAD: `"winlock:v1:{table}:{record_id}"`.
#[must_use]
pub fn aad_for(table: &str, record_id: &str) -> Vec<u8> {
    format!("winlock:v1:{table}:{record_id}").into_bytes()
}

/// Seal `plaintext` with AES-256-GCM and `aad`.
///
/// Wire format: `[0x01][12-byte CSPRNG nonce][ciphertext + 16-byte GCM tag]`.
pub fn seal(key: &MasterKey, plaintext: &[u8], aad: &[u8]) -> CoreResult<Vec<u8>> {
    let cipher_key = Key::<Aes256Gcm>::from_slice(key.as_bytes());
    let cipher = Aes256Gcm::new(cipher_key);

    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CoreError::Crypto("AES-256-GCM encryption failed".into()))?;

    let mut out = Vec::with_capacity(1 + NONCE_LEN + ciphertext.len());
    out.push(RECORD_VERSION);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypt and authenticate a sealed AES-256-GCM record blob with `aad`.
pub fn open(key: &MasterKey, blob: &[u8], aad: &[u8]) -> CoreResult<Zeroizing<Vec<u8>>> {
    if blob.len() < MIN_SEALED_BLOB_LEN {
        return Err(CoreError::Crypto(format!(
            "sealed blob too short: {} bytes (minimum {})",
            blob.len(),
            MIN_SEALED_BLOB_LEN
        )));
    }
    if blob[0] != RECORD_VERSION {
        return Err(CoreError::Crypto(format!(
            "unsupported sealed record version: 0x{:02x}",
            blob[0]
        )));
    }

    let nonce = Nonce::from_slice(&blob[1..1 + NONCE_LEN]);
    let ciphertext = &blob[1 + NONCE_LEN..];

    let cipher_key = Key::<Aes256Gcm>::from_slice(key.as_bytes());
    let cipher = Aes256Gcm::new(cipher_key);

    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CoreError::Crypto("AES-256-GCM authentication or decryption failed".into()))?;

    Ok(Zeroizing::new(plaintext))
}

/// Argon2id cost parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Params {
    /// Memory cost in KiB (production default: 65,536 KiB = 64 MiB).
    pub m_cost: u32,
    /// Time cost / iterations (production default: 3).
    pub t_cost: u32,
    /// Parallelism / lanes (production default: 4).
    pub p_cost: u32,
}

impl Default for Argon2Params {
    fn default() -> Self {
        Self {
            m_cost: 65_536,
            t_cost: 3,
            p_cost: 4,
        }
    }
}

impl Argon2Params {
    /// Fast low-memory parameters strictly for unit and integration tests.
    #[must_use]
    pub const fn fast_for_tests() -> Self {
        Self {
            m_cost: 1024,
            t_cost: 1,
            p_cost: 1,
        }
    }

    fn build_argon2(&self) -> CoreResult<Argon2<'static>> {
        let params = Params::new(self.m_cost, self.t_cost, self.p_cost, Some(32))
            .map_err(|e| CoreError::Crypto(format!("invalid Argon2id params: {e}")))?;
        Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
    }
}

/// Hash a secret using Argon2id with a fresh 16-byte CSPRNG salt, returning a PHC string.
pub fn hash_secret(secret: &[u8], params: Argon2Params) -> CoreResult<String> {
    let argon2 = params.build_argon2()?;
    let salt = SaltString::generate(&mut ArgonOsRng);
    let hash = argon2
        .hash_password(secret, &salt)
        .map_err(|e| CoreError::Crypto(format!("Argon2id hashing failed: {e}")))?;
    Ok(hash.to_string())
}

/// Verify a secret against an Argon2id PHC string in constant time.
pub fn verify_secret(secret: &[u8], phc_hash: &str) -> CoreResult<bool> {
    let parsed = PasswordHash::new(phc_hash)
        .map_err(|e| CoreError::Crypto(format!("invalid PHC hash string: {e}")))?;
    if parsed.algorithm.as_str() != "argon2id" {
        return Err(CoreError::Crypto(format!(
            "unsupported hash algorithm: {}",
            parsed.algorithm
        )));
    }
    match Argon2::default().verify_password(secret, &parsed) {
        Ok(()) => Ok(true),
        Err(argon2::password_hash::Error::Password) => Ok(false),
        Err(e) => Err(CoreError::Crypto(format!(
            "Argon2id verification failed: {e}"
        ))),
    }
}

/// Derive a 256-bit key-encryption key (KEK) from a passphrase and 16-byte salt using Argon2id.
pub fn derive_kek(
    passphrase: &str,
    salt: &[u8; 16],
    params: Argon2Params,
) -> CoreResult<MasterKey> {
    let argon2 = params.build_argon2()?;
    let mut key_bytes = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, key_bytes.as_mut())
        .map_err(|e| CoreError::Crypto(format!("Argon2id KDF failed: {e}")))?;
    MasterKey::from_bytes(key_bytes.as_ref())
}

/// Generate `count` formatted recovery keys (`XXXX-XXXX-XXXX-XXXX`) using the unambiguous Base32 alphabet.
#[must_use]
pub fn generate_recovery_keys(count: usize) -> Vec<String> {
    let mut keys = Vec::with_capacity(count);
    for _ in 0..count {
        let mut raw = String::with_capacity(19);
        for i in 0..16 {
            if i > 0 && i % 4 == 0 {
                raw.push('-');
            }
            let idx = OsRng.gen_range(0..RECOVERY_ALPHABET.len());
            raw.push(RECOVERY_ALPHABET[idx] as char);
        }
        keys.push(raw);
    }
    keys
}

/// Normalize a user-entered recovery key (strip whitespace/hyphens and uppercase ASCII).
#[must_use]
pub fn normalize_recovery_key(input: &str) -> String {
    input
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// Constant-time byte slice equality check.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn master_key_generation_and_redaction() {
        let key1 = MasterKey::generate();
        let key2 = MasterKey::generate();
        assert_ne!(key1.as_bytes(), key2.as_bytes());
        assert_eq!(format!("{key1:?}"), "MasterKey(\"[REDACTED]\")");
        assert!(MasterKey::from_bytes(&[0u8; 31]).is_err());
        let roundtrip = MasterKey::from_bytes(key1.as_bytes()).expect("32 bytes valid");
        assert_eq!(roundtrip.as_bytes(), key1.as_bytes());
    }

    #[test]
    fn aes_gcm_seal_open_tamper_and_aad_rejection() {
        let key = MasterKey::generate();
        let aad = aad_for("locked_apps", "app-1");
        let plaintext = b"super-secret-app-config";

        let blob = seal(&key, plaintext, &aad).expect("seal succeeds");
        assert_eq!(blob[0], RECORD_VERSION);
        assert!(blob.len() >= MIN_SEALED_BLOB_LEN);

        let opened = open(&key, &blob, &aad).expect("open succeeds");
        assert_eq!(opened.as_slice(), plaintext);

        // Wrong AAD (cross-row ciphertext transplant) must fail.
        let wrong_aad = aad_for("locked_apps", "app-2");
        assert!(open(&key, &blob, &wrong_aad).is_err());

        // Wrong key must fail.
        let wrong_key = MasterKey::generate();
        assert!(open(&wrong_key, &blob, &aad).is_err());

        // Bitflip tamper in ciphertext/tag must fail.
        let mut tampered = blob.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(open(&key, &tampered, &aad).is_err());

        // Wrong version byte must fail.
        let mut bad_ver = blob.clone();
        bad_ver[0] = 0x02;
        assert!(open(&key, &bad_ver, &aad).is_err());

        // Truncated blob must fail.
        assert!(open(&key, &blob[..MIN_SEALED_BLOB_LEN - 1], &aad).is_err());
    }

    #[test]
    fn argon2id_fast_and_default_hash_verify() {
        let fast_hash = hash_secret(b"CorrectHorseBattery", Argon2Params::fast_for_tests())
            .expect("fast hash succeeds");
        assert!(fast_hash.starts_with("$argon2id$v=19$m=1024,t=1,p=1$"));
        assert!(verify_secret(b"CorrectHorseBattery", &fast_hash).expect("verify ok"));
        assert!(!verify_secret(b"WrongPassword", &fast_hash).expect("verify mismatch"));

        let prod_hash = hash_secret(b"ProdSecret#2026", Argon2Params::default())
            .expect("default hash succeeds");
        assert!(prod_hash.starts_with("$argon2id$v=19$m=65536,t=3,p=4$"));
        assert!(verify_secret(b"ProdSecret#2026", &prod_hash).expect("verify prod ok"));
        assert!(!verify_secret(b"Nope", &prod_hash).expect("verify prod mismatch"));
    }

    #[test]
    fn recovery_keys_format_and_normalization() {
        let keys = generate_recovery_keys(8);
        assert_eq!(keys.len(), 8);
        for k in &keys {
            assert_eq!(k.len(), 19);
            let parts: Vec<&str> = k.split('-').collect();
            assert_eq!(parts.len(), 4);
            for p in parts {
                assert_eq!(p.len(), 4);
                assert!(p.bytes().all(|b| RECOVERY_ALPHABET.contains(&b)));
            }
            let normalized = normalize_recovery_key(&k.to_lowercase().replace('-', " "));
            assert_eq!(normalized.len(), 16);
            assert_eq!(normalized, k.replace('-', ""));
        }
    }
}
