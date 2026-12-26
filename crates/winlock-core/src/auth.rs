//! Authentication methods, credential validation, pattern canonicalization,
//! and pure-Rust RFC 6238 HMAC-SHA1 TOTP + SVG QR enrollment.

use std::fmt::Write as _;

use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use qrcode::render::svg;
use qrcode::QrCode;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use zeroize::Zeroizing;

use crate::crypto::constant_time_eq;
use crate::error::{CoreError, CoreResult};

type HmacSha1 = Hmac<Sha1>;

/// Supported authentication methods in WinLock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMethod {
    Password,
    Pin,
    Pattern,
    WindowsHello,
    Totp,
    RecoveryKey,
}

impl AuthMethod {
    /// Canonical SQLite/protocol identifier string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Pin => "pin",
            Self::Pattern => "pattern",
            Self::WindowsHello => "windows_hello",
            Self::Totp => "totp",
            Self::RecoveryKey => "recovery_key",
        }
    }

    /// Parse from canonical SQLite/protocol identifier string.
    pub fn from_db_str(s: &str) -> CoreResult<Self> {
        match s {
            "password" => Ok(Self::Password),
            "pin" => Ok(Self::Pin),
            "pattern" => Ok(Self::Pattern),
            "windows_hello" => Ok(Self::WindowsHello),
            "totp" => Ok(Self::Totp),
            "recovery_key" => Ok(Self::RecoveryKey),
            other => Err(CoreError::InvalidFormat(format!(
                "unknown auth method: {other}"
            ))),
        }
    }

    /// Returns `true` if this method is a primary unlock credential (excluding 2FA TOTP & recovery keys).
    #[must_use]
    pub const fn is_primary(self) -> bool {
        matches!(
            self,
            Self::Password | Self::Pin | Self::Pattern | Self::WindowsHello
        )
    }
}

/// Supported pattern lock grid dimensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PatternGridSize {
    #[default]
    Grid3x3,
    Grid4x4,
    Grid5x5,
}

impl PatternGridSize {
    /// Side dimension of the square grid (3, 4, or 5).
    #[must_use]
    pub const fn dim(self) -> u8 {
        match self {
            Self::Grid3x3 => 3,
            Self::Grid4x4 => 4,
            Self::Grid5x5 => 5,
        }
    }

    /// Total number of nodes on the grid (9, 16, or 25).
    #[must_use]
    pub const fn max_nodes(self) -> usize {
        match self {
            Self::Grid3x3 => 9,
            Self::Grid4x4 => 16,
            Self::Grid5x5 => 25,
        }
    }
}

/// User-submitted credential payload across IPC and verification boundaries.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum CredentialInput {
    Password {
        value: String,
    },
    Pin {
        value: String,
    },
    Pattern {
        grid: PatternGridSize,
        nodes: Vec<u8>,
    },
    Totp {
        code: String,
    },
    RecoveryKey {
        key: String,
    },
    /// Trusted only when accompanied by a valid `ui_session_nonce` from an authenticated
    /// `winlock-ui.exe` peer connection (verified by `winlock-service`).
    WindowsHello {
        ui_session_nonce: String,
    },
}

impl CredentialInput {
    /// Return the corresponding [`AuthMethod`].
    #[must_use]
    pub const fn method(&self) -> AuthMethod {
        match self {
            Self::Password { .. } => AuthMethod::Password,
            Self::Pin { .. } => AuthMethod::Pin,
            Self::Pattern { .. } => AuthMethod::Pattern,
            Self::Totp { .. } => AuthMethod::Totp,
            Self::RecoveryKey { .. } => AuthMethod::RecoveryKey,
            Self::WindowsHello { .. } => AuthMethod::WindowsHello,
        }
    }
}

/// Stored configuration for RFC 6238 TOTP two-factor authentication.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpConfig {
    pub secret_base32: String,
    pub digits: u8,
    pub period_secs: u64,
    pub skew_steps: u8,
}

impl Default for TotpConfig {
    fn default() -> Self {
        Self {
            secret_base32: String::new(),
            digits: 6,
            period_secs: 30,
            skew_steps: 1,
        }
    }
}

/// Output returned when beginning TOTP enrollment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpEnrollment {
    pub secret_base32: String,
    pub otpauth_uri: String,
    pub qr_svg: String,
}

/// Validate a Master Password: `8..=256` UTF-8 scalar characters.
pub fn validate_password(password: &str) -> CoreResult<()> {
    let char_len = password.chars().count();
    if !(8..=256).contains(&char_len) {
        return Err(CoreError::InvalidFormat(
            "master password must be between 8 and 256 characters".into(),
        ));
    }
    Ok(())
}

/// Validate a numeric PIN: `4..=12` ASCII digits (`'0'..='9'`).
pub fn validate_pin(pin: &str) -> CoreResult<()> {
    if !(4..=12).contains(&pin.len()) || !pin.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CoreError::InvalidFormat(
            "PIN must be 4 to 12 ASCII digits".into(),
        ));
    }
    Ok(())
}

/// Validate and canonicalize a pattern sequence to `"{dim}x{dim}:{n0}-{n1}-..."`.
pub fn canonicalize_pattern(grid: PatternGridSize, nodes: &[u8]) -> CoreResult<String> {
    let max_nodes = grid.max_nodes();
    if nodes.len() < 4 {
        return Err(CoreError::InvalidFormat(
            "pattern must connect at least 4 nodes".into(),
        ));
    }
    if nodes.len() > max_nodes {
        return Err(CoreError::InvalidFormat(format!(
            "pattern exceeds maximum {max_nodes} nodes for {}x{} grid",
            grid.dim(),
            grid.dim()
        )));
    }

    let mut seen = [false; 25];
    for &node in nodes {
        let idx = usize::from(node);
        if idx >= max_nodes {
            return Err(CoreError::InvalidFormat(format!(
                "pattern node {node} out of bounds for {}x{} grid",
                grid.dim(),
                grid.dim()
            )));
        }
        if seen[idx] {
            return Err(CoreError::InvalidFormat(format!(
                "pattern node {node} cannot be visited more than once"
            )));
        }
        seen[idx] = true;
    }

    let mut out = format!("{}x{}:", grid.dim(), grid.dim());
    for (i, &node) in nodes.iter().enumerate() {
        if i > 0 {
            out.push('-');
        }
        let _ = write!(out, "{node}");
    }
    Ok(out)
}

fn percent_encode_uri_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// Generate a fresh 160-bit TOTP secret, `otpauth://` URI, and pure-Rust SVG QR code.
pub fn generate_totp_secret(account_label: &str) -> CoreResult<TotpEnrollment> {
    let label = account_label.trim();
    if label.is_empty() {
        return Err(CoreError::InvalidFormat(
            "TOTP account label cannot be empty".into(),
        ));
    }

    let mut raw_secret = Zeroizing::new([0u8; 20]);
    OsRng.fill_bytes(raw_secret.as_mut());
    let secret_base32 = BASE32_NOPAD.encode(raw_secret.as_ref());

    let encoded_label = percent_encode_uri_component(label);
    let otpauth_uri = format!(
        "otpauth://totp/WinLock:{encoded_label}?secret={secret_base32}&issuer=WinLock&algorithm=SHA1&digits=6&period=30"
    );

    let qr = QrCode::new(otpauth_uri.as_bytes())
        .map_err(|e| CoreError::Crypto(format!("QR code generation failed: {e}")))?;
    let qr_svg = qr
        .render::<svg::Color<'_>>()
        .min_dimensions(200, 200)
        .dark_color(svg::Color("#000000"))
        .light_color(svg::Color("#ffffff"))
        .build();

    Ok(TotpEnrollment {
        secret_base32,
        otpauth_uri,
        qr_svg,
    })
}

fn decode_base32_secret(secret_base32: &str) -> CoreResult<Zeroizing<Vec<u8>>> {
    let cleaned: String = secret_base32
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if cleaned.is_empty() {
        return Err(CoreError::InvalidFormat(
            "TOTP secret cannot be empty".into(),
        ));
    }
    let decoded = BASE32_NOPAD
        .decode(cleaned.as_bytes())
        .map_err(|e| CoreError::InvalidFormat(format!("invalid Base32 TOTP secret: {e}")))?;
    if decoded.is_empty() {
        return Err(CoreError::InvalidFormat(
            "TOTP secret decoded to empty bytes".into(),
        ));
    }
    Ok(Zeroizing::new(decoded))
}

/// Compute an RFC 6238 HMAC-SHA1 TOTP code for the given Unix timestamp, period, and digit count.
pub fn compute_totp_code(
    secret_base32: &str,
    unix_secs: u64,
    period_secs: u64,
    digits: u8,
) -> CoreResult<String> {
    if period_secs == 0 {
        return Err(CoreError::InvalidFormat(
            "TOTP period_secs must be non-zero".into(),
        ));
    }
    if !(6..=8).contains(&digits) {
        return Err(CoreError::InvalidFormat(
            "TOTP digits must be between 6 and 8".into(),
        ));
    }

    let secret = decode_base32_secret(secret_base32)?;
    let counter = unix_secs / period_secs;
    let mut mac = HmacSha1::new_from_slice(&secret)
        .map_err(|e| CoreError::Crypto(format!("HMAC-SHA1 init failed: {e}")))?;
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();

    let offset = usize::from(digest[19] & 0x0f);
    let bin_code = ((u32::from(digest[offset]) & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);

    let modulo = 10_u32.pow(u32::from(digits));
    let otp = bin_code % modulo;
    Ok(format!("{otp:0width$}", width = usize::from(digits)))
}

/// Verify a 6-digit 30s-period RFC 6238 TOTP code in constant time with configurable step skew.
pub fn verify_totp_code(
    secret_base32: &str,
    code: &str,
    unix_secs: u64,
    skew_steps: u8,
) -> CoreResult<bool> {
    verify_totp_code_params(secret_base32, code, unix_secs, 30, 6, skew_steps)
}

/// Verify an RFC 6238 TOTP code with explicit [`TotpConfig`] parameters.
pub fn verify_totp_code_with_config(
    config: &TotpConfig,
    code: &str,
    unix_secs: u64,
) -> CoreResult<bool> {
    verify_totp_code_params(
        &config.secret_base32,
        code,
        unix_secs,
        config.period_secs,
        config.digits,
        config.skew_steps,
    )
}

fn verify_totp_code_params(
    secret_base32: &str,
    code: &str,
    unix_secs: u64,
    period_secs: u64,
    digits: u8,
    skew_steps: u8,
) -> CoreResult<bool> {
    if period_secs == 0 {
        return Err(CoreError::InvalidFormat(
            "TOTP period_secs must be non-zero".into(),
        ));
    }
    if !(6..=8).contains(&digits) {
        return Err(CoreError::InvalidFormat(
            "TOTP digits must be between 6 and 8".into(),
        ));
    }
    // Validate secret upfront even if submitted code is malformed.
    let _ = decode_base32_secret(secret_base32)?;

    let trimmed = code.trim();
    if trimmed.len() != usize::from(digits) || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(false);
    }

    let skew = i64::from(skew_steps);
    let period_i64 = i64::try_from(period_secs)
        .map_err(|_| CoreError::InvalidFormat("TOTP period overflow".into()))?;
    let unix_i64 = i64::try_from(unix_secs)
        .map_err(|_| CoreError::InvalidFormat("unix timestamp overflow".into()))?;

    let mut matched = false;
    for delta in -skew..=skew {
        if let Some(candidate_secs) = delta
            .checked_mul(period_i64)
            .and_then(|offset| unix_i64.checked_add(offset))
        {
            if candidate_secs >= 0 {
                let expected = compute_totp_code(
                    secret_base32,
                    u64::try_from(candidate_secs).unwrap_or(0),
                    period_secs,
                    digits,
                )?;
                matched |= constant_time_eq(trimmed.as_bytes(), expected.as_bytes());
            }
        }
    }

    Ok(matched)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_and_pin_validation_rules() {
        assert!(validate_password("1234567").is_err());
        assert!(validate_password("12345678").is_ok());
        assert!(validate_password(&"a".repeat(256)).is_ok());
        assert!(validate_password(&"a".repeat(257)).is_err());
        // Unicode char count (8 multi-byte chars = valid)
        assert!(validate_password("رمزعبور۱").is_ok());

        assert!(validate_pin("123").is_err());
        assert!(validate_pin("1234").is_ok());
        assert!(validate_pin("123456789012").is_ok());
        assert!(validate_pin("1234567890123").is_err());
        assert!(validate_pin("12a4").is_err());
    }

    #[test]
    fn pattern_validation_and_canonicalization() {
        assert_eq!(
            canonicalize_pattern(PatternGridSize::Grid3x3, &[0, 1, 2, 5]).expect("valid 3x3"),
            "3x3:0-1-2-5"
        );
        assert_eq!(
            canonicalize_pattern(PatternGridSize::Grid4x4, &[0, 5, 10, 15]).expect("valid 4x4"),
            "4x4:0-5-10-15"
        );
        assert_eq!(
            canonicalize_pattern(PatternGridSize::Grid5x5, &[0, 6, 12, 18, 24]).expect("valid 5x5"),
            "5x5:0-6-12-18-24"
        );
        // Too short
        assert!(canonicalize_pattern(PatternGridSize::Grid3x3, &[0, 1, 2]).is_err());
        // Duplicate node
        assert!(canonicalize_pattern(PatternGridSize::Grid3x3, &[0, 1, 1, 2]).is_err());
        // Out of bounds for 3x3
        assert!(canonicalize_pattern(PatternGridSize::Grid3x3, &[0, 1, 2, 9]).is_err());
    }

    #[test]
    fn totp_rfc6238_test_vectors_and_skew() {
        // RFC 6238 Appendix B SHA-1 secret: "12345678901234567890"
        let rfc_secret_b32 = BASE32_NOPAD.encode(b"12345678901234567890");
        assert_eq!(rfc_secret_b32, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");

        // Official 8-digit RFC 6238 SHA-1 vectors:
        assert_eq!(
            compute_totp_code(&rfc_secret_b32, 59, 30, 8).expect("t=59"),
            "94287082"
        );
        assert_eq!(
            compute_totp_code(&rfc_secret_b32, 1_111_111_109, 30, 8).expect("t=1111111109"),
            "07081804"
        );
        assert_eq!(
            compute_totp_code(&rfc_secret_b32, 1_111_111_111, 30, 8).expect("t=1111111111"),
            "14050471"
        );
        assert_eq!(
            compute_totp_code(&rfc_secret_b32, 1_234_567_890, 30, 8).expect("t=1234567890"),
            "89005924"
        );

        // 6-digit standard truncation + skew verification
        let code_at_59 = compute_totp_code(&rfc_secret_b32, 59, 30, 6).expect("6-digit t=59");
        assert_eq!(code_at_59, "287082");

        // Valid at t=59, and also at t=65 with skew_steps=1 (step 1 vs step 2)
        assert!(verify_totp_code(&rfc_secret_b32, &code_at_59, 59, 0).expect("exact step"));
        assert!(!verify_totp_code(&rfc_secret_b32, &code_at_59, 65, 0).expect("no skew fails"));
        assert!(verify_totp_code(&rfc_secret_b32, &code_at_59, 65, 1).expect("skew=1 accepts"));
        // Out of skew at t=95 (step 3 vs step 1)
        assert!(
            !verify_totp_code(&rfc_secret_b32, &code_at_59, 95, 1).expect("skew=1 rejects step+2")
        );
        // Wrong code rejected
        assert!(!verify_totp_code(&rfc_secret_b32, "000000", 59, 1).expect("wrong code"));
    }

    #[test]
    fn totp_enrollment_generates_valid_uri_and_svg() {
        let enrollment = generate_totp_secret("user@winlock.local").expect("enrollment ok");
        assert!(!enrollment.secret_base32.is_empty());
        assert!(enrollment
            .otpauth_uri
            .starts_with("otpauth://totp/WinLock:user%40winlock.local?secret="));
        assert!(enrollment.otpauth_uri.contains("&issuer=WinLock"));
        assert!(enrollment.qr_svg.contains("<svg"));
        assert!(enrollment.qr_svg.contains("</svg>"));

        let code =
            compute_totp_code(&enrollment.secret_base32, 1_700_000_000, 30, 6).expect("compute ok");
        assert!(
            verify_totp_code(&enrollment.secret_base32, &code, 1_700_000_000, 1)
                .expect("verify ok")
        );
    }
}
