//! TOTP (RFC 6238) and secret-at-rest encryption for the local password MFA path.
//!
//! The shared secret is never persisted in plaintext: callers store the value returned by
//! [`encrypt_secret`], which is `base64(nonce || AES-256-GCM ciphertext)` under an
//! operator-provided key. When no key is configured, enrolment is refused instead of
//! falling back to plaintext.

use aes_gcm::aead::generic_array::GenericArray;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::Aes256Gcm;
use base64::Engine;
use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha1::Sha1;
use sha2::{Digest, Sha256};

use crate::error::{AppError, AppResult};

/// RFC 6238 time step.
pub const STEP_SECONDS: u64 = 30;
/// Digits produced by [`code_at`]. Six is what every authenticator app defaults to.
pub const DIGITS: u32 = 6;
/// Accept the previous and next step so small clock drift does not lock a user out.
pub const SKEW_STEPS: i64 = 1;
/// Number of single-use recovery codes minted when MFA is confirmed.
pub const RECOVERY_CODE_COUNT: usize = 10;

const SECRET_BYTES: usize = 20;
const NONCE_BYTES: usize = 12;

/// A fresh base32 (unpadded) 160-bit secret, matching RFC 4226 recommendations.
pub fn generate_secret() -> String {
    let mut bytes = [0u8; SECRET_BYTES];
    rand::thread_rng().fill_bytes(&mut bytes);
    BASE32_NOPAD.encode(&bytes)
}

fn decode_secret(secret_b32: &str) -> AppResult<Vec<u8>> {
    BASE32_NOPAD
        .decode(secret_b32.trim().to_ascii_uppercase().as_bytes())
        .map_err(|_| AppError::Validation("invalid MFA secret encoding".into()))
}

fn hotp(secret: &[u8], counter: u64) -> AppResult<String> {
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(secret)
        .map_err(|e| AppError::Internal(format!("totp key error: {e}")))?;
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let binary = ((digest[offset] as u32 & 0x7f) << 24)
        | ((digest[offset + 1] as u32) << 16)
        | ((digest[offset + 2] as u32) << 8)
        | (digest[offset + 3] as u32);
    let code = binary % 10u32.pow(DIGITS);
    Ok(format!("{code:0width$}", width = DIGITS as usize))
}

fn step_at(unix_seconds: u64, skew: i64) -> Option<u64> {
    let step = (unix_seconds / STEP_SECONDS) as i64 + skew;
    u64::try_from(step).ok()
}

/// The code for exactly one time step, with no drift window. Used by tests and by callers
/// that need to render the current code.
pub fn code_at(secret_b32: &str, unix_seconds: u64) -> AppResult<String> {
    let secret = decode_secret(secret_b32)?;
    let counter =
        step_at(unix_seconds, 0).ok_or_else(|| AppError::Internal("totp step underflow".into()))?;
    hotp(&secret, counter)
}

/// Verify a submitted code inside the ±[`SKEW_STEPS`] window.
pub fn verify_code(secret_b32: &str, submitted: &str, unix_seconds: u64) -> AppResult<bool> {
    let submitted = submitted.trim();
    if submitted.len() != DIGITS as usize || !submitted.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(false);
    }
    let secret = decode_secret(secret_b32)?;
    for skew in -SKEW_STEPS..=SKEW_STEPS {
        let Some(counter) = step_at(unix_seconds, skew) else {
            continue;
        };
        if constant_time_eq(hotp(&secret, counter)?.as_bytes(), submitted.as_bytes()) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// `otpauth://` provisioning URI for authenticator apps. The secret is already base32 and
/// URL-safe, so only the label and issuer need escaping.
pub fn otpauth_uri(issuer: &str, account: &str, secret_b32: &str) -> String {
    let issuer_encoded = percent_encode(issuer);
    let account_encoded = percent_encode(account);
    format!(
        "otpauth://totp/{issuer_encoded}:{account_encoded}?secret={secret_b32}&issuer={issuer_encoded}&algorithm=SHA1&digits={DIGITS}&period={STEP_SECONDS}"
    )
}

fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        // Matches the Key URI Format examples, which leave `@` unescaped in the account name.
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'@') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn encryption_key(key_b64: &str) -> AppResult<[u8; 32]> {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(key_b64.trim().as_bytes())
        .map_err(|_| {
            AppError::Validation(
                "THREAT_FORGE_ENCRYPTION_KEY must be base64-encoded 32 bytes".into(),
            )
        })?;
    raw.as_slice().try_into().map_err(|_| {
        AppError::Validation("THREAT_FORGE_ENCRYPTION_KEY must decode to exactly 32 bytes".into())
    })
}

/// Encrypt a TOTP secret for storage. Returns `base64(nonce || ciphertext)`.
pub fn encrypt_secret(key_b64: &str, plaintext: &str) -> AppResult<String> {
    let key = encryption_key(key_b64)?;
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|e| AppError::Internal(format!("mfa cipher init failed: {e}")))?;
    let mut nonce_bytes = [0u8; NONCE_BYTES];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let ciphertext = cipher
        .encrypt(GenericArray::from_slice(&nonce_bytes), plaintext.as_bytes())
        .map_err(|_| AppError::Internal("mfa secret encryption failed".into()))?;
    let mut out = nonce_bytes.to_vec();
    out.extend_from_slice(&ciphertext);
    Ok(base64::engine::general_purpose::STANDARD.encode(out))
}

/// Decrypt a value produced by [`encrypt_secret`].
pub fn decrypt_secret(key_b64: &str, encrypted: &str) -> AppResult<String> {
    let key = encryption_key(key_b64)?;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(encrypted.trim().as_bytes())
        .map_err(|_| AppError::Internal("mfa secret is not valid base64".into()))?;
    if raw.len() <= NONCE_BYTES {
        return Err(AppError::Internal(
            "mfa secret ciphertext is truncated".into(),
        ));
    }
    let (nonce_bytes, ciphertext) = raw.split_at(NONCE_BYTES);
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|e| AppError::Internal(format!("mfa cipher init failed: {e}")))?;
    let plaintext = cipher
        .decrypt(GenericArray::from_slice(nonce_bytes), ciphertext)
        .map_err(|_| AppError::Internal("mfa secret could not be decrypted".into()))?;
    String::from_utf8(plaintext)
        .map_err(|_| AppError::Internal("mfa secret is not valid UTF-8".into()))
}

/// Single-use recovery codes, shown once at confirmation time.
pub fn generate_recovery_codes() -> Vec<String> {
    (0..RECOVERY_CODE_COUNT)
        .map(|_| {
            let mut bytes = [0u8; 5];
            rand::thread_rng().fill_bytes(&mut bytes);
            hex::encode(bytes)
        })
        .collect()
}

/// Recovery codes are stored as hashes only, normalised so user-entered spacing or dashes
/// and letter case do not matter.
pub fn hash_recovery_code(code: &str) -> String {
    let normalised = code.trim().to_ascii_lowercase().replace(['-', ' '], "");
    let mut hasher = Sha256::new();
    hasher.update(normalised.as_bytes());
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6238 Appendix B secrets are the ASCII string "12345678901234567890", which is
    /// this base32 value. The published vectors are 8 digits, and six digits is exactly the
    /// low six digits of the same truncated value.
    const RFC_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    #[test]
    fn matches_rfc6238_sha1_test_vectors() {
        for (unix_seconds, expected) in [
            (59u64, "287082"),
            (1111111109, "081804"),
            (1111111111, "050471"),
            (1234567890, "005924"),
            (2000000000, "279037"),
            (20000000000, "353130"),
        ] {
            let code = code_at(RFC_SECRET, unix_seconds).unwrap();
            assert_eq!(code, expected, "T={unix_seconds}");
        }
    }

    #[test]
    fn verify_accepts_current_step_and_rejects_outside_skew() {
        let secret = generate_secret();
        let now = 1_700_000_000u64;
        let current = code_at(&secret, now).unwrap();
        assert!(verify_code(&secret, &current, now).unwrap());
        // One step of drift either way still verifies.
        assert!(verify_code(&secret, &current, now + STEP_SECONDS).unwrap());
        assert!(verify_code(&secret, &current, now - STEP_SECONDS).unwrap());
        // Two steps away is outside the window.
        assert!(!verify_code(&secret, &current, now + STEP_SECONDS * 3).unwrap());
    }

    #[test]
    fn verify_rejects_malformed_input_without_erroring() {
        let secret = generate_secret();
        let now = 1_700_000_000u64;
        assert!(!verify_code(&secret, "", now).unwrap());
        assert!(!verify_code(&secret, "abcdef", now).unwrap());
        assert!(!verify_code(&secret, "12345", now).unwrap());
        assert!(!verify_code(&secret, "1234567", now).unwrap());
        assert!(verify_code("not-base32!", "123456", now).is_err());
    }

    #[test]
    fn generated_secrets_are_base32_and_distinct() {
        let a = generate_secret();
        let b = generate_secret();
        assert_ne!(a, b);
        assert_eq!(a.len(), 32, "{a}");
        assert!(decode_secret(&a).is_ok());
    }

    #[test]
    fn secret_encryption_round_trips_and_binds_to_the_key() {
        let key = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
        let other = base64::engine::general_purpose::STANDARD.encode([9u8; 32]);
        let secret = generate_secret();

        let encrypted = encrypt_secret(&key, &secret).unwrap();
        assert!(
            !encrypted.contains(&secret),
            "secret must not be recoverable verbatim"
        );
        assert_eq!(decrypt_secret(&key, &encrypted).unwrap(), secret);

        // A different key must not decrypt it.
        assert!(decrypt_secret(&other, &encrypted).is_err());
        // Two encryptions of the same plaintext differ because the nonce is random.
        assert_ne!(encrypt_secret(&key, &secret).unwrap(), encrypted);
    }

    #[test]
    fn secret_encryption_rejects_bad_keys_and_truncated_input() {
        let secret = generate_secret();
        assert!(encrypt_secret("not-base64", &secret).is_err());
        assert!(encrypt_secret(
            &base64::engine::general_purpose::STANDARD.encode([1u8; 16]),
            &secret
        )
        .is_err());

        let key = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
        let short = base64::engine::general_purpose::STANDARD.encode([1u8; 4]);
        assert!(decrypt_secret(&key, &short).is_err());
    }

    #[test]
    fn recovery_codes_are_hashed_case_and_separator_insensitively() {
        let codes = generate_recovery_codes();
        assert_eq!(codes.len(), RECOVERY_CODE_COUNT);
        assert_eq!(codes[0].len(), 10);
        assert_ne!(codes[0], codes[1]);

        assert_eq!(hash_recovery_code("AB-CD"), hash_recovery_code("abcd"));
        assert_ne!(hash_recovery_code("abcd"), hash_recovery_code("abce"));
    }

    #[test]
    fn otpauth_uri_escapes_the_label_and_keeps_the_secret() {
        let secret = generate_secret();
        let uri = otpauth_uri("Threat Forge", "owner@example.com", &secret);
        assert!(
            uri.starts_with("otpauth://totp/Threat%20Forge:owner@example.com?"),
            "{uri}"
        );
        assert!(uri.contains(&format!("secret={secret}")), "{uri}");
        assert!(uri.contains("digits=6"), "{uri}");
        assert!(uri.contains("period=30"), "{uri}");
    }
}
