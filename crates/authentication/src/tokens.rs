//! Single-use pairing tokens, one-time recovery codes, and signed admin session tokens.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use gz_shared::{AdminId, AdminRole};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use time::{Duration, OffsetDateTime};

use crate::AuthError;

/// Generates a 32-byte CSPRNG pairing token and its BLAKE3 hex hash for database storage.
#[must_use]
pub fn generate_pairing_token() -> (String, String) {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    let raw_token = URL_SAFE_NO_PAD.encode(bytes);
    let hash = hash_token(&raw_token);
    (raw_token, hash)
}

/// Computes the BLAKE3 hex hash of a pairing token or recovery code.
#[must_use]
pub fn hash_token(raw: &str) -> String {
    blake3::hash(raw.as_bytes()).to_hex().to_string()
}

/// Constant-time comparison of two token hashes.
#[must_use]
pub fn verify_token_hash(raw: &str, expected_hash_hex: &str) -> bool {
    let actual = hash_token(raw);
    bool::from(actual.as_bytes().ct_eq(expected_hash_hex.as_bytes()))
}

/// Generates a human-enterable one-time recovery code (e.g. `ABCD-EFGH-JKLM-NPQR`)
/// and its BLAKE3 hash.
#[must_use]
pub fn generate_recovery_code() -> (String, String) {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut raw_bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut raw_bytes);
    let mut code = String::with_capacity(19);
    for (i, b) in raw_bytes.iter().enumerate() {
        if i > 0 && i % 4 == 0 {
            code.push('-');
        }
        let idx = usize::from(*b) % ALPHABET.len();
        code.push(ALPHABET[idx] as char);
    }
    let normalized = code.replace('-', "");
    let hash = hash_token(&normalized);
    (code, hash)
}

/// Claims embedded in a short-lived signed admin session token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminSessionClaims {
    /// Admin ID.
    pub admin_id: AdminId,
    /// Admin username.
    pub username: String,
    /// Role.
    pub role: AdminRole,
    /// Issuance UTC timestamp.
    #[serde(with = "time::serde::rfc3339")]
    pub issued_at_utc: OffsetDateTime,
    /// Expiration UTC timestamp.
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at_utc: OffsetDateTime,
}

/// Signs [`AdminSessionClaims`] into `<base64url_payload>.<base64url_sig>`.
pub fn issue_admin_token(
    admin_id: AdminId,
    username: &str,
    role: AdminRole,
    ttl: Duration,
    now: OffsetDateTime,
    signing_key: &SigningKey,
) -> Result<String, AuthError> {
    let claims = AdminSessionClaims {
        admin_id,
        username: username.to_owned(),
        role,
        issued_at_utc: now,
        expires_at_utc: now + ttl,
    };
    let payload_bytes =
        serde_json::to_vec(&claims).map_err(|e| AuthError::Crypto(e.to_string()))?;
    let payload_b64 = URL_SAFE_NO_PAD.encode(&payload_bytes);
    let sig: Signature = signing_key.sign(payload_b64.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig.to_bytes());
    Ok(format!("{payload_b64}.{sig_b64}"))
}

/// Verifies an admin session token signature and expiration.
pub fn verify_admin_token(
    token: &str,
    now: OffsetDateTime,
    verifying_key: &VerifyingKey,
) -> Result<AdminSessionClaims, AuthError> {
    let (payload_b64, sig_b64) = token.split_once('.').ok_or(AuthError::InvalidToken)?;

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| AuthError::InvalidToken)?;
    let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| AuthError::InvalidToken)?;
    let sig = Signature::from_bytes(&sig_arr);

    verifying_key
        .verify(payload_b64.as_bytes(), &sig)
        .map_err(|_| AuthError::InvalidToken)?;

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| AuthError::InvalidToken)?;
    let claims: AdminSessionClaims =
        serde_json::from_slice(&payload_bytes).map_err(|_| AuthError::InvalidToken)?;

    if now > claims.expires_at_utc {
        return Err(AuthError::TokenExpired);
    }
    Ok(claims)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;
    use time::macros::datetime;

    #[test]
    fn admin_token_issue_verify_and_expiry() {
        let key = SigningKey::generate(&mut OsRng);
        let vk = key.verifying_key();
        let now = datetime!(2026-12-20 12:00:00 UTC);
        let tok = issue_admin_token(
            AdminId::new(),
            "owner",
            AdminRole::Owner,
            Duration::minutes(30),
            now,
            &key,
        )
        .expect("issue");

        let claims = verify_admin_token(&tok, now + Duration::minutes(5), &vk).expect("valid");
        assert_eq!(claims.username, "owner");

        let err =
            verify_admin_token(&tok, now + Duration::minutes(31), &vk).expect_err("must expire");
        assert!(matches!(err, AuthError::TokenExpired));
    }

    #[test]
    fn pairing_token_and_recovery_code_hash() {
        let (tok, hash) = generate_pairing_token();
        assert!(verify_token_hash(&tok, &hash));
        assert!(!verify_token_hash("wrong", &hash));

        let (code, rhash) = generate_recovery_code();
        assert_eq!(code.len(), 19);
        assert!(verify_token_hash(&code.replace('-', ""), &rhash));
    }
}
