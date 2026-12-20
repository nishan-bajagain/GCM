//! Argon2id password hashing, verification, and login lockout/backoff.

use std::collections::HashMap;

use argon2::password_hash::SaltString;
use argon2::{Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version};
use rand::rngs::OsRng;
use time::{Duration, OffsetDateTime};

use crate::AuthError;

/// Hashes a password with Argon2id and a fresh per-user CSPRNG salt.
pub fn hash_password(password: &str) -> Result<String, AuthError> {
    if password.len() < 8 {
        return Err(AuthError::WeakPassword(
            "password must be at least 8 characters".to_owned(),
        ));
    }
    let salt = SaltString::generate(&mut OsRng);
    let params =
        Params::new(19 * 1024, 2, 1, None).map_err(|e| AuthError::Crypto(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let hash = argon2
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| AuthError::Crypto(e.to_string()))?;
    Ok(hash.to_string())
}

/// Verifies `password` against an Argon2id PHC hash string.
pub fn verify_password(password: &str, phc_hash: &str) -> Result<bool, AuthError> {
    let parsed = PasswordHash::new(phc_hash).map_err(|e| AuthError::Crypto(e.to_string()))?;
    let argon2 = Argon2::default();
    Ok(argon2.verify_password(password.as_bytes(), &parsed).is_ok())
}

#[derive(Debug, Clone)]
struct FailureEntry {
    failures: u32,
    locked_until: OffsetDateTime,
}

/// Per-username/IP login rate limiter with exponential backoff after repeated failures.
#[derive(Debug, Default)]
pub struct LoginRateLimiter {
    entries: HashMap<String, FailureEntry>,
}

impl LoginRateLimiter {
    /// Creates an empty rate limiter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Checks whether `key` (e.g. username or IP) is currently locked out.
    pub fn check_allowed(&self, key: &str, now: OffsetDateTime) -> Result<(), AuthError> {
        if let Some(entry) = self.entries.get(key) {
            if now < entry.locked_until {
                let wait_secs = (entry.locked_until - now).whole_seconds().max(1);
                return Err(AuthError::LockedOut {
                    retry_after_secs: u64::try_from(wait_secs).unwrap_or(1),
                });
            }
        }
        Ok(())
    }

    /// Records a failed login attempt and applies exponential backoff after 3 failures.
    pub fn record_failure(&mut self, key: &str, now: OffsetDateTime) {
        let entry = self.entries.entry(key.to_owned()).or_insert(FailureEntry {
            failures: 0,
            locked_until: now,
        });
        entry.failures = entry.failures.saturating_add(1);
        if entry.failures >= 3 {
            let exp = (entry.failures - 3).min(6);
            let backoff_secs = 5i64 * (1i64 << exp); // 5s, 10s, 20s, ... up to 320s
            entry.locked_until = now + Duration::seconds(backoff_secs);
        }
    }

    /// Clears failure history after a successful login.
    pub fn record_success(&mut self, key: &str) {
        self.entries.remove(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    #[test]
    fn argon2_hash_and_verify() {
        let hash = hash_password("correct-horse-battery").expect("hash");
        assert!(verify_password("correct-horse-battery", &hash).expect("verify"));
        assert!(!verify_password("wrong-password", &hash).expect("verify"));
    }

    #[test]
    fn rate_limiter_locks_out_after_three_failures() {
        let mut rl = LoginRateLimiter::new();
        let t0 = datetime!(2026-12-20 12:00:00 UTC);
        assert!(rl.check_allowed("owner", t0).is_ok());

        rl.record_failure("owner", t0);
        rl.record_failure("owner", t0);
        assert!(rl.check_allowed("owner", t0).is_ok());

        rl.record_failure("owner", t0);
        assert!(matches!(
            rl.check_allowed("owner", t0),
            Err(AuthError::LockedOut { .. })
        ));
        assert!(rl.check_allowed("owner", t0 + Duration::seconds(6)).is_ok());

        rl.record_success("owner");
        assert!(rl.check_allowed("owner", t0).is_ok());
    }
}
