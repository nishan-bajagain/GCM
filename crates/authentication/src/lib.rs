#![forbid(unsafe_code)]
//! Admin authentication (Argon2id), role authorization, device Ed25519 identity, signing, and pairing.

pub mod password;
pub mod roles;
pub mod signing;
pub mod tokens;

use thiserror::Error;

pub use password::{hash_password, verify_password, LoginRateLimiter};
pub use roles::{has_permission, require_permission, Permission};
pub use signing::{
    generate_challenge_nonce, hash_hardware_id, sign_challenge, sign_command, verify_challenge,
    verify_command, Ed25519KeypairBytes,
};
pub use tokens::{
    generate_pairing_token, generate_recovery_code, hash_token, issue_admin_token,
    verify_admin_token, verify_token_hash, AdminSessionClaims,
};

/// Typed errors returned by `gz-authentication`.
#[derive(Debug, Error)]
pub enum AuthError {
    /// Password does not meet minimum strength rules.
    #[error("weak password: {0}")]
    WeakPassword(String),

    /// Cryptographic operation failed.
    #[error("cryptographic error: {0}")]
    Crypto(String),

    /// Account temporarily locked out due to repeated failed logins.
    #[error("too many failed login attempts; retry in {retry_after_secs}s")]
    LockedOut {
        /// Seconds remaining in lockout.
        retry_after_secs: u64,
    },

    /// Admin role lacks the required permission.
    #[error("forbidden: insufficient permissions")]
    Forbidden,

    /// Invalid signature on command, challenge, or token.
    #[error("invalid cryptographic signature")]
    InvalidSignature,

    /// Malformed or invalid admin session token.
    #[error("invalid authentication token")]
    InvalidToken,

    /// Admin session token has expired.
    #[error("authentication token expired")]
    TokenExpired,
}
