//! Typed database, migration, audit-chain, and backup/restore errors.

use thiserror::Error;

/// Errors returned by `gz-database`.
#[derive(Debug, Error)]
pub enum DatabaseError {
    /// Underlying SQLx error.
    #[error("sqlite error: {0}")]
    Sqlx(#[from] sqlx::Error),

    /// SQLx migration error.
    #[error("migration error: {0}")]
    Migration(#[from] sqlx::migrate::MigrateError),

    /// Domain validation or state machine error.
    #[error("domain error: {0}")]
    Domain(#[from] gz_domain::DomainError),

    /// JSON serialization/deserialization error.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    /// Timestamp parsing/formatting error.
    #[error("timestamp format error: {0}")]
    TimeFormat(String),

    /// Requested entity was not found.
    #[error("entity not found: {0}")]
    NotFound(String),

    /// Pairing token is invalid, expired, or already used.
    #[error("invalid or expired pairing token")]
    InvalidPairingToken,

    /// Audit log hash chain verification failed.
    #[error("audit chain integrity failure at row {row_id}: {reason}")]
    AuditChainBroken {
        /// Row ID where mismatch was detected.
        row_id: String,
        /// Description of mismatch.
        reason: String,
    },

    /// Backup/restore I/O or cryptographic error.
    #[error("backup/restore error: {0}")]
    Backup(String),
}
