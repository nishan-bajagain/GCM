//! Typed protocol and shared-layer errors.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Machine-readable protocol error codes aligned with `docs/PROTOCOL.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProtocolErrorCode {
    /// Envelope protocol version is outside the supported range.
    UnsupportedVersion,
    /// Ed25519 signature verification failed.
    InvalidSignature,
    /// Missing, expired, or invalid authentication credential.
    Unauthorized,
    /// Authenticated principal lacks permission for this action.
    Forbidden,
    /// Domain state machine rejected the requested transition.
    InvalidStateTransition,
    /// Command sequence number is not strictly greater than last seen.
    StaleSequence,
    /// Command validity window (`valid_until_utc`) has elapsed.
    ExpiredCommand,
    /// Device has been revoked by an owner.
    DeviceRevoked,
    /// Peer exceeded rate limit.
    RateLimited,
    /// Input failed bounds or format validation.
    ValidationError,
    /// Unexpected internal error (never leaks internal details).
    InternalError,
}

/// Wire-safe error payload returned over HTTP/WSS/IPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Error)]
#[error("{code:?}: {message}")]
pub struct ProtocolError {
    /// Stable error code.
    pub code: ProtocolErrorCode,
    /// Human-safe error message (must never contain secrets or stack traces).
    pub message: String,
}

impl ProtocolError {
    /// Creates a new [`ProtocolError`].
    #[must_use]
    pub fn new(code: ProtocolErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

/// Errors produced by shared envelope/serialization helpers.
#[derive(Debug, Error)]
pub enum SharedError {
    /// Envelope version is unsupported.
    #[error("unsupported protocol version {received} (supported: {min}..={max})")]
    UnsupportedVersion {
        /// Version received on the wire.
        received: u16,
        /// Minimum supported version.
        min: u16,
        /// Maximum supported version.
        max: u16,
    },
    /// Frame exceeded maximum allowed size.
    #[error("frame size {actual} bytes exceeds maximum {max} bytes")]
    FrameTooLarge {
        /// Actual frame byte length.
        actual: usize,
        /// Configured limit.
        max: usize,
    },
    /// JSON serialization/deserialization error.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    /// Postcard canonical serialization/deserialization error.
    #[error("postcard error: {0}")]
    Postcard(#[from] postcard::Error),
}
