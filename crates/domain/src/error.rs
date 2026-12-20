//! Typed domain errors.

use gz_shared::{DeviceStatus, SessionStatus};
use thiserror::Error;

/// Errors returned by pure domain validation and state transitions.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DomainError {
    /// Device is not in `Approved` status and cannot start a session.
    #[error("device is not approved (status: {status:?})")]
    DeviceNotApproved {
        /// Current device status.
        status: DeviceStatus,
    },

    /// Session state machine rejected the transition.
    #[error("invalid session transition from {from:?} on {action}")]
    InvalidTransition {
        /// Current session status.
        from: SessionStatus,
        /// Attempted action.
        action: &'static str,
    },

    /// Duration in minutes must be strictly positive and within bounds.
    #[error("invalid duration {minutes} minutes (must be 1..={max})")]
    InvalidDuration {
        /// Provided minutes.
        minutes: u32,
        /// Maximum allowed minutes.
        max: u32,
    },

    /// Monetary amount in minor units cannot be negative.
    #[error("invalid monetary amount {amount_minor} (must be >= 0)")]
    InvalidAmount {
        /// Provided minor units.
        amount_minor: i64,
    },

    /// Tax or discount rate in basis points exceeded 100% (10_000 bps).
    #[error("rate {bps} bps exceeds maximum 10000 bps")]
    InvalidRateBps {
        /// Provided basis points.
        bps: u16,
    },

    /// Arithmetic overflow during pricing or timestamp calculation.
    #[error("arithmetic overflow in domain calculation")]
    ArithmeticOverflow,

    /// Command target device does not match local device.
    #[error("command device mismatch")]
    DeviceMismatch,

    /// Command target session does not match active session.
    #[error("command session mismatch")]
    SessionMismatch,

    /// Command sequence number is not strictly greater than last applied sequence.
    #[error("stale command sequence {received} (last applied: {last_seq})")]
    StaleSequence {
        /// Sequence number received.
        received: u64,
        /// Last applied sequence number.
        last_seq: u64,
    },

    /// Command validity window has expired.
    #[error("command validity window expired")]
    CommandExpired,

    /// Generic validation error for names/inputs.
    #[error("validation error: {0}")]
    Validation(String),
}
