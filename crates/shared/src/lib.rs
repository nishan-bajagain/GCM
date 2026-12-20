#![forbid(unsafe_code)]
//! Shared DTOs, protocol envelopes, strongly-typed UUIDv7 IDs, errors, and constants
//! for GamingZone Manager.

pub mod errors;
pub mod ids;
pub mod protocol;
pub mod version;

pub use errors::{ProtocolError, ProtocolErrorCode, SharedError};
pub use ids::{
    AdminId, AuditLogId, CommandId, DeviceId, MessageId, PackageId, PairingTokenId, PaymentId,
    SessionId,
};
pub use protocol::{
    AdminRole, AgentToUiMessage, AuditEntrySummary, ClientWsMessage, CommandAckStatus, CommandKind,
    CommandPayload, DeviceStatus, DeviceSummary, EnforcementMode, OwnerWsEvent, PaymentMethod,
    PendingDeviceSummary, ProtocolEnvelope, ServerWsMessage, SessionStatus, SessionSummary,
    SignedCommand, TimerConfig, UiSessionState, UiToAgentMessage, ZoneSnapshot,
};
pub use version::{
    APP_VERSION, MAX_IPC_FRAME_BYTES, MAX_REST_BODY_BYTES, MAX_WS_FRAME_BYTES,
    MIN_PROTOCOL_VERSION, PROTOCOL_VERSION,
};
