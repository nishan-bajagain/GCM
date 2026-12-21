//! Wire, IPC, and domain-shared DTOs and protocol envelopes.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::errors::SharedError;
use crate::ids::{AdminId, AuditLogId, CommandId, DeviceId, MessageId, SessionId};
use crate::version::{MIN_PROTOCOL_VERSION, PROTOCOL_VERSION};
use crate::APP_VERSION;

/// Versioned protocol envelope wrapping every network and IPC message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolEnvelope<T> {
    /// Protocol version (`PROTOCOL_VERSION`).
    pub version: u16,
    /// Unique transmission ID.
    pub message_id: MessageId,
    /// UTC timestamp when the message was created.
    #[serde(with = "time::serde::rfc3339")]
    pub sent_at_utc: OffsetDateTime,
    /// Inner typed payload.
    pub payload: T,
}

impl<T> ProtocolEnvelope<T> {
    /// Wraps `payload` in a versioned envelope with a new UUIDv7 `message_id`.
    #[must_use]
    pub fn new(payload: T, sent_at_utc: OffsetDateTime) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            message_id: MessageId::new(),
            sent_at_utc,
            payload,
        }
    }

    /// Validates that the envelope version falls within `[MIN_PROTOCOL_VERSION, PROTOCOL_VERSION]`.
    pub fn validate_version(&self) -> Result<(), SharedError> {
        if self.version < MIN_PROTOCOL_VERSION || self.version > PROTOCOL_VERSION {
            return Err(SharedError::UnsupportedVersion {
                received: self.version,
                min: MIN_PROTOCOL_VERSION,
                max: PROTOCOL_VERSION,
            });
        }
        Ok(())
    }
}

/// Administrative role controlling server-side authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdminRole {
    /// Full control over zone settings, admins, devices, backups, and sessions.
    Owner,
    /// Sessions, payments, and reports.
    Manager,
    /// Start, extend, and end sessions only.
    Cashier,
}

/// Device registration and approval status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceStatus {
    /// Paired with a token, awaiting owner approval.
    PendingApproval,
    /// Approved and eligible for sessions.
    Approved,
    /// Temporarily disabled by an admin.
    Disabled,
    /// Permanently revoked; keys rejected until re-paired.
    Revoked,
}

/// Session lifecycle status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionStatus {
    /// Device is idle and ready for a new session.
    Available,
    /// Session payment/command is being authorized.
    Authorizing,
    /// Paid session is actively running.
    Active,
    /// Session has crossed a configured warning threshold.
    Warning,
    /// Paid time has elapsed; enforcement is active.
    Expired,
    /// Session was explicitly ended and cannot be reactivated.
    Ended,
}

/// Supported payment methods recorded on transactions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PaymentMethod {
    /// Cash payment at the counter.
    Cash,
    /// Card terminal payment.
    Card,
    /// Local bank/QR transfer.
    Transfer,
    /// Other/comped/voucher method.
    Other,
}

/// Supported Windows enforcement modes on expiry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementMode {
    /// Full-screen dimmed expiry overlay only.
    OverlayOnly,
    /// Lock the customer Windows workstation session.
    LockSession,
    /// Disconnect the customer WTS session (returns to Windows sign-in screen).
    DisconnectSession,
}

/// Authoritative command variants signed by `lan-server`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CommandKind {
    /// Start a new paid session until `authorized_until_utc`.
    StartSession {
        /// Authoritative UTC expiry timestamp.
        #[serde(with = "time::serde::rfc3339")]
        authorized_until_utc: OffsetDateTime,
        /// Warning thresholds in minutes before expiry.
        warning_minutes: Vec<u16>,
        /// Enforcement mode to apply upon expiry.
        enforcement_mode: EnforcementMode,
    },
    /// Extend an active or recently expired session.
    ExtendSession {
        /// Updated authoritative UTC expiry timestamp.
        #[serde(with = "time::serde::rfc3339")]
        new_authorized_until_utc: OffsetDateTime,
    },
    /// End the session immediately.
    EndSession {
        /// Human-readable reason for audit/UI.
        reason: String,
    },
    /// Trigger a warning notification for `remaining_minutes`.
    WarnThreshold {
        /// Remaining minutes threshold.
        remaining_minutes: u16,
    },
    /// Display a short message from the owner on the client UI.
    DisplayMessage {
        /// Message text.
        text: String,
    },
    /// Emergency unlock authorized by the server/owner.
    UnlockEmergency {
        /// Audit identifier for traceability.
        recovery_audit_id: AuditLogId,
    },
    /// Revoke this device immediately.
    RevokeDevice,
}

/// Payload covered by the server's Ed25519 signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandPayload {
    /// Unique command ID for idempotency.
    pub command_id: CommandId,
    /// Target device ID.
    pub device_id: DeviceId,
    /// Target session ID.
    pub session_id: SessionId,
    /// Command operation.
    pub kind: CommandKind,
    /// Strictly monotonic per-device sequence number.
    pub seq: u64,
    /// Server issuance timestamp.
    #[serde(with = "time::serde::rfc3339")]
    pub issued_at_utc: OffsetDateTime,
    /// Expiration timestamp after which the command must be rejected.
    #[serde(with = "time::serde::rfc3339")]
    pub valid_until_utc: OffsetDateTime,
}

impl CommandPayload {
    /// Serializes the payload into canonical `postcard` bytes for Ed25519 signing/verification.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, SharedError> {
        Ok(postcard::to_allocvec(self)?)
    }
}

/// Server-signed command envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedCommand {
    /// Command payload.
    pub payload: CommandPayload,
    /// 64-byte Ed25519 signature over `payload.to_canonical_bytes()`.
    pub signature: Vec<u8>,
}

/// Acknowledgement status reported by `client-agent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandAckStatus {
    /// Command was validated and applied.
    Applied,
    /// Command ID was already applied earlier (idempotent).
    AlreadyApplied,
    /// Command was rejected (invalid signature, stale seq, expired, etc.).
    Rejected,
}

/// WebSocket messages sent from `client-agent` to `lan-server`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientWsMessage {
    /// Request an authentication challenge nonce.
    AuthChallengeRequest {
        /// Device ID claiming identity.
        device_id: DeviceId,
    },
    /// Signed response to the server's challenge nonce.
    AuthChallengeResponse {
        /// Device ID.
        device_id: DeviceId,
        /// Challenge nonce bytes (hex or raw).
        challenge_nonce: Vec<u8>,
        /// Ed25519 signature over the challenge nonce.
        signature: Vec<u8>,
    },
    /// Periodic lightweight heartbeat (default 10s).
    Heartbeat {
        /// Device ID.
        device_id: DeviceId,
        /// Client agent version string.
        agent_version: String,
        /// BLAKE3 hash of the client's local session state.
        session_state_hash: String,
        /// Client service uptime in seconds.
        uptime_secs: u64,
        /// Whether a large wall-clock jump was detected since last heartbeat.
        clock_jump_detected: bool,
    },
    /// Acknowledgement for a delivered `SignedCommand`.
    CommandAck {
        /// Command ID.
        command_id: CommandId,
        /// Device ID.
        device_id: DeviceId,
        /// Sequence number from command.
        seq: u64,
        /// Application outcome.
        status: CommandAckStatus,
        /// Client-observed application time.
        #[serde(with = "time::serde::rfc3339")]
        applied_at_utc: OffsetDateTime,
    },
    /// Offline recovery event synced back once connectivity returns.
    RecoveryEventSync {
        /// Unique audit event ID generated offline.
        event_id: AuditLogId,
        /// Recovery mechanism used.
        kind: String,
        /// UTC time of recovery.
        #[serde(with = "time::serde::rfc3339")]
        occurred_at_utc: OffsetDateTime,
        /// Non-sensitive detail.
        detail: String,
    },
}

/// WebSocket messages sent from `lan-server` to `client-agent`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerWsMessage {
    /// Challenge nonce for device key authentication.
    AuthChallenge {
        /// Random challenge bytes.
        challenge_nonce: Vec<u8>,
    },
    /// Authentication outcome.
    AuthResult {
        /// True if authenticated.
        accepted: bool,
        /// Authoritative server UTC time.
        #[serde(with = "time::serde::rfc3339")]
        server_time_utc: OffsetDateTime,
        /// Optional rejection reason.
        reason: Option<String>,
    },
    /// Authoritative signed command delivery.
    DeliverCommand(SignedCommand),
    /// Non-session policy configuration update.
    PolicyUpdate {
        /// Active enforcement mode.
        enforcement_mode: EnforcementMode,
        /// Warning thresholds in minutes.
        warning_minutes: Vec<u16>,
        /// Heartbeat interval in seconds.
        heartbeat_interval_secs: u16,
    },
    /// Heartbeat acknowledgement carrying authoritative server time.
    HeartbeatAck {
        /// Authoritative server UTC time.
        #[serde(with = "time::serde::rfc3339")]
        server_time_utc: OffsetDateTime,
    },
}

/// Summary of a device for the Owner App dashboard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceSummary {
    /// Device ID.
    pub id: DeviceId,
    /// Display name (e.g., "PC-01").
    pub name: String,
    /// Registration status.
    pub status: DeviceStatus,
    /// Whether the device currently has an active WSS connection.
    pub online: bool,
    /// Prefix of hardware ID hash for identification.
    pub hw_hash_prefix: String,
    /// Last known IP address.
    pub last_ip: Option<String>,
    /// Last heartbeat UTC timestamp.
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_seen_at_utc: Option<OffsetDateTime>,
    /// Active or expired session summary if any.
    pub active_session: Option<SessionSummary>,
}

/// Summary of a session for dashboard and reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSummary {
    /// Session ID.
    pub id: SessionId,
    /// Device ID.
    pub device_id: DeviceId,
    /// Admin who started the session.
    pub admin_id: AdminId,
    /// Current session status.
    pub status: SessionStatus,
    /// Start UTC timestamp.
    #[serde(with = "time::serde::rfc3339")]
    pub started_at_utc: OffsetDateTime,
    /// Authorized expiry UTC timestamp.
    #[serde(with = "time::serde::rfc3339")]
    pub authorized_until_utc: OffsetDateTime,
    /// Total paid minutes.
    pub total_minutes: u32,
    /// Total paid amount in minor currency units (e.g., cents).
    pub total_paid_minor: i64,
}

/// Pending device awaiting owner approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingDeviceSummary {
    /// Device ID.
    pub id: DeviceId,
    /// Proposed device name.
    pub name: String,
    /// Hardware hash prefix.
    pub hw_hash_prefix: String,
    /// Source IP address.
    pub last_ip: Option<String>,
    /// Registration request time.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at_utc: OffsetDateTime,
}

/// Summary of an audit log entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntrySummary {
    /// Audit row ID.
    pub id: AuditLogId,
    /// Actor username or system identifier.
    pub actor: String,
    /// Action name.
    pub action: String,
    /// Target entity identifier.
    pub target: String,
    /// UTC timestamp.
    #[serde(with = "time::serde::rfc3339")]
    pub at_utc: OffsetDateTime,
}

/// Full zone state snapshot pushed to `owner-app` on connect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneSnapshot {
    /// Zone display name.
    pub zone_name: String,
    /// ISO currency code (e.g. "USD").
    pub currency: String,
    /// Authoritative server UTC time.
    #[serde(with = "time::serde::rfc3339")]
    pub server_time_utc: OffsetDateTime,
    /// Registered devices.
    pub devices: Vec<DeviceSummary>,
    /// Pending devices awaiting approval.
    pub pending_devices: Vec<PendingDeviceSummary>,
    /// Today's total revenue in minor units.
    pub today_revenue_minor: i64,
    /// Today's session count.
    pub today_session_count: u32,
}

/// Live events pushed from `lan-server` to `owner-app` over WSS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum OwnerWsEvent {
    /// Initial or full resync snapshot.
    Snapshot(ZoneSnapshot),
    /// Single device updated.
    DeviceUpdated(DeviceSummary),
    /// Single session updated.
    SessionUpdated(SessionSummary),
    /// New device awaiting approval.
    PairingRequested(PendingDeviceSummary),
    /// New audit log entry appended.
    AuditAppended(AuditEntrySummary),
}

/// UI presentation state sent from `client-agent` to `client-ui`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UiSessionState {
    /// No active session; UI hidden or minimal idle indicator.
    Available,
    /// Active session; show compact timer widget.
    Active,
    /// Warning threshold reached; show brief notification.
    Warning,
    /// Session expired; show full-screen persistent expiry overlay.
    Expired,
    /// Device is disabled or revoked; show locked screen.
    Locked,
}

/// Owner-configurable timer widget placement and behavior.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimerConfig {
    /// Whether the timer widget ignores mouse clicks.
    pub click_through: bool,
    /// Whether warning notifications play a sound.
    pub warning_sound: bool,
    /// Corner anchor (`top_right`, `top_left`, `bottom_right`, `bottom_left`).
    pub anchor: String,
    /// Opacity percentage (20..=100).
    pub opacity_percent: u8,
}

impl Default for TimerConfig {
    fn default() -> Self {
        Self {
            click_through: true,
            warning_sound: false,
            anchor: "top_right".to_owned(),
            opacity_percent: 85,
        }
    }
}

/// IPC messages sent from `client-agent` to `client-ui` over the named pipe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentToUiMessage {
    /// Authoritative UI state update.
    StateSync {
        /// Current UI state.
        ui_state: UiSessionState,
        /// Remaining seconds (0 when expired/available).
        remaining_secs: u64,
        /// Optional warning banner text.
        warning_banner: Option<String>,
        /// Optional owner message text.
        server_message: Option<String>,
        /// Timer widget configuration.
        timer_config: TimerConfig,
    },
    /// Result of an offline recovery attempt.
    RecoveryResult {
        /// True if the recovery credential or code was accepted.
        accepted: bool,
        /// Safe status message.
        message: String,
    },
    /// Graceful shutdown request to `client-ui`.
    ShutdownUi,
}

/// IPC messages sent from `client-ui` to `client-agent` over the named pipe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum UiToAgentMessage {
    /// Initial handshake from `client-ui`.
    Hello {
        /// Process ID of the UI process.
        ui_pid: u32,
        /// UI binary version.
        ui_version: String,
    },
    /// Recovery credential or one-time recovery code submitted by the owner.
    SubmitRecoveryCredential {
        /// Mode (`"password"` or `"one_time_code"`).
        mode: String,
        /// Secret entered by the owner (never logged).
        secret: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    #[test]
    fn envelope_version_validation() {
        let now = datetime!(2026-12-20 14:00:00 UTC);
        let mut env = ProtocolEnvelope::new("ping", now);
        assert!(env.validate_version().is_ok());

        env.version = PROTOCOL_VERSION + 1;
        let err = env.validate_version().expect_err("future version rejected");
        assert!(matches!(err, SharedError::UnsupportedVersion { .. }));
    }

    #[test]
    fn command_payload_canonical_bytes_deterministic() {
        let now = datetime!(2026-12-20 14:00:00 UTC);
        let payload = CommandPayload {
            command_id: CommandId::new(),
            device_id: DeviceId::new(),
            session_id: SessionId::new(),
            kind: CommandKind::ExtendSession {
                new_authorized_until_utc: now,
            },
            seq: 42,
            issued_at_utc: now,
            valid_until_utc: now,
        };

        let a = payload.to_canonical_bytes().expect("canonical bytes");
        let b = payload.to_canonical_bytes().expect("canonical bytes");
        assert_eq!(a, b);
    }

    #[test]
    fn ws_and_ipc_messages_roundtrip_json() {
        let now = datetime!(2026-12-20 14:00:00 UTC);
        let msg = ClientWsMessage::Heartbeat {
            device_id: DeviceId::new(),
            agent_version: APP_VERSION.to_owned(),
            session_state_hash: "abc123".to_owned(),
            uptime_secs: 120,
            clock_jump_detected: false,
        };
        let env = ProtocolEnvelope::new(msg, now);
        let json = serde_json::to_string(&env).expect("serialize");
        let decoded: ProtocolEnvelope<ClientWsMessage> =
            serde_json::from_str(&json).expect("deserialize");
        assert_eq!(env, decoded);

        let ipc = AgentToUiMessage::StateSync {
            ui_state: UiSessionState::Active,
            remaining_secs: 1800,
            warning_banner: None,
            server_message: Some("Welcome!".to_owned()),
            timer_config: TimerConfig::default(),
        };
        let ipc_json = serde_json::to_string(&ipc).expect("serialize ipc");
        let ipc_decoded: AgentToUiMessage =
            serde_json::from_str(&ipc_json).expect("deserialize ipc");
        assert_eq!(ipc, ipc_decoded);
    }
}
