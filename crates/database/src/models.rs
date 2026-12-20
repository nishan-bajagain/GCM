//! Strongly-typed database records and typed zone settings.

use gz_domain::{PricingConfig, RoundingRule};
use gz_shared::{
    AdminId, AdminRole, AuditLogId, CommandAckStatus, CommandId, DeviceId, DeviceStatus,
    EnforcementMode, PackageId, PairingTokenId, PaymentId, PaymentMethod, SessionId, SessionStatus,
};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// Admin user record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminRecord {
    /// Admin ID.
    pub id: AdminId,
    /// Unique username.
    pub username: String,
    /// Argon2id PHC password hash.
    pub password_hash: String,
    /// Role.
    pub role: AdminRole,
    /// Whether the account is disabled.
    pub disabled: bool,
    /// Creation UTC timestamp.
    pub created_at: OffsetDateTime,
    /// Last successful login UTC timestamp.
    pub last_login_at: Option<OffsetDateTime>,
}

/// Registered or pending gaming PC record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRecord {
    /// Device ID.
    pub id: DeviceId,
    /// Display name (e.g. `"PC-01"`).
    pub name: String,
    /// BLAKE3 hardware ID hash.
    pub hw_hash: String,
    /// 32-byte Ed25519 verifying key.
    pub public_key: Vec<u8>,
    /// Registration status.
    pub status: DeviceStatus,
    /// Last allocated monotonic command sequence number.
    pub last_cmd_seq: u64,
    /// Last heartbeat UTC timestamp.
    pub last_seen_at: Option<OffsetDateTime>,
    /// Last observed IP address.
    pub last_ip: Option<String>,
    /// Last reported client version.
    pub client_version: Option<String>,
    /// Creation UTC timestamp.
    pub created_at: OffsetDateTime,
    /// Approving admin ID.
    pub approved_by: Option<AdminId>,
}

/// Single-use pairing token record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingTokenRecord {
    /// Token ID.
    pub id: PairingTokenId,
    /// BLAKE3 hash of the raw pairing token.
    pub token_hash: String,
    /// Admin who minted the token.
    pub created_by: AdminId,
    /// Expiration UTC timestamp.
    pub expires_at: OffsetDateTime,
    /// Consumption UTC timestamp.
    pub used_at: Option<OffsetDateTime>,
    /// Device that consumed the token.
    pub used_by_device: Option<DeviceId>,
}

/// Fixed-duration pricing package record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageRecord {
    /// Package ID.
    pub id: PackageId,
    /// Package display name.
    pub name: String,
    /// Duration in minutes.
    pub minutes: u32,
    /// Fixed price in minor currency units.
    pub price_minor: i64,
    /// Whether the package is active for sale.
    pub active: bool,
}

/// Typed zone settings stored in `zone_settings`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneSettingsRecord {
    /// Zone display name.
    pub zone_name: String,
    /// Pricing configuration.
    pub pricing: PricingConfig,
    /// Default enforcement mode on expiry.
    pub enforcement_mode: EnforcementMode,
    /// Client heartbeat interval in seconds.
    pub heartbeat_interval_secs: u16,
}

impl Default for ZoneSettingsRecord {
    fn default() -> Self {
        Self {
            zone_name: "GamingZone".to_owned(),
            pricing: PricingConfig::default(),
            enforcement_mode: EnforcementMode::LockSession,
            heartbeat_interval_secs: 10,
        }
    }
}

/// Persisted session record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRecord {
    /// Session ID.
    pub id: SessionId,
    /// Device ID.
    pub device_id: DeviceId,
    /// Admin ID who started the session.
    pub admin_id: AdminId,
    /// Current session status.
    pub status: SessionStatus,
    /// Start UTC timestamp.
    pub started_at: OffsetDateTime,
    /// Authoritative expiry UTC timestamp.
    pub authorized_until: OffsetDateTime,
    /// End UTC timestamp if ended.
    pub ended_at: Option<OffsetDateTime>,
    /// Total paid minutes.
    pub total_minutes: u32,
    /// Total paid minor units.
    pub total_paid_minor: i64,
}

/// Recorded payment row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaymentRecord {
    /// Payment ID.
    pub id: PaymentId,
    /// Associated session ID.
    pub session_id: SessionId,
    /// Amount in minor currency units.
    pub amount_minor: i64,
    /// Payment method.
    pub method: PaymentMethod,
    /// Optional cashier note.
    pub note: String,
    /// Admin who recorded the payment.
    pub admin_id: AdminId,
    /// Creation UTC timestamp.
    pub created_at: OffsetDateTime,
}

/// Persisted signed command record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandRecord {
    /// Command ID.
    pub id: CommandId,
    /// Target device ID.
    pub device_id: DeviceId,
    /// Target session ID.
    pub session_id: SessionId,
    /// Command kind label.
    pub kind: String,
    /// Monotonic sequence number.
    pub seq: u64,
    /// JSON-serialized `CommandPayload`.
    pub payload_json: String,
    /// Ed25519 signature bytes.
    pub signature: Vec<u8>,
    /// Issuance UTC timestamp.
    pub issued_at: OffsetDateTime,
    /// Validity deadline UTC timestamp.
    pub valid_until: OffsetDateTime,
    /// Delivery status (`pending`, `delivered`, `acked`, `already_applied`, `rejected`, `expired`).
    pub status: String,
    /// Ack status if acked.
    pub ack_status: Option<CommandAckStatus>,
}

/// Hash-chained audit log record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLogRecord {
    /// Audit row ID.
    pub id: AuditLogId,
    /// Actor username or `"system"`.
    pub actor: String,
    /// Action name.
    pub action: String,
    /// Target entity identifier.
    pub target: String,
    /// JSON detail string.
    pub detail_json: String,
    /// UTC timestamp.
    pub at: OffsetDateTime,
    /// Previous row's hash (or genesis hash).
    pub prev_hash: String,
    /// BLAKE3 hash of this row + `prev_hash`.
    pub row_hash: String,
}

/// Aggregated revenue report for a date range.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevenueReport {
    /// Total revenue in minor currency units.
    pub total_revenue_minor: i64,
    /// Total payment count.
    pub payment_count: u32,
    /// Total distinct sessions in range.
    pub session_count: u32,
    /// Total paid minutes across sessions.
    pub total_minutes: u64,
}

/// Helper to parse `RoundingRule` from DB string.
#[must_use]
pub fn rounding_from_str(s: &str) -> RoundingRule {
    match s {
        "round_up_5_min" => RoundingRule::RoundUp5Min,
        "round_up_15_min" => RoundingRule::RoundUp15Min,
        "round_up_60_min" => RoundingRule::RoundUp60Min,
        _ => RoundingRule::ExactMinute,
    }
}

/// Helper to format `RoundingRule` for DB storage.
#[must_use]
pub const fn rounding_to_str(rule: RoundingRule) -> &'static str {
    match rule {
        RoundingRule::ExactMinute => "exact_minute",
        RoundingRule::RoundUp5Min => "round_up_5_min",
        RoundingRule::RoundUp15Min => "round_up_15_min",
        RoundingRule::RoundUp60Min => "round_up_60_min",
    }
}
