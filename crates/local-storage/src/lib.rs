#![forbid(unsafe_code)]
//! Protected client state persistence with keyed BLAKE3 integrity and atomic temp-file-then-rename.

use std::path::Path;

use gz_domain::CommandGuardState;
use gz_shared::{AuditLogId, DeviceId, EnforcementMode, SessionId, SessionStatus, TimerConfig};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use thiserror::Error;
use time::OffsetDateTime;
use zeroize::{Zeroize, ZeroizeOnDrop};

const STATE_MAGIC: &[u8; 4] = b"GZST";
const STATE_VERSION: u8 = 1;
const MAC_LEN: usize = 32;

/// Errors returned by `gz-local-storage`.
#[derive(Debug, Error)]
pub enum LocalStorageError {
    /// I/O error.
    #[error("storage io error: {0}")]
    Io(#[from] std::io::Error),
    /// Serialization error.
    #[error("postcard serialization error: {0}")]
    Postcard(#[from] postcard::Error),
    /// State file was tampered with or corrupted.
    #[error("local state integrity check failed")]
    IntegrityCheckFailed,
    /// Unsupported state file format/version.
    #[error("unsupported local state format")]
    InvalidFormat,
}

/// Persisted active or expired session snapshot on the client PC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedSession {
    /// Session ID.
    pub session_id: SessionId,
    /// Current status (`Active`, `Warning`, or `Expired`).
    pub status: SessionStatus,
    /// Authoritative UTC expiry timestamp.
    pub authorized_until_utc: OffsetDateTime,
    /// Last verified server UTC timestamp (monotonic anchor).
    pub last_verified_server_utc: OffsetDateTime,
    /// Warning thresholds in minutes.
    pub warning_minutes: Vec<u16>,
    /// Enforcement mode on expiry.
    pub enforcement_mode: EnforcementMode,
}

/// Offline recovery event queued for sync once the server is reachable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfflineRecoveryEvent {
    /// Unique event ID.
    pub event_id: AuditLogId,
    /// Recovery mechanism (`"owner_password"` or `"one_time_code"`).
    pub kind: String,
    /// UTC timestamp when recovery occurred.
    pub occurred_at_utc: OffsetDateTime,
    /// Non-sensitive detail.
    pub detail: String,
}

/// Complete client agent state persisted on disk with MAC integrity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedClientState {
    /// Assigned device ID.
    pub device_id: DeviceId,
    /// Device display name.
    pub device_name: String,
    /// Server `host:port` address.
    pub server_addr: String,
    /// Pinned Zone CA PEM.
    pub ca_cert_pem: String,
    /// Pinned Zone CA BLAKE3 fingerprint hex.
    pub ca_fingerprint_hex: String,
    /// Pinned server Ed25519 command-signing public key hex.
    pub server_verifying_key_hex: String,
    /// Argon2id hash of the offline Owner recovery credential.
    pub owner_recovery_hash: String,
    /// Remaining one-time recovery code hashes.
    pub recovery_code_hashes: Vec<String>,
    /// Monotonic command guard state.
    pub command_guard: CommandGuardState,
    /// Current open/expired session, if any.
    pub active_session: Option<PersistedSession>,
    /// Timer widget configuration.
    pub timer_config: TimerConfig,
    /// Whether the device is locally marked revoked.
    pub revoked: bool,
    /// Queued offline recovery events pending server sync.
    pub pending_recovery_events: Vec<OfflineRecoveryEvent>,
}

/// 32-byte MAC key (zeroized on drop), typically sealed via Windows DPAPI on disk.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct StateMacKey(pub [u8; 32]);

/// Serializes, authenticates with keyed BLAKE3, and atomically writes `state` to `path`.
pub fn save_protected_state(
    path: &Path,
    state: &PersistedClientState,
    mac_key: &StateMacKey,
) -> Result<(), LocalStorageError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let payload = postcard::to_allocvec(state)?;
    let mut header_and_payload = Vec::with_capacity(5 + payload.len());
    header_and_payload.extend_from_slice(STATE_MAGIC);
    header_and_payload.push(STATE_VERSION);
    header_and_payload.extend_from_slice(&payload);

    let mac = blake3::keyed_hash(&mac_key.0, &header_and_payload);

    let mut out = Vec::with_capacity(header_and_payload.len() + MAC_LEN);
    out.extend_from_slice(&header_and_payload);
    out.extend_from_slice(mac.as_bytes());

    let tmp = path.with_extension("state.tmp");
    std::fs::write(&tmp, &out)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Loads and verifies keyed BLAKE3 integrity of `PersistedClientState` from `path`.
pub fn load_protected_state(
    path: &Path,
    mac_key: &StateMacKey,
) -> Result<PersistedClientState, LocalStorageError> {
    let data = std::fs::read(path)?;
    if data.len() <= 5 + MAC_LEN {
        return Err(LocalStorageError::InvalidFormat);
    }
    if &data[0..4] != STATE_MAGIC || data[4] != STATE_VERSION {
        return Err(LocalStorageError::InvalidFormat);
    }

    let split = data.len() - MAC_LEN;
    let (body, tag) = data.split_at(split);
    let expected = blake3::keyed_hash(&mac_key.0, body);
    if !bool::from(expected.as_bytes().ct_eq(tag)) {
        return Err(LocalStorageError::IntegrityCheckFailed);
    }

    let state: PersistedClientState = postcard::from_bytes(&body[5..])?;
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_state_roundtrip_and_tamper_detection() {
        let dir = std::env::temp_dir().join(format!("gz_ls_test_{}", DeviceId::new()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("client.state");
        let key = StateMacKey([7u8; 32]);

        let dev_id = DeviceId::new();
        let state = PersistedClientState {
            device_id: dev_id,
            device_name: "PC-01".to_owned(),
            server_addr: "192.168.1.50:8443".to_owned(),
            ca_cert_pem: "PEM".to_owned(),
            ca_fingerprint_hex: "FP".to_owned(),
            server_verifying_key_hex: "VK".to_owned(),
            owner_recovery_hash: "HASH".to_owned(),
            recovery_code_hashes: vec![],
            command_guard: CommandGuardState::new(dev_id),
            active_session: None,
            timer_config: TimerConfig::default(),
            revoked: false,
            pending_recovery_events: vec![],
        };

        save_protected_state(&path, &state, &key).expect("save");
        let loaded = load_protected_state(&path, &key).expect("load");
        assert_eq!(state, loaded);

        // Tamper 1 byte in the file
        let mut bytes = std::fs::read(&path).expect("read");
        bytes[10] ^= 0xFF;
        std::fs::write(&path, &bytes).expect("write tampered");
        let err = load_protected_state(&path, &key).expect_err("must detect tamper");
        assert!(matches!(err, LocalStorageError::IntegrityCheckFailed));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
