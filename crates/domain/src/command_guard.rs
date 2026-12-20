//! Pure client-side command validation (idempotency, monotonic seq, device/session/expiry checks).

use std::collections::BTreeSet;

use gz_shared::{CommandId, CommandKind, CommandPayload, DeviceId, SessionId};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::error::DomainError;

/// Client-side command guard state persisted across restarts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandGuardState {
    /// Local device ID.
    pub device_id: DeviceId,
    /// Highest accepted sequence number.
    pub last_seq: u64,
    /// Recently applied command IDs for idempotent deduplication.
    pub applied_commands: BTreeSet<CommandId>,
    /// Currently active/expired session ID, if any.
    pub active_session_id: Option<SessionId>,
}

/// Outcome of validating a command payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandDecision {
    /// Command is valid and should be applied now.
    Apply,
    /// Command ID was already applied earlier (acknowledge without mutating state).
    AlreadyApplied,
}

impl CommandGuardState {
    /// Creates a new guard state for `device_id`.
    #[must_use]
    pub fn new(device_id: DeviceId) -> Self {
        Self {
            device_id,
            last_seq: 0,
            applied_commands: BTreeSet::new(),
            active_session_id: None,
        }
    }

    /// Validates a [`CommandPayload`] against device identity, idempotency, sequence monotonicity,
    /// validity window, and active session matching.
    ///
    /// Note: Ed25519 signature verification must happen in `authentication` before calling this.
    pub fn validate_and_record(
        &mut self,
        payload: &CommandPayload,
        server_anchored_now: OffsetDateTime,
    ) -> Result<CommandDecision, DomainError> {
        if payload.device_id != self.device_id {
            return Err(DomainError::DeviceMismatch);
        }
        if self.applied_commands.contains(&payload.command_id) {
            return Ok(CommandDecision::AlreadyApplied);
        }
        if payload.seq <= self.last_seq {
            return Err(DomainError::StaleSequence {
                received: payload.seq,
                last_seq: self.last_seq,
            });
        }
        if server_anchored_now > payload.valid_until_utc {
            return Err(DomainError::CommandExpired);
        }

        match &payload.kind {
            CommandKind::StartSession { .. } => {}
            CommandKind::ExtendSession { .. }
            | CommandKind::EndSession { .. }
            | CommandKind::WarnThreshold { .. } => {
                if self.active_session_id != Some(payload.session_id) {
                    return Err(DomainError::SessionMismatch);
                }
            }
            CommandKind::DisplayMessage { .. }
            | CommandKind::UnlockEmergency { .. }
            | CommandKind::RevokeDevice => {}
        }

        self.last_seq = payload.seq;
        self.applied_commands.insert(payload.command_id);
        match &payload.kind {
            CommandKind::StartSession { .. } => {
                self.active_session_id = Some(payload.session_id);
            }
            CommandKind::EndSession { .. } | CommandKind::RevokeDevice => {
                self.active_session_id = None;
            }
            _ => {}
        }

        // Bound memory of applied_commands to most recent 1024 UUIDv7 entries (time-ordered).
        while self.applied_commands.len() > 1024 {
            if let Some(oldest) = self.applied_commands.iter().next().copied() {
                self.applied_commands.remove(&oldest);
            } else {
                break;
            }
        }

        Ok(CommandDecision::Apply)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gz_shared::EnforcementMode;
    use time::macros::datetime;
    use time::Duration;

    fn make_start_payload(
        device_id: DeviceId,
        session_id: SessionId,
        seq: u64,
        now: OffsetDateTime,
    ) -> CommandPayload {
        CommandPayload {
            command_id: CommandId::new(),
            device_id,
            session_id,
            kind: CommandKind::StartSession {
                authorized_until_utc: now + Duration::minutes(60),
                warning_minutes: vec![10, 5, 1],
                enforcement_mode: EnforcementMode::LockSession,
            },
            seq,
            issued_at_utc: now,
            valid_until_utc: now + Duration::seconds(120),
        }
    }

    #[test]
    fn guard_rejects_wrong_device_stale_seq_and_expired() {
        let now = datetime!(2026-12-20 12:00:00 UTC);
        let dev = DeviceId::new();
        let sess = SessionId::new();
        let mut guard = CommandGuardState::new(dev);

        let p1 = make_start_payload(dev, sess, 1, now);
        assert_eq!(
            guard.validate_and_record(&p1, now).expect("valid"),
            CommandDecision::Apply
        );
        // Re-delivery of same command_id is idempotent.
        assert_eq!(
            guard.validate_and_record(&p1, now).expect("idempotent"),
            CommandDecision::AlreadyApplied
        );

        // Stale seq rejected.
        let p_stale = make_start_payload(dev, sess, 1, now);
        assert!(matches!(
            guard.validate_and_record(&p_stale, now),
            Err(DomainError::StaleSequence { .. })
        ));

        // Wrong device rejected.
        let p_wrong_dev = make_start_payload(DeviceId::new(), sess, 2, now);
        assert!(matches!(
            guard.validate_and_record(&p_wrong_dev, now),
            Err(DomainError::DeviceMismatch)
        ));

        // Expired command rejected.
        let p_expired = make_start_payload(dev, sess, 2, now);
        assert!(matches!(
            guard.validate_and_record(&p_expired, now + Duration::seconds(121)),
            Err(DomainError::CommandExpired)
        ));
    }
}
