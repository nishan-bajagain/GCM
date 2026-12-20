//! Pure session state machine with exhaustive transitions and idempotency guarantees.

use std::collections::BTreeSet;

use gz_shared::{AdminId, CommandId, DeviceId, DeviceStatus, SessionId, SessionStatus};
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};

use crate::error::DomainError;
use crate::pricing::MAX_OPERATION_MINUTES;

/// Kind of event recorded in a session's ordered history.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionEventKind {
    /// Session started after payment authorization.
    Started,
    /// Session extended with additional paid time.
    Extended,
    /// Session crossed a warning threshold.
    WarningTriggered,
    /// Paid time elapsed; session entered `Expired`.
    Expired,
    /// Session explicitly ended by an admin or system.
    Ended,
    /// Emergency owner recovery unlocked the session/device.
    EmergencyUnlocked,
}

/// Ordered event entry inside a [`Session`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionEvent {
    /// Kind of event.
    pub kind: SessionEventKind,
    /// UTC timestamp when the event occurred.
    #[serde(with = "time::serde::rfc3339")]
    pub at_utc: OffsetDateTime,
    /// Actor who triggered the event (admin username or `"scheduler"`).
    pub actor: String,
    /// Human-readable detail.
    pub detail: String,
}

/// Transition emitted by [`Session::check_tick`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionTransition {
    /// A new warning threshold was crossed.
    WarningReached {
        /// Threshold in minutes.
        threshold_minutes: u16,
    },
    /// Session has expired.
    Expired,
}

/// Authoritative session aggregate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    /// Unique UUIDv7 session ID.
    pub id: SessionId,
    /// Target device ID.
    pub device_id: DeviceId,
    /// Admin who started the session.
    pub admin_id: AdminId,
    /// Current lifecycle status.
    pub status: SessionStatus,
    /// UTC timestamp when the session started.
    #[serde(with = "time::serde::rfc3339")]
    pub started_at_utc: OffsetDateTime,
    /// Authoritative UTC expiry timestamp.
    #[serde(with = "time::serde::rfc3339")]
    pub authorized_until_utc: OffsetDateTime,
    /// UTC timestamp when the session was ended, if ended.
    #[serde(with = "time::serde::rfc3339::option")]
    pub ended_at_utc: Option<OffsetDateTime>,
    /// Cumulative paid minutes (monotonically non-decreasing).
    pub total_minutes: u32,
    /// Cumulative paid minor units (monotonically non-decreasing).
    pub total_paid_minor: i64,
    /// Command IDs already applied to this session (for idempotency).
    pub applied_command_ids: BTreeSet<CommandId>,
    /// Warning thresholds already fired for the current expiry window.
    pub triggered_warnings: BTreeSet<u16>,
    /// Ordered session events.
    pub events: Vec<SessionEvent>,
}

impl Session {
    /// Starts a new paid session on an `Approved` device.
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        id: SessionId,
        device_id: DeviceId,
        device_status: DeviceStatus,
        admin_id: AdminId,
        command_id: CommandId,
        now_utc: OffsetDateTime,
        minutes: u32,
        paid_minor: i64,
        actor: impl Into<String>,
    ) -> Result<Self, DomainError> {
        if device_status != DeviceStatus::Approved {
            return Err(DomainError::DeviceNotApproved {
                status: device_status,
            });
        }
        if minutes == 0 || minutes > MAX_OPERATION_MINUTES {
            return Err(DomainError::InvalidDuration {
                minutes,
                max: MAX_OPERATION_MINUTES,
            });
        }
        if paid_minor < 0 {
            return Err(DomainError::InvalidAmount {
                amount_minor: paid_minor,
            });
        }

        let added = Duration::minutes(i64::from(minutes));
        let authorized_until_utc = now_utc
            .checked_add(added)
            .ok_or(DomainError::ArithmeticOverflow)?;

        let mut applied_command_ids = BTreeSet::new();
        applied_command_ids.insert(command_id);

        let events = vec![SessionEvent {
            kind: SessionEventKind::Started,
            at_utc: now_utc,
            actor: actor.into(),
            detail: format!("Started for {minutes} min (paid {paid_minor} minor)"),
        }];

        Ok(Self {
            id,
            device_id,
            admin_id,
            status: SessionStatus::Active,
            started_at_utc: now_utc,
            authorized_until_utc,
            ended_at_utc: None,
            total_minutes: minutes,
            total_paid_minor: paid_minor,
            applied_command_ids,
            triggered_warnings: BTreeSet::new(),
            events,
        })
    }

    /// Extends an `Active`, `Warning`, or `Expired` session.
    ///
    /// - Returns `Ok(false)` if `command_id` was already applied (idempotent).
    /// - Adds time to `authorized_until_utc` if still active/warning, or to `now_utc` if `Expired`.
    /// - Rejects `Ended`, `Available`, or `Authorizing` sessions.
    pub fn extend(
        &mut self,
        command_id: CommandId,
        now_utc: OffsetDateTime,
        added_minutes: u32,
        added_paid_minor: i64,
        actor: impl Into<String>,
    ) -> Result<bool, DomainError> {
        if self.applied_command_ids.contains(&command_id) {
            return Ok(false);
        }
        if added_minutes == 0 || added_minutes > MAX_OPERATION_MINUTES {
            return Err(DomainError::InvalidDuration {
                minutes: added_minutes,
                max: MAX_OPERATION_MINUTES,
            });
        }
        if added_paid_minor < 0 {
            return Err(DomainError::InvalidAmount {
                amount_minor: added_paid_minor,
            });
        }

        let base_time = match self.status {
            SessionStatus::Active | SessionStatus::Warning => {
                if self.authorized_until_utc > now_utc {
                    self.authorized_until_utc
                } else {
                    now_utc
                }
            }
            SessionStatus::Expired => now_utc,
            SessionStatus::Available | SessionStatus::Authorizing | SessionStatus::Ended => {
                return Err(DomainError::InvalidTransition {
                    from: self.status,
                    action: "extend",
                });
            }
        };

        let delta = Duration::minutes(i64::from(added_minutes));
        let new_until = base_time
            .checked_add(delta)
            .ok_or(DomainError::ArithmeticOverflow)?;

        self.total_minutes = self
            .total_minutes
            .checked_add(added_minutes)
            .ok_or(DomainError::ArithmeticOverflow)?;
        self.total_paid_minor = self
            .total_paid_minor
            .checked_add(added_paid_minor)
            .ok_or(DomainError::ArithmeticOverflow)?;
        self.authorized_until_utc = new_until;
        self.status = SessionStatus::Active;
        self.triggered_warnings.clear();
        self.applied_command_ids.insert(command_id);
        self.events.push(SessionEvent {
            kind: SessionEventKind::Extended,
            at_utc: now_utc,
            actor: actor.into(),
            detail: format!("Extended by {added_minutes} min (paid {added_paid_minor} minor)"),
        });

        Ok(true)
    }

    /// Evaluates time-based transitions (`Warning` thresholds and `Expired`) at `now_utc`.
    pub fn check_tick(
        &mut self,
        now_utc: OffsetDateTime,
        warning_thresholds_min: &[u16],
        actor: &str,
    ) -> Vec<SessionTransition> {
        let mut transitions = Vec::new();
        if !matches!(self.status, SessionStatus::Active | SessionStatus::Warning) {
            return transitions;
        }

        let remaining_secs = (self.authorized_until_utc - now_utc).whole_seconds();
        if remaining_secs <= 0 {
            self.status = SessionStatus::Expired;
            self.events.push(SessionEvent {
                kind: SessionEventKind::Expired,
                at_utc: now_utc,
                actor: actor.to_owned(),
                detail: "Paid session time elapsed".to_owned(),
            });
            transitions.push(SessionTransition::Expired);
            return transitions;
        }

        // Fire warnings in descending threshold order if remaining time <= threshold * 60.
        let mut sorted = warning_thresholds_min.to_vec();
        sorted.sort_unstable_by(|a, b| b.cmp(a));
        sorted.dedup();

        for threshold in sorted {
            if threshold == 0 {
                continue;
            }
            let threshold_secs = i64::from(threshold) * 60;
            if remaining_secs <= threshold_secs && !self.triggered_warnings.contains(&threshold) {
                self.triggered_warnings.insert(threshold);
                self.status = SessionStatus::Warning;
                self.events.push(SessionEvent {
                    kind: SessionEventKind::WarningTriggered,
                    at_utc: now_utc,
                    actor: actor.to_owned(),
                    detail: format!("{threshold} minute(s) remaining"),
                });
                transitions.push(SessionTransition::WarningReached {
                    threshold_minutes: threshold,
                });
            }
        }

        transitions
    }

    /// Ends the session immediately. Idempotent for duplicate `command_id`.
    pub fn end(
        &mut self,
        command_id: CommandId,
        now_utc: OffsetDateTime,
        actor: impl Into<String>,
        reason: impl Into<String>,
    ) -> Result<bool, DomainError> {
        if self.applied_command_ids.contains(&command_id) {
            return Ok(false);
        }
        match self.status {
            SessionStatus::Active | SessionStatus::Warning | SessionStatus::Expired => {
                let reason = reason.into();
                self.status = SessionStatus::Ended;
                self.ended_at_utc = Some(now_utc);
                self.applied_command_ids.insert(command_id);
                self.events.push(SessionEvent {
                    kind: SessionEventKind::Ended,
                    at_utc: now_utc,
                    actor: actor.into(),
                    detail: reason,
                });
                Ok(true)
            }
            SessionStatus::Available | SessionStatus::Authorizing | SessionStatus::Ended => {
                Err(DomainError::InvalidTransition {
                    from: self.status,
                    action: "end",
                })
            }
        }
    }

    /// Returns remaining seconds clamped at `0`.
    #[must_use]
    pub fn remaining_seconds(&self, now_utc: OffsetDateTime) -> u64 {
        if !matches!(self.status, SessionStatus::Active | SessionStatus::Warning) {
            return 0;
        }
        let secs = (self.authorized_until_utc - now_utc).whole_seconds();
        u64::try_from(secs).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    #[test]
    fn session_lifecycle_start_warn_expire_extend_end() {
        let t0 = datetime!(2026-12-20 12:00:00 UTC);
        let dev = DeviceId::new();
        let adm = AdminId::new();
        let sid = SessionId::new();

        let mut sess = Session::start(
            sid,
            dev,
            DeviceStatus::Approved,
            adm,
            CommandId::new(),
            t0,
            15,
            250,
            "owner",
        )
        .expect("start");
        assert_eq!(sess.status, SessionStatus::Active);

        // At +10 min (5 min left), 10 and 5 min warnings fire.
        let t1 = t0 + Duration::minutes(10);
        let tr = sess.check_tick(t1, &[10, 5, 1], "scheduler");
        assert_eq!(
            tr,
            vec![
                SessionTransition::WarningReached {
                    threshold_minutes: 10
                },
                SessionTransition::WarningReached {
                    threshold_minutes: 5
                }
            ]
        );
        assert_eq!(sess.status, SessionStatus::Warning);

        // At +15 min, expires.
        let t2 = t0 + Duration::minutes(15);
        let tr2 = sess.check_tick(t2, &[10, 5, 1], "scheduler");
        assert_eq!(tr2, vec![SessionTransition::Expired]);
        assert_eq!(sess.status, SessionStatus::Expired);

        // Extend while expired adds from now_utc (t2 + 5 min).
        let t3 = t2 + Duration::minutes(5);
        let ext_cmd = CommandId::new();
        let applied = sess.extend(ext_cmd, t3, 30, 500, "owner").expect("extend");
        assert!(applied);
        assert_eq!(sess.status, SessionStatus::Active);
        assert_eq!(sess.authorized_until_utc, t3 + Duration::minutes(30));
        assert_eq!(sess.total_minutes, 45);
        assert_eq!(sess.total_paid_minor, 750);

        // Re-applying same ext_cmd is idempotent.
        let reapplied = sess
            .extend(ext_cmd, t3, 30, 500, "owner")
            .expect("idempotent");
        assert!(!reapplied);
        assert_eq!(sess.total_minutes, 45);

        // End session; cannot extend afterwards.
        sess.end(CommandId::new(), t3 + Duration::minutes(1), "owner", "done")
            .expect("end");
        assert_eq!(sess.status, SessionStatus::Ended);
        let err = sess
            .extend(
                CommandId::new(),
                t3 + Duration::minutes(2),
                10,
                100,
                "owner",
            )
            .expect_err("cannot extend ended");
        assert!(matches!(err, DomainError::InvalidTransition { .. }));
    }

    #[test]
    fn unapproved_device_cannot_start_session() {
        let t0 = datetime!(2026-12-20 12:00:00 UTC);
        for status in [
            DeviceStatus::PendingApproval,
            DeviceStatus::Disabled,
            DeviceStatus::Revoked,
        ] {
            let err = Session::start(
                SessionId::new(),
                DeviceId::new(),
                status,
                AdminId::new(),
                CommandId::new(),
                t0,
                30,
                500,
                "owner",
            )
            .expect_err("must reject unapproved");
            assert!(matches!(err, DomainError::DeviceNotApproved { .. }));
        }
    }
}
