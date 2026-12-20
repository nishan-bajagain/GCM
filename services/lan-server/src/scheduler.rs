//! Deterministic 1-second session scheduler for warning thresholds and expiry transitions.

use std::sync::Arc;
use std::time::Duration;

use gz_database::ZoneRepository;
use gz_domain::SessionTransition;
use gz_shared::{CommandKind, OwnerWsEvent, SessionStatus, SessionSummary};
use time::OffsetDateTime;

use crate::state::AppState;

/// Runs a 1 Hz loop evaluating open sessions for warning thresholds and expiry.
pub async fn run_scheduler(state: Arc<AppState>) {
    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    loop {
        ticker.tick().await;
        if let Err(err) = tick_once(&state).await {
            tracing::warn!(error = %err, "scheduler tick error");
        }
    }
}

/// Evaluates all open sessions once at the current UTC timestamp (exposed for deterministic tests).
pub async fn tick_once(state: &Arc<AppState>) -> anyhow::Result<()> {
    let now = OffsetDateTime::now_utc();
    let settings = state.repo.get_zone_settings().await?;
    let thresholds = settings.pricing.warning_minutes.clone();

    let mut transitions_to_persist = Vec::new();
    {
        let mut live = state.live_sessions.write().await;
        for sess in live.values_mut() {
            let tr = sess.check_tick(now, &thresholds, "scheduler");
            if !tr.is_empty() {
                transitions_to_persist.push((
                    sess.id,
                    sess.device_id,
                    sess.admin_id,
                    sess.status,
                    sess.started_at_utc,
                    sess.authorized_until_utc,
                    sess.total_minutes,
                    sess.total_paid_minor,
                    tr,
                ));
            }
        }
    }

    for (
        session_id,
        device_id,
        admin_id,
        new_status,
        started_at_utc,
        authorized_until_utc,
        total_minutes,
        total_paid_minor,
        tr_list,
    ) in transitions_to_persist
    {
        for tr in tr_list {
            match tr {
                SessionTransition::WarningReached { threshold_minutes } => {
                    let detail =
                        serde_json::json!({ "remaining_minutes": threshold_minutes }).to_string();
                    state
                        .repo
                        .transition_session_status_tx(
                            session_id,
                            SessionStatus::Warning,
                            None,
                            "warning",
                            &detail,
                            "scheduler",
                            now,
                        )
                        .await?;
                    let seq = state.repo.allocate_device_seq(device_id).await?;
                    let _ = state
                        .dispatch_signed_command(
                            device_id,
                            session_id,
                            CommandKind::WarnThreshold {
                                remaining_minutes: threshold_minutes,
                            },
                            seq,
                            now,
                        )
                        .await?;
                }
                SessionTransition::Expired => {
                    state
                        .repo
                        .transition_session_status_tx(
                            session_id,
                            SessionStatus::Expired,
                            None,
                            "expired",
                            "{}",
                            "scheduler",
                            now,
                        )
                        .await?;
                }
            }
        }

        state.notify_owners(OwnerWsEvent::SessionUpdated(SessionSummary {
            id: session_id,
            device_id,
            admin_id,
            status: new_status,
            started_at_utc,
            authorized_until_utc,
            total_minutes,
            total_paid_minor,
        }));
    }

    Ok(())
}
