//! Property-based tests for the domain session state machine and pricing rules.

use gz_domain::{calculate_price, PricingConfig, RoundingRule, Session};
use gz_shared::{AdminId, CommandId, DeviceId, DeviceStatus, SessionId, SessionStatus};
use proptest::prelude::*;
use time::macros::datetime;
use time::Duration;

#[derive(Debug, Clone)]
enum Action {
    Extend { minutes: u32, paid: i64, dup: bool },
    Tick { secs: i64 },
    End,
}

fn action_strategy() -> impl Strategy<Value = Action> {
    prop_oneof![
        (1u32..=180, 0i64..=10_000, any::<bool>())
            .prop_map(|(minutes, paid, dup)| { Action::Extend { minutes, paid, dup } }),
        (1i64..=3600).prop_map(|secs| Action::Tick { secs }),
        Just(Action::End),
    ]
}

proptest! {
    #[test]
    fn session_invariants_hold_under_arbitrary_sequences(
        init_minutes in 1u32..=240,
        init_paid in 0i64..=10_000,
        actions in proptest::collection::vec(action_strategy(), 1..40),
    ) {
        let mut now = datetime!(2026-12-20 10:00:00 UTC);
        let mut sess = Session::start(
            SessionId::new(),
            DeviceId::new(),
            DeviceStatus::Approved,
            AdminId::new(),
            CommandId::new(),
            now,
            init_minutes,
            init_paid,
            "owner",
        ).expect("valid start");

        let mut last_ext_cmd: Option<CommandId> = None;

        for action in actions {
            let prev_minutes = sess.total_minutes;
            let prev_paid = sess.total_paid_minor;
            let was_ended = sess.status == SessionStatus::Ended;

            match action {
                Action::Extend { minutes, paid, dup } => {
                    let cmd = if dup {
                        last_ext_cmd.unwrap_or_default()
                    } else {
                        CommandId::new()
                    };
                    let res = sess.extend(cmd, now, minutes, paid, "owner");
                    if was_ended {
                        prop_assert!(res.is_err());
                    } else if dup && last_ext_cmd.is_some() {
                        prop_assert_eq!(res.expect("dup ok"), false);
                        prop_assert_eq!(sess.total_minutes, prev_minutes);
                        prop_assert_eq!(sess.total_paid_minor, prev_paid);
                    } else {
                        prop_assert_eq!(res.expect("extend ok"), true);
                        last_ext_cmd = Some(cmd);
                        prop_assert!(sess.total_minutes >= prev_minutes);
                        prop_assert!(sess.total_paid_minor >= prev_paid);
                    }
                }
                Action::Tick { secs } => {
                    now += Duration::seconds(secs);
                    let _ = sess.check_tick(now, &[10, 5, 1], "scheduler");
                    if was_ended {
                        prop_assert_eq!(sess.status, SessionStatus::Ended);
                    }
                }
                Action::End => {
                    let res = sess.end(CommandId::new(), now, "owner", "done");
                    if was_ended {
                        prop_assert!(res.is_err());
                    } else {
                        prop_assert_eq!(res.expect("end ok"), true);
                        prop_assert_eq!(sess.status, SessionStatus::Ended);
                    }
                }
            }

            prop_assert!(sess.total_minutes >= prev_minutes);
            prop_assert!(sess.total_paid_minor >= prev_paid);
        }
    }

    #[test]
    fn pricing_is_non_negative_and_monotonic(
        m1 in 1u32..=500,
        delta in 0u32..=500,
        hourly in 0i64..=100_000,
        tax_bps in 0u16..=3000,
        discount_bps in 0u16..=5000,
    ) {
        let m2 = m1 + delta;
        let cfg = PricingConfig {
            currency: "USD".to_owned(),
            hourly_rate_minor: hourly,
            rounding_rule: RoundingRule::RoundUp5Min,
            tax_rate_bps: tax_bps,
            default_discount_bps: discount_bps,
            warning_minutes: vec![10, 5, 1],
        };
        let q1 = calculate_price(m1, &cfg, None).expect("q1");
        let q2 = calculate_price(m2, &cfg, None).expect("q2");
        prop_assert!(q1.total_minor >= 0);
        prop_assert!(q2.total_minor >= q1.total_minor);
    }
}
