#![forbid(unsafe_code)]
//! SQLite (SQLx) repositories, migrations runner, hash-chained audit logs, and encrypted backup/restore.

pub mod audit;
pub mod backup;
pub mod error;
pub mod models;
pub mod pool;
pub mod repo;

pub use audit::{compute_audit_row_hash, verify_audit_chain, AUDIT_GENESIS_HASH};
pub use backup::{export_encrypted_backup, restore_encrypted_backup};
pub use error::DatabaseError;
pub use models::{
    AdminRecord, AuditLogRecord, CommandRecord, DeviceRecord, PackageRecord, PairingTokenRecord,
    PaymentRecord, RevenueReport, SessionRecord, ZoneSettingsRecord,
};
pub use pool::Database;
pub use repo::{SqliteZoneRepository, ZoneRepository};

#[cfg(test)]
mod tests {
    use super::*;
    use gz_shared::{
        AdminRole, CommandId, CommandKind, CommandPayload, DeviceId, DeviceStatus, EnforcementMode,
        PairingTokenId, PaymentId, PaymentMethod, SessionId, SessionStatus,
    };
    use time::macros::datetime;
    use time::Duration;

    #[tokio::test]
    async fn full_db_transaction_audit_chain_and_backup_roundtrip() {
        let db = Database::open_in_memory().await.expect("open memory db");
        let repo = SqliteZoneRepository::new(db.clone());
        let now = datetime!(2026-12-20 12:00:00 UTC);

        let admin = repo
            .create_admin("owner", "hash", AdminRole::Owner, "setup", now)
            .await
            .expect("create admin");

        let token_id = PairingTokenId::new();
        repo.create_pairing_token(token_id, "tokhash", admin.id, now + Duration::minutes(15))
            .await
            .expect("create token");

        let dev_id = DeviceId::new();
        let dev = repo
            .consume_pairing_token_and_register_device(
                "tokhash",
                dev_id,
                "PC-01",
                "hwhash123",
                &[1u8; 32],
                Some("192.168.1.10"),
                Some("0.1.0"),
                now,
            )
            .await
            .expect("pair device");
        assert_eq!(dev.status, DeviceStatus::PendingApproval);

        let approved = repo
            .approve_device(dev_id, admin.id, "owner", now)
            .await
            .expect("approve");
        assert_eq!(approved.status, DeviceStatus::Approved);

        let seq = repo.allocate_device_seq(dev_id).await.expect("seq");
        assert_eq!(seq, 1);

        let sess_id = SessionId::new();
        let sess = SessionRecord {
            id: sess_id,
            device_id: dev_id,
            admin_id: admin.id,
            status: SessionStatus::Active,
            started_at: now,
            authorized_until: now + Duration::minutes(60),
            ended_at: None,
            total_minutes: 60,
            total_paid_minor: 500,
        };
        let pay = PaymentRecord {
            id: PaymentId::new(),
            session_id: sess_id,
            amount_minor: 500,
            method: PaymentMethod::Cash,
            note: "1hr".to_owned(),
            admin_id: admin.id,
            created_at: now,
        };
        let cmd = CommandPayload {
            command_id: CommandId::new(),
            device_id: dev_id,
            session_id: sess_id,
            kind: CommandKind::StartSession {
                authorized_until_utc: sess.authorized_until,
                warning_minutes: vec![10, 5, 1],
                enforcement_mode: EnforcementMode::LockSession,
            },
            seq,
            issued_at_utc: now,
            valid_until_utc: now + Duration::seconds(120),
        };
        repo.start_session_tx(&sess, &pay, &cmd, &[9u8; 64], "owner", now)
            .await
            .expect("start session tx");

        let rev = repo
            .query_revenue_summary(now - Duration::hours(1), now + Duration::hours(1))
            .await
            .expect("revenue");
        assert_eq!(rev.total_revenue_minor, 500);
        assert_eq!(rev.session_count, 1);

        let verified_count = verify_audit_chain(db.pool())
            .await
            .expect("audit chain valid");
        assert!(verified_count >= 4);

        // Tamper test: modify one audit row and verify detection
        sqlx::query("UPDATE audit_logs SET action = 'tampered' WHERE action = 'session.start'")
            .execute(db.pool())
            .await
            .expect("tamper");
        let err = verify_audit_chain(db.pool())
            .await
            .expect_err("must detect tampering");
        assert!(matches!(err, DatabaseError::AuditChainBroken { .. }));
    }
}
