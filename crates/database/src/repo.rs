//! Repository trait and SQLite implementation for GamingZone Manager.

use std::str::FromStr;

use async_trait::async_trait;
use gz_shared::{
    AdminId, AdminRole, CommandId, CommandPayload, DeviceId, DeviceStatus, EnforcementMode,
    PackageId, PairingTokenId, PaymentId, PaymentMethod, SessionId, SessionStatus,
};
use sqlx::Row;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::audit::append_audit_tx;
use crate::error::DatabaseError;
use crate::models::{
    rounding_from_str, rounding_to_str, AdminRecord, AuditLogRecord, DeviceRecord, PackageRecord,
    PaymentRecord, RevenueReport, SessionRecord, ZoneSettingsRecord,
};
use crate::pool::Database;

fn fmt_time(dt: OffsetDateTime) -> Result<String, DatabaseError> {
    dt.format(&Rfc3339)
        .map_err(|e| DatabaseError::TimeFormat(e.to_string()))
}

fn parse_time(s: &str) -> Result<OffsetDateTime, DatabaseError> {
    OffsetDateTime::parse(s, &Rfc3339).map_err(|e| DatabaseError::TimeFormat(e.to_string()))
}

fn role_to_str(role: AdminRole) -> &'static str {
    match role {
        AdminRole::Owner => "owner",
        AdminRole::Manager => "manager",
        AdminRole::Cashier => "cashier",
    }
}

fn role_from_str(s: &str) -> AdminRole {
    match s {
        "owner" => AdminRole::Owner,
        "manager" => AdminRole::Manager,
        _ => AdminRole::Cashier,
    }
}

fn device_status_to_str(s: DeviceStatus) -> &'static str {
    match s {
        DeviceStatus::PendingApproval => "pending_approval",
        DeviceStatus::Approved => "approved",
        DeviceStatus::Disabled => "disabled",
        DeviceStatus::Revoked => "revoked",
    }
}

fn device_status_from_str(s: &str) -> DeviceStatus {
    match s {
        "approved" => DeviceStatus::Approved,
        "disabled" => DeviceStatus::Disabled,
        "revoked" => DeviceStatus::Revoked,
        _ => DeviceStatus::PendingApproval,
    }
}

fn session_status_to_str(s: SessionStatus) -> &'static str {
    match s {
        SessionStatus::Available => "available",
        SessionStatus::Authorizing => "authorizing",
        SessionStatus::Active => "active",
        SessionStatus::Warning => "warning",
        SessionStatus::Expired => "expired",
        SessionStatus::Ended => "ended",
    }
}

fn session_status_from_str(s: &str) -> SessionStatus {
    match s {
        "available" => SessionStatus::Available,
        "authorizing" => SessionStatus::Authorizing,
        "active" => SessionStatus::Active,
        "warning" => SessionStatus::Warning,
        "expired" => SessionStatus::Expired,
        _ => SessionStatus::Ended,
    }
}

fn payment_method_to_str(m: PaymentMethod) -> &'static str {
    match m {
        PaymentMethod::Cash => "cash",
        PaymentMethod::Card => "card",
        PaymentMethod::Transfer => "transfer",
        PaymentMethod::Other => "other",
    }
}

fn payment_method_from_str(s: &str) -> PaymentMethod {
    match s {
        "cash" => PaymentMethod::Cash,
        "card" => PaymentMethod::Card,
        "transfer" => PaymentMethod::Transfer,
        _ => PaymentMethod::Other,
    }
}

fn enforcement_to_str(m: EnforcementMode) -> &'static str {
    match m {
        EnforcementMode::OverlayOnly => "overlay_only",
        EnforcementMode::LockSession => "lock_session",
        EnforcementMode::DisconnectSession => "disconnect_session",
    }
}

fn enforcement_from_str(s: &str) -> EnforcementMode {
    match s {
        "overlay_only" => EnforcementMode::OverlayOnly,
        "disconnect_session" => EnforcementMode::DisconnectSession,
        _ => EnforcementMode::LockSession,
    }
}

/// Abstract storage repository trait so the backend can be swapped if needed.
#[async_trait]
pub trait ZoneRepository: Send + Sync {
    /// Creates a new admin user and logs an audit entry.
    async fn create_admin(
        &self,
        username: &str,
        password_hash: &str,
        role: AdminRole,
        actor: &str,
        now: OffsetDateTime,
    ) -> Result<AdminRecord, DatabaseError>;

    /// Fetches an admin by username.
    async fn get_admin_by_username(
        &self,
        username: &str,
    ) -> Result<Option<AdminRecord>, DatabaseError>;

    /// Lists all admin accounts.
    async fn list_admins(&self) -> Result<Vec<AdminRecord>, DatabaseError>;

    /// Records last login time for an admin.
    async fn update_admin_last_login(
        &self,
        admin_id: AdminId,
        now: OffsetDateTime,
    ) -> Result<(), DatabaseError>;

    /// Enables or disables an admin account.
    async fn set_admin_disabled(
        &self,
        admin_id: AdminId,
        disabled: bool,
        actor: &str,
        now: OffsetDateTime,
    ) -> Result<(), DatabaseError>;

    /// Stores a new single-use pairing token hash.
    async fn create_pairing_token(
        &self,
        id: PairingTokenId,
        token_hash: &str,
        created_by: AdminId,
        expires_at: OffsetDateTime,
    ) -> Result<(), DatabaseError>;

    /// Validates and consumes a single-use pairing token, registering the device as `PendingApproval`.
    #[allow(clippy::too_many_arguments)]
    async fn consume_pairing_token_and_register_device(
        &self,
        token_hash: &str,
        device_id: DeviceId,
        device_name: &str,
        hw_hash: &str,
        public_key: &[u8],
        ip: Option<&str>,
        client_version: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<DeviceRecord, DatabaseError>;

    /// Approves a pending device.
    async fn approve_device(
        &self,
        device_id: DeviceId,
        approved_by: AdminId,
        actor: &str,
        now: OffsetDateTime,
    ) -> Result<DeviceRecord, DatabaseError>;

    /// Updates a device's status (e.g. `Disabled`, `Revoked`, `Approved`).
    async fn set_device_status(
        &self,
        device_id: DeviceId,
        status: DeviceStatus,
        actor: &str,
        now: OffsetDateTime,
    ) -> Result<(), DatabaseError>;

    /// Renames a device.
    async fn rename_device(
        &self,
        device_id: DeviceId,
        new_name: &str,
        actor: &str,
        now: OffsetDateTime,
    ) -> Result<(), DatabaseError>;

    /// Updates heartbeat metadata on a device.
    async fn update_device_heartbeat(
        &self,
        device_id: DeviceId,
        ip: Option<&str>,
        client_version: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<(), DatabaseError>;

    /// Fetches a device by ID.
    async fn get_device(&self, device_id: DeviceId) -> Result<Option<DeviceRecord>, DatabaseError>;

    /// Lists all devices.
    async fn list_devices(&self) -> Result<Vec<DeviceRecord>, DatabaseError>;

    /// Allocates the next monotonic command sequence number for a device.
    async fn allocate_device_seq(&self, device_id: DeviceId) -> Result<u64, DatabaseError>;

    /// Lists packages (optionally only active ones).
    async fn list_packages(&self, active_only: bool) -> Result<Vec<PackageRecord>, DatabaseError>;

    /// Creates or updates a package.
    async fn upsert_package(
        &self,
        pkg: &PackageRecord,
        actor: &str,
        now: OffsetDateTime,
    ) -> Result<(), DatabaseError>;

    /// Loads typed zone settings (falling back to defaults for unset keys).
    async fn get_zone_settings(&self) -> Result<ZoneSettingsRecord, DatabaseError>;

    /// Saves typed zone settings.
    async fn update_zone_settings(
        &self,
        settings: &ZoneSettingsRecord,
        actor: &str,
        now: OffsetDateTime,
    ) -> Result<(), DatabaseError>;

    /// Transactionally starts a session, records payment, stores signed command, and logs audit.
    #[allow(clippy::too_many_arguments)]
    async fn start_session_tx(
        &self,
        session: &SessionRecord,
        payment: &PaymentRecord,
        command_payload: &CommandPayload,
        signature: &[u8],
        actor: &str,
        now: OffsetDateTime,
    ) -> Result<(), DatabaseError>;

    /// Transactionally extends a session, records payment, stores signed command, and logs audit.
    #[allow(clippy::too_many_arguments)]
    async fn extend_session_tx(
        &self,
        session_id: SessionId,
        new_authorized_until: OffsetDateTime,
        added_minutes: u32,
        payment: &PaymentRecord,
        command_payload: &CommandPayload,
        signature: &[u8],
        actor: &str,
        now: OffsetDateTime,
    ) -> Result<SessionRecord, DatabaseError>;

    /// Updates session status (e.g. `Warning`, `Expired`, `Ended`) and logs a session event.
    #[allow(clippy::too_many_arguments)]
    async fn transition_session_status_tx(
        &self,
        session_id: SessionId,
        new_status: SessionStatus,
        ended_at: Option<OffsetDateTime>,
        event_kind: &str,
        detail_json: &str,
        actor: &str,
        now: OffsetDateTime,
    ) -> Result<(), DatabaseError>;

    /// Marks a command as acknowledged by the device.
    async fn mark_command_acked(
        &self,
        command_id: CommandId,
        status: &str,
        now: OffsetDateTime,
    ) -> Result<(), DatabaseError>;

    /// Lists all sessions that are not `Ended` (for scheduler & dashboard).
    async fn list_open_sessions(&self) -> Result<Vec<SessionRecord>, DatabaseError>;

    /// Fetches a session by ID.
    async fn get_session(
        &self,
        session_id: SessionId,
    ) -> Result<Option<SessionRecord>, DatabaseError>;

    /// Queries payments within `[from_utc, to_utc]`.
    async fn query_payments_range(
        &self,
        from_utc: OffsetDateTime,
        to_utc: OffsetDateTime,
    ) -> Result<Vec<PaymentRecord>, DatabaseError>;

    /// Computes aggregated revenue summary within `[from_utc, to_utc]`.
    async fn query_revenue_summary(
        &self,
        from_utc: OffsetDateTime,
        to_utc: OffsetDateTime,
    ) -> Result<RevenueReport, DatabaseError>;

    /// Queries recent audit log entries (newest first).
    async fn query_audit_logs(&self, limit: u32) -> Result<Vec<AuditLogRecord>, DatabaseError>;

    /// Appends a standalone audit log entry.
    async fn append_audit(
        &self,
        actor: &str,
        action: &str,
        target: &str,
        detail_json: &str,
        now: OffsetDateTime,
    ) -> Result<AuditLogRecord, DatabaseError>;
}

/// SQLite-backed implementation of [`ZoneRepository`].
#[derive(Debug, Clone)]
pub struct SqliteZoneRepository {
    db: Database,
}

impl SqliteZoneRepository {
    /// Wraps a [`Database`] pool.
    #[must_use]
    pub const fn new(db: Database) -> Self {
        Self { db }
    }

    /// Returns a reference to the inner [`Database`].
    #[must_use]
    pub const fn db(&self) -> &Database {
        &self.db
    }
}

#[async_trait]
impl ZoneRepository for SqliteZoneRepository {
    async fn create_admin(
        &self,
        username: &str,
        password_hash: &str,
        role: AdminRole,
        actor: &str,
        now: OffsetDateTime,
    ) -> Result<AdminRecord, DatabaseError> {
        let id = AdminId::new();
        let now_str = fmt_time(now)?;
        let mut tx = self.db.pool().begin().await?;

        sqlx::query(
            "INSERT INTO admins (id, username, password_hash, role, disabled, created_at)
             VALUES (?1, ?2, ?3, ?4, 0, ?5)",
        )
        .bind(id.to_string())
        .bind(username)
        .bind(password_hash)
        .bind(role_to_str(role))
        .bind(&now_str)
        .execute(&mut *tx)
        .await?;

        let detail =
            serde_json::json!({ "username": username, "role": role_to_str(role) }).to_string();
        append_audit_tx(
            &mut tx,
            actor,
            "admin.create",
            &id.to_string(),
            &detail,
            now,
        )
        .await?;
        tx.commit().await?;

        Ok(AdminRecord {
            id,
            username: username.to_owned(),
            password_hash: password_hash.to_owned(),
            role,
            disabled: false,
            created_at: now,
            last_login_at: None,
        })
    }

    async fn get_admin_by_username(
        &self,
        username: &str,
    ) -> Result<Option<AdminRecord>, DatabaseError> {
        let row = sqlx::query(
            "SELECT id, username, password_hash, role, disabled, created_at, last_login_at
             FROM admins WHERE username = ?1",
        )
        .bind(username)
        .fetch_optional(self.db.pool())
        .await?;

        let Some(row) = row else {
            return Ok(None);
        };
        let id_str: String = row.get("id");
        let id =
            AdminId::from_str(&id_str).map_err(|e| DatabaseError::TimeFormat(e.to_string()))?;
        let last_login_str: Option<String> = row.get("last_login_at");

        Ok(Some(AdminRecord {
            id,
            username: row.get("username"),
            password_hash: row.get("password_hash"),
            role: role_from_str(row.get("role")),
            disabled: row.get::<i64, _>("disabled") != 0,
            created_at: parse_time(row.get("created_at"))?,
            last_login_at: last_login_str.as_deref().map(parse_time).transpose()?,
        }))
    }

    async fn list_admins(&self) -> Result<Vec<AdminRecord>, DatabaseError> {
        let rows = sqlx::query(
            "SELECT id, username, password_hash, role, disabled, created_at, last_login_at
             FROM admins ORDER BY username ASC",
        )
        .fetch_all(self.db.pool())
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let id_str: String = row.get("id");
            let id =
                AdminId::from_str(&id_str).map_err(|e| DatabaseError::TimeFormat(e.to_string()))?;
            let last_login_str: Option<String> = row.get("last_login_at");
            out.push(AdminRecord {
                id,
                username: row.get("username"),
                password_hash: row.get("password_hash"),
                role: role_from_str(row.get("role")),
                disabled: row.get::<i64, _>("disabled") != 0,
                created_at: parse_time(row.get("created_at"))?,
                last_login_at: last_login_str.as_deref().map(parse_time).transpose()?,
            });
        }
        Ok(out)
    }

    async fn update_admin_last_login(
        &self,
        admin_id: AdminId,
        now: OffsetDateTime,
    ) -> Result<(), DatabaseError> {
        sqlx::query("UPDATE admins SET last_login_at = ?1 WHERE id = ?2")
            .bind(fmt_time(now)?)
            .bind(admin_id.to_string())
            .execute(self.db.pool())
            .await?;
        Ok(())
    }

    async fn set_admin_disabled(
        &self,
        admin_id: AdminId,
        disabled: bool,
        actor: &str,
        now: OffsetDateTime,
    ) -> Result<(), DatabaseError> {
        let mut tx = self.db.pool().begin().await?;
        let res = sqlx::query("UPDATE admins SET disabled = ?1 WHERE id = ?2")
            .bind(i64::from(disabled))
            .bind(admin_id.to_string())
            .execute(&mut *tx)
            .await?;
        if res.rows_affected() == 0 {
            return Err(DatabaseError::NotFound(admin_id.to_string()));
        }
        let detail = serde_json::json!({ "disabled": disabled }).to_string();
        append_audit_tx(
            &mut tx,
            actor,
            "admin.set_disabled",
            &admin_id.to_string(),
            &detail,
            now,
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn create_pairing_token(
        &self,
        id: PairingTokenId,
        token_hash: &str,
        created_by: AdminId,
        expires_at: OffsetDateTime,
    ) -> Result<(), DatabaseError> {
        sqlx::query(
            "INSERT INTO pairing_tokens (id, token_hash, created_by, expires_at)
             VALUES (?1, ?2, ?3, ?4)",
        )
        .bind(id.to_string())
        .bind(token_hash)
        .bind(created_by.to_string())
        .bind(fmt_time(expires_at)?)
        .execute(self.db.pool())
        .await?;
        Ok(())
    }

    async fn consume_pairing_token_and_register_device(
        &self,
        token_hash: &str,
        device_id: DeviceId,
        device_name: &str,
        hw_hash: &str,
        public_key: &[u8],
        ip: Option<&str>,
        client_version: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<DeviceRecord, DatabaseError> {
        let mut tx = self.db.pool().begin().await?;

        let token_row =
            sqlx::query("SELECT id, expires_at, used_at FROM pairing_tokens WHERE token_hash = ?1")
                .bind(token_hash)
                .fetch_optional(&mut *tx)
                .await?;

        let Some(token_row) = token_row else {
            return Err(DatabaseError::InvalidPairingToken);
        };
        let used_at: Option<String> = token_row.get("used_at");
        if used_at.is_some() {
            return Err(DatabaseError::InvalidPairingToken);
        }
        let expires_at = parse_time(token_row.get("expires_at"))?;
        if now > expires_at {
            return Err(DatabaseError::InvalidPairingToken);
        }

        let now_str = fmt_time(now)?;
        sqlx::query(
            "INSERT INTO devices (id, name, hw_hash, public_key, status, last_cmd_seq, last_seen_at, last_ip, client_version, created_at)
             VALUES (?1, ?2, ?3, ?4, 'pending_approval', 0, ?5, ?6, ?7, ?5)
             ON CONFLICT(hw_hash) DO UPDATE SET
                name = excluded.name,
                public_key = excluded.public_key,
                status = 'pending_approval',
                last_seen_at = excluded.last_seen_at,
                last_ip = excluded.last_ip,
                client_version = excluded.client_version",
        )
        .bind(device_id.to_string())
        .bind(device_name)
        .bind(hw_hash)
        .bind(public_key)
        .bind(&now_str)
        .bind(ip)
        .bind(client_version)
        .execute(&mut *tx)
        .await?;

        let actual_row = sqlx::query(
            "SELECT id, name, hw_hash, public_key, status, last_cmd_seq, last_seen_at, last_ip, client_version, created_at, approved_by
             FROM devices WHERE hw_hash = ?1",
        )
        .bind(hw_hash)
        .fetch_one(&mut *tx)
        .await?;

        let actual_id_str: String = actual_row.get("id");
        let actual_id = DeviceId::from_str(&actual_id_str)
            .map_err(|e| DatabaseError::TimeFormat(e.to_string()))?;

        let token_id: String = token_row.get("id");
        sqlx::query("UPDATE pairing_tokens SET used_at = ?1, used_by_device = ?2 WHERE id = ?3")
            .bind(&now_str)
            .bind(&actual_id_str)
            .bind(&token_id)
            .execute(&mut *tx)
            .await?;

        let detail = serde_json::json!({ "name": device_name, "ip": ip }).to_string();
        append_audit_tx(
            &mut tx,
            "pairing",
            "device.pair_requested",
            &actual_id_str,
            &detail,
            now,
        )
        .await?;

        tx.commit().await?;

        Ok(DeviceRecord {
            id: actual_id,
            name: actual_row.get("name"),
            hw_hash: actual_row.get("hw_hash"),
            public_key: actual_row.get("public_key"),
            status: device_status_from_str(actual_row.get("status")),
            last_cmd_seq: u64::try_from(actual_row.get::<i64, _>("last_cmd_seq")).unwrap_or(0),
            last_seen_at: Some(now),
            last_ip: actual_row.get("last_ip"),
            client_version: actual_row.get("client_version"),
            created_at: parse_time(actual_row.get("created_at"))?,
            approved_by: None,
        })
    }

    async fn approve_device(
        &self,
        device_id: DeviceId,
        approved_by: AdminId,
        actor: &str,
        now: OffsetDateTime,
    ) -> Result<DeviceRecord, DatabaseError> {
        let mut tx = self.db.pool().begin().await?;
        let res =
            sqlx::query("UPDATE devices SET status = 'approved', approved_by = ?1 WHERE id = ?2")
                .bind(approved_by.to_string())
                .bind(device_id.to_string())
                .execute(&mut *tx)
                .await?;
        if res.rows_affected() == 0 {
            return Err(DatabaseError::NotFound(device_id.to_string()));
        }
        append_audit_tx(
            &mut tx,
            actor,
            "device.approve",
            &device_id.to_string(),
            "{}",
            now,
        )
        .await?;
        tx.commit().await?;

        self.get_device(device_id)
            .await?
            .ok_or_else(|| DatabaseError::NotFound(device_id.to_string()))
    }

    async fn set_device_status(
        &self,
        device_id: DeviceId,
        status: DeviceStatus,
        actor: &str,
        now: OffsetDateTime,
    ) -> Result<(), DatabaseError> {
        let mut tx = self.db.pool().begin().await?;
        let status_str = device_status_to_str(status);
        let res = sqlx::query("UPDATE devices SET status = ?1 WHERE id = ?2")
            .bind(status_str)
            .bind(device_id.to_string())
            .execute(&mut *tx)
            .await?;
        if res.rows_affected() == 0 {
            return Err(DatabaseError::NotFound(device_id.to_string()));
        }
        let detail = serde_json::json!({ "status": status_str }).to_string();
        append_audit_tx(
            &mut tx,
            actor,
            "device.set_status",
            &device_id.to_string(),
            &detail,
            now,
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn rename_device(
        &self,
        device_id: DeviceId,
        new_name: &str,
        actor: &str,
        now: OffsetDateTime,
    ) -> Result<(), DatabaseError> {
        let mut tx = self.db.pool().begin().await?;
        let res = sqlx::query("UPDATE devices SET name = ?1 WHERE id = ?2")
            .bind(new_name)
            .bind(device_id.to_string())
            .execute(&mut *tx)
            .await?;
        if res.rows_affected() == 0 {
            return Err(DatabaseError::NotFound(device_id.to_string()));
        }
        let detail = serde_json::json!({ "name": new_name }).to_string();
        append_audit_tx(
            &mut tx,
            actor,
            "device.rename",
            &device_id.to_string(),
            &detail,
            now,
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn update_device_heartbeat(
        &self,
        device_id: DeviceId,
        ip: Option<&str>,
        client_version: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<(), DatabaseError> {
        sqlx::query(
            "UPDATE devices SET last_seen_at = ?1, last_ip = COALESCE(?2, last_ip), client_version = COALESCE(?3, client_version) WHERE id = ?4",
        )
        .bind(fmt_time(now)?)
        .bind(ip)
        .bind(client_version)
        .bind(device_id.to_string())
        .execute(self.db.pool())
        .await?;
        Ok(())
    }

    async fn get_device(&self, device_id: DeviceId) -> Result<Option<DeviceRecord>, DatabaseError> {
        let row = sqlx::query(
            "SELECT id, name, hw_hash, public_key, status, last_cmd_seq, last_seen_at, last_ip, client_version, created_at, approved_by
             FROM devices WHERE id = ?1",
        )
        .bind(device_id.to_string())
        .fetch_optional(self.db.pool())
        .await?;

        row.map(row_to_device).transpose()
    }

    async fn list_devices(&self) -> Result<Vec<DeviceRecord>, DatabaseError> {
        let rows = sqlx::query(
            "SELECT id, name, hw_hash, public_key, status, last_cmd_seq, last_seen_at, last_ip, client_version, created_at, approved_by
             FROM devices ORDER BY name ASC",
        )
        .fetch_all(self.db.pool())
        .await?;

        rows.into_iter().map(row_to_device).collect()
    }

    async fn allocate_device_seq(&self, device_id: DeviceId) -> Result<u64, DatabaseError> {
        let row = sqlx::query(
            "UPDATE devices SET last_cmd_seq = last_cmd_seq + 1 WHERE id = ?1 RETURNING last_cmd_seq",
        )
        .bind(device_id.to_string())
        .fetch_optional(self.db.pool())
        .await?;

        let Some(row) = row else {
            return Err(DatabaseError::NotFound(device_id.to_string()));
        };
        Ok(u64::try_from(row.get::<i64, _>("last_cmd_seq")).unwrap_or(1))
    }

    async fn list_packages(&self, active_only: bool) -> Result<Vec<PackageRecord>, DatabaseError> {
        let sql = if active_only {
            "SELECT id, name, minutes, price_minor, active FROM packages WHERE active = 1 ORDER BY minutes ASC"
        } else {
            "SELECT id, name, minutes, price_minor, active FROM packages ORDER BY minutes ASC"
        };
        let rows = sqlx::query(sql).fetch_all(self.db.pool()).await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let id_str: String = row.get("id");
            out.push(PackageRecord {
                id: PackageId::from_str(&id_str)
                    .map_err(|e| DatabaseError::TimeFormat(e.to_string()))?,
                name: row.get("name"),
                minutes: u32::try_from(row.get::<i64, _>("minutes")).unwrap_or(0),
                price_minor: row.get("price_minor"),
                active: row.get::<i64, _>("active") != 0,
            });
        }
        Ok(out)
    }

    async fn upsert_package(
        &self,
        pkg: &PackageRecord,
        actor: &str,
        now: OffsetDateTime,
    ) -> Result<(), DatabaseError> {
        let mut tx = self.db.pool().begin().await?;
        sqlx::query(
            "INSERT INTO packages (id, name, minutes, price_minor, active)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                minutes = excluded.minutes,
                price_minor = excluded.price_minor,
                active = excluded.active",
        )
        .bind(pkg.id.to_string())
        .bind(&pkg.name)
        .bind(i64::from(pkg.minutes))
        .bind(pkg.price_minor)
        .bind(i64::from(pkg.active))
        .execute(&mut *tx)
        .await?;

        let detail = serde_json::to_string(pkg)?;
        append_audit_tx(
            &mut tx,
            actor,
            "package.upsert",
            &pkg.id.to_string(),
            &detail,
            now,
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn get_zone_settings(&self) -> Result<ZoneSettingsRecord, DatabaseError> {
        let rows = sqlx::query("SELECT key, value FROM zone_settings")
            .fetch_all(self.db.pool())
            .await?;
        let mut cfg = ZoneSettingsRecord::default();
        for row in rows {
            let key: String = row.get("key");
            let val: String = row.get("value");
            match key.as_str() {
                "zone_name" => cfg.zone_name = val,
                "currency" => cfg.pricing.currency = val,
                "hourly_rate_minor" => {
                    if let Ok(v) = val.parse::<i64>() {
                        cfg.pricing.hourly_rate_minor = v;
                    }
                }
                "rounding_rule" => cfg.pricing.rounding_rule = rounding_from_str(&val),
                "tax_rate_bps" => {
                    if let Ok(v) = val.parse::<u16>() {
                        cfg.pricing.tax_rate_bps = v;
                    }
                }
                "default_discount_bps" => {
                    if let Ok(v) = val.parse::<u16>() {
                        cfg.pricing.default_discount_bps = v;
                    }
                }
                "warning_minutes" => {
                    if let Ok(v) = serde_json::from_str::<Vec<u16>>(&val) {
                        cfg.pricing.warning_minutes = v;
                    }
                }
                "enforcement_mode" => cfg.enforcement_mode = enforcement_from_str(&val),
                "heartbeat_interval_secs" => {
                    if let Ok(v) = val.parse::<u16>() {
                        cfg.heartbeat_interval_secs = v;
                    }
                }
                _ => {}
            }
        }
        Ok(cfg)
    }

    async fn update_zone_settings(
        &self,
        settings: &ZoneSettingsRecord,
        actor: &str,
        now: OffsetDateTime,
    ) -> Result<(), DatabaseError> {
        let mut tx = self.db.pool().begin().await?;
        let pairs = [
            ("zone_name", settings.zone_name.clone()),
            ("currency", settings.pricing.currency.clone()),
            (
                "hourly_rate_minor",
                settings.pricing.hourly_rate_minor.to_string(),
            ),
            (
                "rounding_rule",
                rounding_to_str(settings.pricing.rounding_rule).to_owned(),
            ),
            ("tax_rate_bps", settings.pricing.tax_rate_bps.to_string()),
            (
                "default_discount_bps",
                settings.pricing.default_discount_bps.to_string(),
            ),
            (
                "warning_minutes",
                serde_json::to_string(&settings.pricing.warning_minutes)?,
            ),
            (
                "enforcement_mode",
                enforcement_to_str(settings.enforcement_mode).to_owned(),
            ),
            (
                "heartbeat_interval_secs",
                settings.heartbeat_interval_secs.to_string(),
            ),
        ];

        for (k, v) in pairs {
            sqlx::query(
                "INSERT INTO zone_settings (key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            )
            .bind(k)
            .bind(v)
            .execute(&mut *tx)
            .await?;
        }

        let detail = serde_json::to_string(settings)?;
        append_audit_tx(
            &mut tx,
            actor,
            "settings.update",
            "zone_settings",
            &detail,
            now,
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn start_session_tx(
        &self,
        session: &SessionRecord,
        payment: &PaymentRecord,
        command_payload: &CommandPayload,
        signature: &[u8],
        actor: &str,
        now: OffsetDateTime,
    ) -> Result<(), DatabaseError> {
        let mut tx = self.db.pool().begin().await?;

        sqlx::query(
            "INSERT INTO sessions (id, device_id, admin_id, status, started_at, authorized_until, ended_at, total_minutes, total_paid_minor)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, ?7, ?8)",
        )
        .bind(session.id.to_string())
        .bind(session.device_id.to_string())
        .bind(session.admin_id.to_string())
        .bind(session_status_to_str(session.status))
        .bind(fmt_time(session.started_at)?)
        .bind(fmt_time(session.authorized_until)?)
        .bind(i64::from(session.total_minutes))
        .bind(session.total_paid_minor)
        .execute(&mut *tx)
        .await?;

        let event_id = gz_shared::AuditLogId::new();
        let event_detail = serde_json::json!({
            "minutes": session.total_minutes,
            "amount_minor": payment.amount_minor,
        })
        .to_string();
        sqlx::query(
            "INSERT INTO session_events (id, session_id, kind, detail_json, at, actor)
             VALUES (?1, ?2, 'started', ?3, ?4, ?5)",
        )
        .bind(event_id.to_string())
        .bind(session.id.to_string())
        .bind(&event_detail)
        .bind(fmt_time(now)?)
        .bind(actor)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO payments (id, session_id, amount_minor, method, note, admin_id, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )
        .bind(payment.id.to_string())
        .bind(payment.session_id.to_string())
        .bind(payment.amount_minor)
        .bind(payment_method_to_str(payment.method))
        .bind(&payment.note)
        .bind(payment.admin_id.to_string())
        .bind(fmt_time(payment.created_at)?)
        .execute(&mut *tx)
        .await?;

        let payload_json = serde_json::to_string(command_payload)?;
        sqlx::query(
            "INSERT INTO commands (id, device_id, session_id, kind, seq, payload_json, signature, issued_at, valid_until, status)
             VALUES (?1, ?2, ?3, 'start_session', ?4, ?5, ?6, ?7, ?8, 'pending')",
        )
        .bind(command_payload.command_id.to_string())
        .bind(command_payload.device_id.to_string())
        .bind(command_payload.session_id.to_string())
        .bind(i64::try_from(command_payload.seq).unwrap_or(i64::MAX))
        .bind(&payload_json)
        .bind(signature)
        .bind(fmt_time(command_payload.issued_at_utc)?)
        .bind(fmt_time(command_payload.valid_until_utc)?)
        .execute(&mut *tx)
        .await?;

        append_audit_tx(
            &mut tx,
            actor,
            "session.start",
            &session.id.to_string(),
            &event_detail,
            now,
        )
        .await?;

        tx.commit().await?;
        Ok(())
    }

    async fn extend_session_tx(
        &self,
        session_id: SessionId,
        new_authorized_until: OffsetDateTime,
        added_minutes: u32,
        payment: &PaymentRecord,
        command_payload: &CommandPayload,
        signature: &[u8],
        actor: &str,
        now: OffsetDateTime,
    ) -> Result<SessionRecord, DatabaseError> {
        let mut tx = self.db.pool().begin().await?;

        let res = sqlx::query(
            "UPDATE sessions
             SET status = 'active',
                 authorized_until = ?1,
                 total_minutes = total_minutes + ?2,
                 total_paid_minor = total_paid_minor + ?3
             WHERE id = ?4 AND status != 'ended'",
        )
        .bind(fmt_time(new_authorized_until)?)
        .bind(i64::from(added_minutes))
        .bind(payment.amount_minor)
        .bind(session_id.to_string())
        .execute(&mut *tx)
        .await?;

        if res.rows_affected() == 0 {
            return Err(DatabaseError::NotFound(format!(
                "open session {session_id}"
            )));
        }

        let event_id = gz_shared::AuditLogId::new();
        let event_detail = serde_json::json!({
            "added_minutes": added_minutes,
            "amount_minor": payment.amount_minor,
        })
        .to_string();
        sqlx::query(
            "INSERT INTO session_events (id, session_id, kind, detail_json, at, actor)
             VALUES (?1, ?2, 'extended', ?3, ?4, ?5)",
        )
        .bind(event_id.to_string())
        .bind(session_id.to_string())
        .bind(&event_detail)
        .bind(fmt_time(now)?)
        .bind(actor)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO payments (id, session_id, amount_minor, method, note, admin_id, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )
        .bind(payment.id.to_string())
        .bind(payment.session_id.to_string())
        .bind(payment.amount_minor)
        .bind(payment_method_to_str(payment.method))
        .bind(&payment.note)
        .bind(payment.admin_id.to_string())
        .bind(fmt_time(payment.created_at)?)
        .execute(&mut *tx)
        .await?;

        let payload_json = serde_json::to_string(command_payload)?;
        sqlx::query(
            "INSERT INTO commands (id, device_id, session_id, kind, seq, payload_json, signature, issued_at, valid_until, status)
             VALUES (?1, ?2, ?3, 'extend_session', ?4, ?5, ?6, ?7, ?8, 'pending')",
        )
        .bind(command_payload.command_id.to_string())
        .bind(command_payload.device_id.to_string())
        .bind(command_payload.session_id.to_string())
        .bind(i64::try_from(command_payload.seq).unwrap_or(i64::MAX))
        .bind(&payload_json)
        .bind(signature)
        .bind(fmt_time(command_payload.issued_at_utc)?)
        .bind(fmt_time(command_payload.valid_until_utc)?)
        .execute(&mut *tx)
        .await?;

        append_audit_tx(
            &mut tx,
            actor,
            "session.extend",
            &session_id.to_string(),
            &event_detail,
            now,
        )
        .await?;

        tx.commit().await?;

        self.get_session(session_id)
            .await?
            .ok_or_else(|| DatabaseError::NotFound(session_id.to_string()))
    }

    async fn transition_session_status_tx(
        &self,
        session_id: SessionId,
        new_status: SessionStatus,
        ended_at: Option<OffsetDateTime>,
        event_kind: &str,
        detail_json: &str,
        actor: &str,
        now: OffsetDateTime,
    ) -> Result<(), DatabaseError> {
        let mut tx = self.db.pool().begin().await?;
        let ended_str = ended_at.map(fmt_time).transpose()?;
        sqlx::query(
            "UPDATE sessions SET status = ?1, ended_at = COALESCE(?2, ended_at) WHERE id = ?3",
        )
        .bind(session_status_to_str(new_status))
        .bind(ended_str)
        .bind(session_id.to_string())
        .execute(&mut *tx)
        .await?;

        let event_id = gz_shared::AuditLogId::new();
        sqlx::query(
            "INSERT INTO session_events (id, session_id, kind, detail_json, at, actor)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )
        .bind(event_id.to_string())
        .bind(session_id.to_string())
        .bind(event_kind)
        .bind(detail_json)
        .bind(fmt_time(now)?)
        .bind(actor)
        .execute(&mut *tx)
        .await?;

        append_audit_tx(
            &mut tx,
            actor,
            &format!("session.{event_kind}"),
            &session_id.to_string(),
            detail_json,
            now,
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn mark_command_acked(
        &self,
        command_id: CommandId,
        status: &str,
        now: OffsetDateTime,
    ) -> Result<(), DatabaseError> {
        sqlx::query("UPDATE commands SET status = ?1, acked_at = ?2 WHERE id = ?3")
            .bind(status)
            .bind(fmt_time(now)?)
            .bind(command_id.to_string())
            .execute(self.db.pool())
            .await?;
        Ok(())
    }

    async fn list_open_sessions(&self) -> Result<Vec<SessionRecord>, DatabaseError> {
        let rows = sqlx::query(
            "SELECT id, device_id, admin_id, status, started_at, authorized_until, ended_at, total_minutes, total_paid_minor
             FROM sessions WHERE status != 'ended' ORDER BY started_at ASC",
        )
        .fetch_all(self.db.pool())
        .await?;
        rows.into_iter().map(row_to_session).collect()
    }

    async fn get_session(
        &self,
        session_id: SessionId,
    ) -> Result<Option<SessionRecord>, DatabaseError> {
        let row = sqlx::query(
            "SELECT id, device_id, admin_id, status, started_at, authorized_until, ended_at, total_minutes, total_paid_minor
             FROM sessions WHERE id = ?1",
        )
        .bind(session_id.to_string())
        .fetch_optional(self.db.pool())
        .await?;
        row.map(row_to_session).transpose()
    }

    async fn query_payments_range(
        &self,
        from_utc: OffsetDateTime,
        to_utc: OffsetDateTime,
    ) -> Result<Vec<PaymentRecord>, DatabaseError> {
        let rows = sqlx::query(
            "SELECT id, session_id, amount_minor, method, note, admin_id, created_at
             FROM payments WHERE created_at >= ?1 AND created_at <= ?2
             ORDER BY created_at DESC",
        )
        .bind(fmt_time(from_utc)?)
        .bind(fmt_time(to_utc)?)
        .fetch_all(self.db.pool())
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(PaymentRecord {
                id: PaymentId::from_str(row.get("id"))
                    .map_err(|e| DatabaseError::TimeFormat(e.to_string()))?,
                session_id: SessionId::from_str(row.get("session_id"))
                    .map_err(|e| DatabaseError::TimeFormat(e.to_string()))?,
                amount_minor: row.get("amount_minor"),
                method: payment_method_from_str(row.get("method")),
                note: row.get("note"),
                admin_id: AdminId::from_str(row.get("admin_id"))
                    .map_err(|e| DatabaseError::TimeFormat(e.to_string()))?,
                created_at: parse_time(row.get("created_at"))?,
            });
        }
        Ok(out)
    }

    async fn query_revenue_summary(
        &self,
        from_utc: OffsetDateTime,
        to_utc: OffsetDateTime,
    ) -> Result<RevenueReport, DatabaseError> {
        let from_s = fmt_time(from_utc)?;
        let to_s = fmt_time(to_utc)?;

        let pay_row = sqlx::query(
            "SELECT COALESCE(SUM(amount_minor), 0) AS total_rev, COUNT(*) AS pay_cnt
             FROM payments WHERE created_at >= ?1 AND created_at <= ?2",
        )
        .bind(&from_s)
        .bind(&to_s)
        .fetch_one(self.db.pool())
        .await?;

        let sess_row = sqlx::query(
            "SELECT COUNT(*) AS sess_cnt, COALESCE(SUM(total_minutes), 0) AS total_min
             FROM sessions WHERE started_at >= ?1 AND started_at <= ?2",
        )
        .bind(&from_s)
        .bind(&to_s)
        .fetch_one(self.db.pool())
        .await?;

        Ok(RevenueReport {
            total_revenue_minor: pay_row.get("total_rev"),
            payment_count: u32::try_from(pay_row.get::<i64, _>("pay_cnt")).unwrap_or(0),
            session_count: u32::try_from(sess_row.get::<i64, _>("sess_cnt")).unwrap_or(0),
            total_minutes: u64::try_from(sess_row.get::<i64, _>("total_min")).unwrap_or(0),
        })
    }

    async fn query_audit_logs(&self, limit: u32) -> Result<Vec<AuditLogRecord>, DatabaseError> {
        let rows = sqlx::query(
            "SELECT id, actor, action, target, detail_json, at, prev_hash, row_hash
             FROM audit_logs ORDER BY rowid DESC LIMIT ?1",
        )
        .bind(i64::from(limit))
        .fetch_all(self.db.pool())
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(AuditLogRecord {
                id: gz_shared::AuditLogId::from_str(row.get("id"))
                    .map_err(|e| DatabaseError::TimeFormat(e.to_string()))?,
                actor: row.get("actor"),
                action: row.get("action"),
                target: row.get("target"),
                detail_json: row.get("detail_json"),
                at: parse_time(row.get("at"))?,
                prev_hash: row.get("prev_hash"),
                row_hash: row.get("row_hash"),
            });
        }
        Ok(out)
    }

    async fn append_audit(
        &self,
        actor: &str,
        action: &str,
        target: &str,
        detail_json: &str,
        now: OffsetDateTime,
    ) -> Result<AuditLogRecord, DatabaseError> {
        let mut tx = self.db.pool().begin().await?;
        let rec = append_audit_tx(&mut tx, actor, action, target, detail_json, now).await?;
        tx.commit().await?;
        Ok(rec)
    }
}

fn row_to_device(row: sqlx::sqlite::SqliteRow) -> Result<DeviceRecord, DatabaseError> {
    let id_str: String = row.get("id");
    let last_seen_str: Option<String> = row.get("last_seen_at");
    let approved_by_str: Option<String> = row.get("approved_by");
    Ok(DeviceRecord {
        id: DeviceId::from_str(&id_str).map_err(|e| DatabaseError::TimeFormat(e.to_string()))?,
        name: row.get("name"),
        hw_hash: row.get("hw_hash"),
        public_key: row.get("public_key"),
        status: device_status_from_str(row.get("status")),
        last_cmd_seq: u64::try_from(row.get::<i64, _>("last_cmd_seq")).unwrap_or(0),
        last_seen_at: last_seen_str.as_deref().map(parse_time).transpose()?,
        last_ip: row.get("last_ip"),
        client_version: row.get("client_version"),
        created_at: parse_time(row.get("created_at"))?,
        approved_by: approved_by_str
            .as_deref()
            .map(AdminId::from_str)
            .transpose()
            .map_err(|e| DatabaseError::TimeFormat(e.to_string()))?,
    })
}

fn row_to_session(row: sqlx::sqlite::SqliteRow) -> Result<SessionRecord, DatabaseError> {
    let ended_str: Option<String> = row.get("ended_at");
    Ok(SessionRecord {
        id: SessionId::from_str(row.get("id"))
            .map_err(|e| DatabaseError::TimeFormat(e.to_string()))?,
        device_id: DeviceId::from_str(row.get("device_id"))
            .map_err(|e| DatabaseError::TimeFormat(e.to_string()))?,
        admin_id: AdminId::from_str(row.get("admin_id"))
            .map_err(|e| DatabaseError::TimeFormat(e.to_string()))?,
        status: session_status_from_str(row.get("status")),
        started_at: parse_time(row.get("started_at"))?,
        authorized_until: parse_time(row.get("authorized_until"))?,
        ended_at: ended_str.as_deref().map(parse_time).transpose()?,
        total_minutes: u32::try_from(row.get::<i64, _>("total_minutes")).unwrap_or(0),
        total_paid_minor: row.get("total_paid_minor"),
    })
}
