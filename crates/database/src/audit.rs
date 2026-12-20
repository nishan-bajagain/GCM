//! Hash-chained append-only audit log and integrity verification.

use gz_shared::AuditLogId;
use sqlx::{Row, Sqlite, Transaction};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::error::DatabaseError;
use crate::models::AuditLogRecord;

/// Genesis `prev_hash` for the very first audit row.
pub const AUDIT_GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Computes the deterministic BLAKE3 hash for an audit log row.
#[must_use]
pub fn compute_audit_row_hash(
    id: &str,
    actor: &str,
    action: &str,
    target: &str,
    detail_json: &str,
    at: &str,
    prev_hash: &str,
) -> String {
    let mut hasher = blake3::Hasher::new();
    for field in [id, actor, action, target, detail_json, at, prev_hash] {
        let len = (field.len() as u64).to_le_bytes();
        hasher.update(&len);
        hasher.update(field.as_bytes());
    }
    hasher.finalize().to_hex().to_string()
}

/// Appends a new hash-chained audit entry inside an active SQLite transaction.
pub async fn append_audit_tx(
    tx: &mut Transaction<'_, Sqlite>,
    actor: &str,
    action: &str,
    target: &str,
    detail_json: &str,
    at: OffsetDateTime,
) -> Result<AuditLogRecord, DatabaseError> {
    let prev_hash: String =
        sqlx::query("SELECT row_hash FROM audit_logs ORDER BY rowid DESC LIMIT 1")
            .fetch_optional(&mut **tx)
            .await?
            .map(|row| row.get::<String, _>("row_hash"))
            .unwrap_or_else(|| AUDIT_GENESIS_HASH.to_owned());

    let id = AuditLogId::new();
    let id_str = id.to_string();
    let at_str = at
        .format(&Rfc3339)
        .map_err(|e| DatabaseError::TimeFormat(e.to_string()))?;

    let row_hash = compute_audit_row_hash(
        &id_str,
        actor,
        action,
        target,
        detail_json,
        &at_str,
        &prev_hash,
    );

    sqlx::query(
        "INSERT INTO audit_logs (id, actor, action, target, detail_json, at, prev_hash, row_hash)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
    )
    .bind(&id_str)
    .bind(actor)
    .bind(action)
    .bind(target)
    .bind(detail_json)
    .bind(&at_str)
    .bind(&prev_hash)
    .bind(&row_hash)
    .execute(&mut **tx)
    .await?;

    Ok(AuditLogRecord {
        id,
        actor: actor.to_owned(),
        action: action.to_owned(),
        target: target.to_owned(),
        detail_json: detail_json.to_owned(),
        at,
        prev_hash,
        row_hash,
    })
}

/// Verifies the entire `audit_logs` hash chain from genesis to the latest row.
///
/// Returns the number of verified rows on success, or [`DatabaseError::AuditChainBroken`]
/// on the first tampered or missing link.
pub async fn verify_audit_chain(pool: &sqlx::SqlitePool) -> Result<usize, DatabaseError> {
    let rows = sqlx::query(
        "SELECT id, actor, action, target, detail_json, at, prev_hash, row_hash
         FROM audit_logs ORDER BY rowid ASC",
    )
    .fetch_all(pool)
    .await?;

    let mut expected_prev = AUDIT_GENESIS_HASH.to_owned();
    let count = rows.len();

    for row in rows {
        let id: String = row.get("id");
        let actor: String = row.get("actor");
        let action: String = row.get("action");
        let target: String = row.get("target");
        let detail_json: String = row.get("detail_json");
        let at: String = row.get("at");
        let prev_hash: String = row.get("prev_hash");
        let row_hash: String = row.get("row_hash");

        if prev_hash != expected_prev {
            return Err(DatabaseError::AuditChainBroken {
                row_id: id,
                reason: "prev_hash does not match previous row_hash".to_owned(),
            });
        }

        let recomputed =
            compute_audit_row_hash(&id, &actor, &action, &target, &detail_json, &at, &prev_hash);
        if recomputed != row_hash {
            return Err(DatabaseError::AuditChainBroken {
                row_id: id,
                reason: "row_hash mismatch (row modified)".to_owned(),
            });
        }

        expected_prev = row_hash;
    }

    Ok(count)
}
