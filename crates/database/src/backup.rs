//! Encrypted owner-initiated database backup and restore (`XChaCha20-Poly1305` + `Argon2id`).

use std::path::Path;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::RngCore;
use sqlx::SqlitePool;
use zeroize::Zeroizing;

use crate::error::DatabaseError;

const BACKUP_MAGIC: &[u8; 4] = b"GZBK";
const BACKUP_VERSION: u8 = 1;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const HEADER_LEN: usize = 4 + 1 + SALT_LEN + NONCE_LEN;

fn derive_backup_key(
    passphrase: &str,
    salt: &[u8; SALT_LEN],
) -> Result<Zeroizing<[u8; 32]>, DatabaseError> {
    if passphrase.is_empty() {
        return Err(DatabaseError::Backup(
            "backup passphrase must not be empty".to_owned(),
        ));
    }
    let params =
        Params::new(19 * 1024, 2, 1, Some(32)).map_err(|e| DatabaseError::Backup(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, key.as_mut())
        .map_err(|e| DatabaseError::Backup(e.to_string()))?;
    Ok(key)
}

/// Creates a consistent SQLite snapshot via `VACUUM INTO`, encrypts it with `XChaCha20-Poly1305`,
/// and writes it atomically to `dest_path`.
pub async fn export_encrypted_backup(
    pool: &SqlitePool,
    dest_path: &Path,
    passphrase: &str,
) -> Result<(), DatabaseError> {
    if let Some(parent) = dest_path.parent() {
        if !parent.as_os_str().is_empty() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|e| DatabaseError::Backup(e.to_string()))?;
        }
    }

    let snap_path = dest_path.with_extension("snap.tmp");
    if snap_path.exists() {
        let _ = tokio::fs::remove_file(&snap_path).await;
    }

    let escaped = snap_path.to_string_lossy().replace('\'', "''");
    let sql = format!("VACUUM INTO '{escaped}'");
    sqlx::query(&sql).execute(pool).await?;

    let plaintext = tokio::fs::read(&snap_path)
        .await
        .map_err(|e| DatabaseError::Backup(e.to_string()))?;
    let _ = tokio::fs::remove_file(&snap_path).await;

    let mut salt = [0u8; SALT_LEN];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut salt);
    rand::thread_rng().fill_bytes(&mut nonce_bytes);

    let key = derive_backup_key(passphrase, &salt)?;
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_ref())
        .map_err(|e| DatabaseError::Backup(e.to_string()))?;
    let ciphertext = cipher
        .encrypt(XNonce::from_slice(&nonce_bytes), plaintext.as_slice())
        .map_err(|_| DatabaseError::Backup("encryption failed".to_owned()))?;

    let mut out = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    out.extend_from_slice(BACKUP_MAGIC);
    out.push(BACKUP_VERSION);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);

    let tmp_out = dest_path.with_extension("gzbak.tmp");
    tokio::fs::write(&tmp_out, &out)
        .await
        .map_err(|e| DatabaseError::Backup(e.to_string()))?;
    tokio::fs::rename(&tmp_out, dest_path)
        .await
        .map_err(|e| DatabaseError::Backup(e.to_string()))?;

    Ok(())
}

/// Decrypts and authenticates an encrypted backup file, then atomically writes it to `dest_db_path`.
pub async fn restore_encrypted_backup(
    backup_path: &Path,
    dest_db_path: &Path,
    passphrase: &str,
) -> Result<(), DatabaseError> {
    let data = tokio::fs::read(backup_path)
        .await
        .map_err(|e| DatabaseError::Backup(e.to_string()))?;

    if data.len() <= HEADER_LEN {
        return Err(DatabaseError::Backup("backup file is truncated".to_owned()));
    }
    if &data[0..4] != BACKUP_MAGIC {
        return Err(DatabaseError::Backup(
            "invalid backup file magic".to_owned(),
        ));
    }
    if data[4] != BACKUP_VERSION {
        return Err(DatabaseError::Backup(format!(
            "unsupported backup version {}",
            data[4]
        )));
    }

    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&data[5..5 + SALT_LEN]);
    let mut nonce_bytes = [0u8; NONCE_LEN];
    nonce_bytes.copy_from_slice(&data[5 + SALT_LEN..HEADER_LEN]);

    let key = derive_backup_key(passphrase, &salt)?;
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_ref())
        .map_err(|e| DatabaseError::Backup(e.to_string()))?;
    let plaintext = cipher
        .decrypt(XNonce::from_slice(&nonce_bytes), &data[HEADER_LEN..])
        .map_err(|_| {
            DatabaseError::Backup(
                "backup decryption failed (wrong passphrase or corrupted file)".to_owned(),
            )
        })?;

    if let Some(parent) = dest_db_path.parent() {
        if !parent.as_os_str().is_empty() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|e| DatabaseError::Backup(e.to_string()))?;
        }
    }

    let tmp_db = dest_db_path.with_extension("restore.tmp");
    tokio::fs::write(&tmp_db, &plaintext)
        .await
        .map_err(|e| DatabaseError::Backup(e.to_string()))?;
    tokio::fs::rename(&tmp_db, dest_db_path)
        .await
        .map_err(|e| DatabaseError::Backup(e.to_string()))?;

    Ok(())
}
