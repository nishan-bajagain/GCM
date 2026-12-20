//! Pure-Rust install, repair, upgrade, uninstall engine and signed config trailer packing.

use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use gz_windows_integration::{
    apply_standard_user_policies, ensure_lan_firewall_rule, register_windows_service,
    remove_firewall_rule, remove_windows_service, restrict_path_to_admins_and_system,
    revert_applied_policies, start_windows_service, AppliedPolicy,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

const TRAILER_MAGIC: &[u8; 8] = b"GZTRAIL1";

/// Errors returned by `gz-installer-core`.
#[derive(Debug, Error)]
pub enum InstallerError {
    /// I/O error.
    #[error("installer io error: {0}")]
    Io(#[from] std::io::Error),
    /// Serialization error.
    #[error("serialization error: {0}")]
    Postcard(#[from] postcard::Error),
    /// Invalid or missing config trailer.
    #[error("missing or corrupted client installer config trailer")]
    InvalidTrailer,
    /// Trailer signature verification failed.
    #[error("client installer trailer signature invalid")]
    InvalidSignature,
    /// Windows integration error.
    #[error("windows error: {0}")]
    Win(#[from] gz_windows_integration::WinError),
}

/// Signed, versioned configuration trailer embedded into `GamingZone-Client-Setup.exe`.
///
/// Contains NO admin credentials and NO reusable secrets — only a single-use pairing token
/// and public pinning metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientInstallerTrailer {
    /// Format version (`1`).
    pub version: u16,
    /// Zone display name.
    pub zone_name: String,
    /// Authoritative LAN server `ip:port`.
    pub server_addr: String,
    /// Pinned Zone CA PEM.
    pub ca_cert_pem: String,
    /// Pinned Zone CA BLAKE3 fingerprint hex.
    pub ca_fingerprint_hex: String,
    /// Pinned server Ed25519 command-signing public key hex.
    pub server_verifying_key_hex: String,
    /// Short-lived, single-use pairing token.
    pub pairing_token: String,
    /// Argon2id hash of the offline Owner recovery password (never plaintext).
    pub owner_recovery_hash: String,
}

#[derive(Serialize, Deserialize)]
struct SignedTrailerEnvelope {
    trailer: ClientInstallerTrailer,
    signature: Vec<u8>,
}

/// Copies `template_exe` to `output_exe` and appends a signed [`ClientInstallerTrailer`].
pub fn pack_client_installer(
    template_exe: &Path,
    output_exe: &Path,
    trailer: &ClientInstallerTrailer,
    server_signing_key: &SigningKey,
) -> Result<(), InstallerError> {
    let payload_bytes = postcard::to_allocvec(trailer)?;
    let sig: Signature = server_signing_key.sign(&payload_bytes);
    let env = SignedTrailerEnvelope {
        trailer: trailer.clone(),
        signature: sig.to_bytes().to_vec(),
    };
    let env_bytes = postcard::to_allocvec(&env)?;
    let len_u32 = u32::try_from(env_bytes.len()).map_err(|_| InstallerError::InvalidTrailer)?;

    if let Some(parent) = output_exe.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }

    let tmp = output_exe.with_extension("exe.tmp");
    std::fs::copy(template_exe, &tmp)?;
    {
        let mut f = std::fs::OpenOptions::new().append(true).open(&tmp)?;
        f.write_all(&env_bytes)?;
        f.write_all(&len_u32.to_le_bytes())?;
        f.write_all(TRAILER_MAGIC)?;
        f.flush()?;
    }
    std::fs::rename(&tmp, output_exe)?;
    Ok(())
}

/// Reads and cryptographically verifies the [`ClientInstallerTrailer`] from `exe_path`.
pub fn read_client_installer_trailer(
    exe_path: &Path,
) -> Result<ClientInstallerTrailer, InstallerError> {
    let mut f = std::fs::File::open(exe_path)?;
    let file_len = f.metadata()?.len();
    if file_len < 12 {
        return Err(InstallerError::InvalidTrailer);
    }

    f.seek(SeekFrom::End(-12))?;
    let mut footer = [0u8; 12];
    f.read_exact(&mut footer)?;
    if &footer[4..12] != TRAILER_MAGIC {
        return Err(InstallerError::InvalidTrailer);
    }

    let env_len = u64::from(u32::from_le_bytes([
        footer[0], footer[1], footer[2], footer[3],
    ]));
    if env_len == 0 || env_len + 12 > file_len {
        return Err(InstallerError::InvalidTrailer);
    }

    f.seek(SeekFrom::End(-(12 + env_len as i64)))?;
    let mut buf = vec![0u8; env_len as usize];
    f.read_exact(&mut buf)?;

    let env: SignedTrailerEnvelope = postcard::from_bytes(&buf)?;
    let vk_bytes = hex::decode(&env.trailer.server_verifying_key_hex)
        .map_err(|_| InstallerError::InvalidSignature)?;
    let vk_arr: [u8; 32] = vk_bytes
        .try_into()
        .map_err(|_| InstallerError::InvalidSignature)?;
    let vk = VerifyingKey::from_bytes(&vk_arr).map_err(|_| InstallerError::InvalidSignature)?;
    let sig_arr: [u8; 64] = env
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| InstallerError::InvalidSignature)?;
    let sig = Signature::from_bytes(&sig_arr);

    let canonical = postcard::to_allocvec(&env.trailer)?;
    vk.verify(&canonical, &sig)
        .map_err(|_| InstallerError::InvalidSignature)?;

    Ok(env.trailer)
}

/// Installs/repairs `lan-server` service, firewall rule, and admin-only ACLs.
pub fn install_owner_components(
    install_dir: &Path,
    data_dir: &Path,
    server_exe: &Path,
    port: u16,
) -> Result<(), InstallerError> {
    std::fs::create_dir_all(install_dir)?;
    std::fs::create_dir_all(data_dir)?;
    restrict_path_to_admins_and_system(data_dir)?;
    ensure_lan_firewall_rule("GamingZone-LAN-Server", port, server_exe)?;
    register_windows_service(
        "GamingZoneLanServer",
        "GamingZone Manager LAN Server",
        server_exe,
    )?;
    start_windows_service("GamingZoneLanServer")?;
    Ok(())
}

/// Uninstalls `lan-server` service and firewall rule, optionally preserving `data_dir`.
pub fn uninstall_owner_components(
    install_dir: &Path,
    data_dir: &Path,
    keep_data: bool,
) -> Result<(), InstallerError> {
    remove_windows_service("GamingZoneLanServer")?;
    remove_firewall_rule("GamingZone-LAN-Server")?;
    if !keep_data && data_dir.exists() {
        let _ = std::fs::remove_dir_all(data_dir);
    }
    if install_dir.exists() {
        let _ = std::fs::remove_dir_all(install_dir);
    }
    Ok(())
}

/// Installs `client-agent` service, restricts data dir ACLs, and records applied policies.
pub fn install_client_components(
    data_dir: &Path,
    agent_exe: &Path,
    disable_task_mgr: bool,
    disable_reg_tools: bool,
) -> Result<Vec<AppliedPolicy>, InstallerError> {
    std::fs::create_dir_all(data_dir)?;
    restrict_path_to_admins_and_system(data_dir)?;
    let policies = apply_standard_user_policies(disable_task_mgr, disable_reg_tools)?;
    register_windows_service(
        "GamingZoneClientAgent",
        "GamingZone Manager Client Agent",
        agent_exe,
    )?;
    start_windows_service("GamingZoneClientAgent")?;
    Ok(policies)
}

/// Uninstalls `client-agent` service and reverts every policy in `applied_policies`.
pub fn uninstall_client_components(
    data_dir: &Path,
    applied_policies: &[AppliedPolicy],
) -> Result<(), InstallerError> {
    revert_applied_policies(applied_policies)?;
    remove_windows_service("GamingZoneClientAgent")?;
    if data_dir.exists() {
        let _ = std::fs::remove_dir_all(data_dir);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    #[test]
    fn trailer_pack_and_verify_roundtrip() {
        let dir = std::env::temp_dir().join("gz_inst_test");
        std::fs::create_dir_all(&dir).expect("mkdir");
        let tpl = dir.join("tpl.exe");
        let out = dir.join("out.exe");
        std::fs::write(&tpl, b"MZ-FAKE-PE-HEADER-FOR-TEST").expect("write tpl");

        let sk = SigningKey::generate(&mut OsRng);
        let vk_hex = hex::encode(sk.verifying_key().to_bytes());

        let trailer = ClientInstallerTrailer {
            version: 1,
            zone_name: "TestZone".to_owned(),
            server_addr: "192.168.1.50:8443".to_owned(),
            ca_cert_pem: "PEM".to_owned(),
            ca_fingerprint_hex: "FP".to_owned(),
            server_verifying_key_hex: vk_hex,
            pairing_token: "tok123".to_owned(),
            owner_recovery_hash: "argon2hash".to_owned(),
        };

        pack_client_installer(&tpl, &out, &trailer, &sk).expect("pack");
        let decoded = read_client_installer_trailer(&out).expect("read");
        assert_eq!(trailer, decoded);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
