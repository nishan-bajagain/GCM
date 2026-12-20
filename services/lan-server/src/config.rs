//! Server configuration and persisted cryptographic key material.

use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;
use gz_authentication::Ed25519KeypairBytes;
use gz_pki::{generate_zone_ca, issue_server_cert, ServerTlsBundle, ZoneCaBundle};
use serde::{Deserialize, Serialize};

/// Persistent configuration for `lan-server` (never defaults to `0.0.0.0`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    /// Owner-selected LAN interface IPv4/IPv6 address (defaults to loopback until configured).
    pub bind_lan_ip: IpAddr,
    /// HTTPS/WSS port (default 8443).
    pub port: u16,
    /// Directory containing SQLite DB, CA/TLS keys, and backups.
    pub data_dir: PathBuf,
    /// Directory for rotating log files.
    pub log_dir: PathBuf,
    /// Enable signed, rate-limited, read-only UDP broadcast discovery.
    pub enable_udp_discovery: bool,
    /// Admin session token idle/TTL duration in minutes.
    pub admin_token_ttl_minutes: i64,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind_lan_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 8443,
            data_dir: PathBuf::from("data/server"),
            log_dir: PathBuf::from("logs/server"),
            enable_udp_discovery: true,
            admin_token_ttl_minutes: 480,
        }
    }
}

/// Persisted server Ed25519 signing keys (separate from TLS key).
#[derive(Clone, Serialize, Deserialize)]
pub struct ServerKeyMaterial {
    /// Hex-encoded 32-byte Ed25519 secret seed for signing device commands.
    pub command_signing_seed_hex: String,
    /// Hex-encoded 32-byte Ed25519 secret seed for signing admin session tokens.
    pub admin_token_seed_hex: String,
    /// Local Zone CA bundle.
    pub ca_bundle: ZoneCaBundle,
    /// Server TLS leaf bundle.
    pub tls_bundle: ServerTlsBundle,
}

impl ServerKeyMaterial {
    /// Generates fresh CA, TLS cert, and Ed25519 signing keys.
    pub fn generate(zone_name: &str, lan_ip: IpAddr) -> anyhow::Result<Self> {
        let cmd_kp = Ed25519KeypairBytes::generate();
        let adm_kp = Ed25519KeypairBytes::generate();
        let ca_bundle = generate_zone_ca(zone_name)?;
        let tls_bundle = issue_server_cert(&ca_bundle, &[lan_ip], &[])?;
        Ok(Self {
            command_signing_seed_hex: hex::encode(cmd_kp.secret_bytes),
            admin_token_seed_hex: hex::encode(adm_kp.secret_bytes),
            ca_bundle,
            tls_bundle,
        })
    }

    /// Loads key material from `path`, or generates and persists it atomically on first run.
    pub fn load_or_create(path: &Path, zone_name: &str, lan_ip: IpAddr) -> anyhow::Result<Self> {
        if path.exists() {
            let raw = std::fs::read_to_string(path)?;
            let parsed: Self = serde_json::from_str(&raw)?;
            return Ok(parsed);
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let generated = Self::generate(zone_name, lan_ip)?;
        let json = serde_json::to_string_pretty(&generated)?;
        let tmp = path.with_extension("keys.tmp");
        std::fs::write(&tmp, json)?;
        std::fs::rename(&tmp, path)?;
        Ok(generated)
    }

    /// Decodes the command-signing [`SigningKey`].
    pub fn command_signing_key(&self) -> anyhow::Result<SigningKey> {
        decode_signing_key(&self.command_signing_seed_hex)
    }

    /// Decodes the admin-token [`SigningKey`].
    pub fn admin_token_key(&self) -> anyhow::Result<SigningKey> {
        decode_signing_key(&self.admin_token_seed_hex)
    }
}

fn decode_signing_key(hex_str: &str) -> anyhow::Result<SigningKey> {
    let bytes = hex::decode(hex_str)?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid 32-byte key seed length"))?;
    Ok(SigningKey::from_bytes(&arr))
}
