//! Optional signed, rate-limited, read-only UDP LAN discovery.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::NetworkError;

/// Default UDP broadcast discovery port.
pub const DISCOVERY_PORT: u16 = 41999;

/// Read-only UDP discovery request sent by a client when its stored server IP is unreachable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryRequest {
    /// Magic string `"GZ_DISCOVER_V1"`.
    pub magic: String,
    /// Client-chosen random nonce to prevent reflection/replay.
    pub nonce: u64,
}

/// Signed, read-only discovery response returning only server name and HTTPS/WSS port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryResponse {
    /// Zone display name.
    pub zone_name: String,
    /// HTTPS/WSS server port.
    pub port: u16,
    /// Echoed client nonce.
    pub nonce: u64,
    /// 64-byte Ed25519 signature over `(zone_name, port, nonce)`.
    pub signature: Vec<u8>,
}

/// Signs a [`DiscoveryResponse`] using the server's Ed25519 signing key.
pub fn sign_discovery_response(
    zone_name: &str,
    port: u16,
    nonce: u64,
    signing_key: &SigningKey,
) -> Result<DiscoveryResponse, NetworkError> {
    let bytes = postcard::to_allocvec(&(zone_name, port, nonce))?;
    let sig = signing_key.sign(&bytes);
    Ok(DiscoveryResponse {
        zone_name: zone_name.to_owned(),
        port,
        nonce,
        signature: sig.to_bytes().to_vec(),
    })
}

/// Verifies a [`DiscoveryResponse`] against the client's pinned server Ed25519 public key.
pub fn verify_discovery_response(
    resp: &DiscoveryResponse,
    expected_nonce: u64,
    server_vk: &VerifyingKey,
) -> Result<(), NetworkError> {
    if resp.nonce != expected_nonce {
        return Err(NetworkError::InvalidSignature);
    }
    let bytes = postcard::to_allocvec(&(&resp.zone_name, resp.port, resp.nonce))?;
    let sig_arr: [u8; 64] = resp
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| NetworkError::InvalidSignature)?;
    let sig = Signature::from_bytes(&sig_arr);
    server_vk
        .verify(&bytes, &sig)
        .map_err(|_| NetworkError::InvalidSignature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    #[test]
    fn discovery_sign_and_verify() {
        let sk = SigningKey::generate(&mut OsRng);
        let vk = sk.verifying_key();
        let resp = sign_discovery_response("Arena", 8443, 12345, &sk).expect("sign");
        assert!(verify_discovery_response(&resp, 12345, &vk).is_ok());
        assert!(verify_discovery_response(&resp, 99999, &vk).is_err());
    }
}
