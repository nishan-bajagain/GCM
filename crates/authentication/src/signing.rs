//! Ed25519 device & server signing keys, challenge-response auth, and SignedCommand verification.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use gz_shared::{CommandPayload, SignedCommand};
use rand::rngs::OsRng;
use rand::RngCore;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::AuthError;

/// Serialized Ed25519 keypair (zeroized on drop).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Ed25519KeypairBytes {
    /// 32-byte secret key seed.
    pub secret_bytes: [u8; 32],
    /// 32-byte public key.
    #[zeroize(skip)]
    pub public_bytes: [u8; 32],
}

impl Ed25519KeypairBytes {
    /// Generates a fresh Ed25519 keypair using OS CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        let signing = SigningKey::generate(&mut OsRng);
        let verifying = signing.verifying_key();
        Self {
            secret_bytes: signing.to_bytes(),
            public_bytes: verifying.to_bytes(),
        }
    }

    /// Returns the [`SigningKey`].
    #[must_use]
    pub fn signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.secret_bytes)
    }

    /// Returns the [`VerifyingKey`].
    pub fn verifying_key(&self) -> Result<VerifyingKey, AuthError> {
        VerifyingKey::from_bytes(&self.public_bytes).map_err(|_| AuthError::InvalidSignature)
    }
}

/// Computes a privacy-preserving BLAKE3 hex hash of raw machine hardware identifiers.
#[must_use]
pub fn hash_hardware_id(raw_hw_info: &str) -> String {
    blake3::hash(raw_hw_info.as_bytes()).to_hex().to_string()
}

/// Generates a 32-byte random challenge nonce for device WebSocket authentication.
#[must_use]
pub fn generate_challenge_nonce() -> Vec<u8> {
    let mut nonce = vec![0u8; 32];
    rand::thread_rng().fill_bytes(&mut nonce);
    nonce
}

/// Signs a challenge nonce with the device's Ed25519 private key.
#[must_use]
pub fn sign_challenge(nonce: &[u8], signing_key: &SigningKey) -> Vec<u8> {
    signing_key.sign(nonce).to_bytes().to_vec()
}

/// Verifies a device's challenge-response signature against its registered Ed25519 public key.
pub fn verify_challenge(
    nonce: &[u8],
    signature_bytes: &[u8],
    device_public_key: &[u8],
) -> Result<(), AuthError> {
    let pk_arr: [u8; 32] = device_public_key
        .try_into()
        .map_err(|_| AuthError::InvalidSignature)?;
    let vk = VerifyingKey::from_bytes(&pk_arr).map_err(|_| AuthError::InvalidSignature)?;
    let sig_arr: [u8; 64] = signature_bytes
        .try_into()
        .map_err(|_| AuthError::InvalidSignature)?;
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify(nonce, &sig)
        .map_err(|_| AuthError::InvalidSignature)
}

/// Signs a [`CommandPayload`] using the server's Ed25519 signing key.
pub fn sign_command(
    payload: CommandPayload,
    server_signing_key: &SigningKey,
) -> Result<SignedCommand, AuthError> {
    let canonical = payload
        .to_canonical_bytes()
        .map_err(|e| AuthError::Crypto(e.to_string()))?;
    let sig = server_signing_key.sign(&canonical);
    Ok(SignedCommand {
        payload,
        signature: sig.to_bytes().to_vec(),
    })
}

/// Verifies a [`SignedCommand`] against the client-pinned server Ed25519 public key.
pub fn verify_command(
    cmd: &SignedCommand,
    server_verifying_key: &VerifyingKey,
) -> Result<(), AuthError> {
    let canonical = cmd
        .payload
        .to_canonical_bytes()
        .map_err(|e| AuthError::Crypto(e.to_string()))?;
    let sig_arr: [u8; 64] = cmd
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| AuthError::InvalidSignature)?;
    let sig = Signature::from_bytes(&sig_arr);
    server_verifying_key
        .verify(&canonical, &sig)
        .map_err(|_| AuthError::InvalidSignature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use gz_shared::{CommandId, CommandKind, DeviceId, EnforcementMode, SessionId};
    use time::macros::datetime;
    use time::Duration;

    #[test]
    fn signed_command_and_challenge_verify_and_reject_tamper() {
        let server_kp = Ed25519KeypairBytes::generate();
        let device_kp = Ed25519KeypairBytes::generate();

        let nonce = generate_challenge_nonce();
        let sig = sign_challenge(&nonce, &device_kp.signing_key());
        assert!(verify_challenge(&nonce, &sig, &device_kp.public_bytes).is_ok());

        let mut bad_nonce = nonce.clone();
        bad_nonce[0] ^= 0xFF;
        assert!(verify_challenge(&bad_nonce, &sig, &device_kp.public_bytes).is_err());

        let now = datetime!(2026-12-20 12:00:00 UTC);
        let payload = CommandPayload {
            command_id: CommandId::new(),
            device_id: DeviceId::new(),
            session_id: SessionId::new(),
            kind: CommandKind::StartSession {
                authorized_until_utc: now + Duration::minutes(30),
                warning_minutes: vec![10, 5, 1],
                enforcement_mode: EnforcementMode::LockSession,
            },
            seq: 1,
            issued_at_utc: now,
            valid_until_utc: now + Duration::seconds(120),
        };

        let mut signed = sign_command(payload, &server_kp.signing_key()).expect("sign");
        let server_vk = server_kp.verifying_key().expect("vk");
        assert!(verify_command(&signed, &server_vk).is_ok());

        signed.payload.seq = 2;
        assert!(matches!(
            verify_command(&signed, &server_vk),
            Err(AuthError::InvalidSignature)
        ));
    }
}
