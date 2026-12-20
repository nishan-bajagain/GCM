#![forbid(unsafe_code)]
//! Local Zone Certificate Authority, server TLS certificate issuance, and CA fingerprint pinning.

use std::net::IpAddr;
use std::sync::Arc;

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Errors produced by local PKI and TLS configuration.
#[derive(Debug, Error)]
pub enum PkiError {
    /// Certificate generation error.
    #[error("certificate generation failed: {0}")]
    Rcgen(#[from] rcgen::Error),

    /// Rustls configuration error.
    #[error("tls configuration error: {0}")]
    Rustls(#[from] rustls::Error),

    /// PEM parsing error.
    #[error("pem decode error: {0}")]
    Pem(String),

    /// CA fingerprint mismatch against pinned value.
    #[error("zone CA fingerprint mismatch")]
    FingerprintMismatch,
}

/// Persisted Zone CA bundle (certificate PEM + private key PEM).
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ZoneCaBundle {
    /// PEM-encoded CA certificate.
    #[zeroize(skip)]
    pub ca_cert_pem: String,
    /// PEM-encoded CA private key.
    pub ca_key_pem: String,
    /// Hex-encoded BLAKE3 fingerprint of the CA DER bytes.
    #[zeroize(skip)]
    pub ca_fingerprint_hex: String,
}

/// Persisted server TLS certificate bundle signed by the Zone CA.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ServerTlsBundle {
    /// PEM-encoded server leaf certificate.
    #[zeroize(skip)]
    pub server_cert_pem: String,
    /// PEM-encoded server private key.
    pub server_key_pem: String,
}

/// Generates a new local Zone Certificate Authority.
pub fn generate_zone_ca(zone_name: &str) -> Result<ZoneCaBundle, PkiError> {
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, format!("{zone_name} Local CA"));
    dn.push(DnType::OrganizationName, "GamingZone Manager");
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];

    let key_pair = KeyPair::generate()?;
    let cert = params.self_signed(&key_pair)?;
    let der = cert.der();
    let fingerprint = blake3::hash(der.as_ref()).to_hex().to_string();

    Ok(ZoneCaBundle {
        ca_cert_pem: cert.pem(),
        ca_key_pem: key_pair.serialize_pem(),
        ca_fingerprint_hex: fingerprint,
    })
}

/// Issues a server TLS certificate signed by `ca` with SANs for `127.0.0.1`, `localhost`, and `lan_ips`.
pub fn issue_server_cert(
    ca: &ZoneCaBundle,
    lan_ips: &[IpAddr],
    dns_names: &[String],
) -> Result<ServerTlsBundle, PkiError> {
    let ca_key = KeyPair::from_pem(&ca.ca_key_pem)?;
    let ca_params = CertificateParams::from_ca_cert_pem(&ca.ca_cert_pem)?;
    let ca_cert = ca_params.self_signed(&ca_key)?;

    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "gamingzone-lan-server");
    params.distinguished_name = dn;
    params.is_ca = IsCa::NoCa;
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

    params.subject_alt_names.push(SanType::IpAddress(IpAddr::V4(
        std::net::Ipv4Addr::LOCALHOST,
    )));
    params
        .subject_alt_names
        .push(SanType::DnsName("localhost".try_into()?));

    for ip in lan_ips {
        if !ip.is_loopback() {
            params.subject_alt_names.push(SanType::IpAddress(*ip));
        }
    }
    for name in dns_names {
        if let Ok(ia5) = name.clone().try_into() {
            params.subject_alt_names.push(SanType::DnsName(ia5));
        }
    }

    let server_key = KeyPair::generate()?;
    let server_cert = params.signed_by(&server_key, &ca_cert, &ca_key)?;

    Ok(ServerTlsBundle {
        server_cert_pem: server_cert.pem(),
        server_key_pem: server_key.serialize_pem(),
    })
}

/// Parses a single PEM certificate into DER bytes.
pub fn parse_cert_pem(pem: &str) -> Result<CertificateDer<'static>, PkiError> {
    let mut reader = std::io::Cursor::new(pem.as_bytes());
    let certs: Vec<CertificateDer<'static>> =
        rustls_pemfile_certs(&mut reader).map_err(PkiError::Pem)?;
    certs
        .into_iter()
        .next()
        .ok_or_else(|| PkiError::Pem("no certificate found in PEM".to_owned()))
}

/// Parses a PKCS#8 private key PEM into [`PrivateKeyDer`].
pub fn parse_key_pem(pem: &str) -> Result<PrivateKeyDer<'static>, PkiError> {
    let der = rcgen::KeyPair::from_pem(pem)?.serialize_der();
    Ok(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der)))
}

#[allow(deprecated)]
fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Builds a `rustls::ServerConfig` presenting the server leaf cert and Zone CA chain.
pub fn build_server_tls_config(
    ca_cert_pem: &str,
    server: &ServerTlsBundle,
) -> Result<Arc<ServerConfig>, PkiError> {
    let leaf = parse_cert_pem(&server.server_cert_pem)?;
    let ca = parse_cert_pem(ca_cert_pem)?;
    let key = parse_key_pem(&server.server_key_pem)?;

    let cfg = ServerConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![leaf, ca], key)?;

    Ok(Arc::new(cfg))
}

/// Builds a `rustls::ClientConfig` that trusts ONLY the pinned Zone CA certificate
/// and verifies its BLAKE3 fingerprint in constant time.
pub fn build_pinned_client_tls_config(
    ca_cert_pem: &str,
    expected_fingerprint_hex: &str,
) -> Result<Arc<ClientConfig>, PkiError> {
    let ca_der = parse_cert_pem(ca_cert_pem)?;
    let actual_fp = blake3::hash(ca_der.as_ref()).to_hex().to_string();

    let eq = actual_fp
        .as_bytes()
        .ct_eq(expected_fingerprint_hex.as_bytes());
    if !bool::from(eq) {
        return Err(PkiError::FingerprintMismatch);
    }

    let mut roots = RootCertStore::empty();
    roots.add(ca_der)?;

    let cfg = ClientConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();

    Ok(Arc::new(cfg))
}

/// Minimal PEM certificate extractor (avoids an extra crate dependency).
fn rustls_pemfile_certs(
    reader: &mut std::io::Cursor<&[u8]>,
) -> Result<Vec<CertificateDer<'static>>, String> {
    use std::io::BufRead;
    let mut certs = Vec::new();
    let mut in_cert = false;
    let mut b64 = String::new();

    for line_res in reader.lines() {
        let line = line_res.map_err(|e| e.to_string())?;
        let trimmed = line.trim();
        if trimmed == "-----BEGIN CERTIFICATE-----" {
            in_cert = true;
            b64.clear();
        } else if trimmed == "-----END CERTIFICATE-----" {
            if in_cert {
                let der = base64_decode(&b64)?;
                certs.push(CertificateDer::from(der));
                in_cert = false;
            }
        } else if in_cert {
            b64.push_str(trimmed);
        }
    }
    Ok(certs)
}

fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(input)
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn generate_ca_issue_server_and_verify_pinning() {
        let ca = generate_zone_ca("TestCafe").expect("ca");
        let server = issue_server_cert(
            &ca,
            &[IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50))],
            &["cafe.local".to_owned()],
        )
        .expect("server cert");

        let _srv_cfg = build_server_tls_config(&ca.ca_cert_pem, &server).expect("server tls");
        let _cli_cfg = build_pinned_client_tls_config(&ca.ca_cert_pem, &ca.ca_fingerprint_hex)
            .expect("client tls");

        let wrong_fp = "0".repeat(64);
        let err = build_pinned_client_tls_config(&ca.ca_cert_pem, &wrong_fp)
            .expect_err("wrong fingerprint must fail");
        assert!(matches!(err, PkiError::FingerprintMismatch));
    }
}
