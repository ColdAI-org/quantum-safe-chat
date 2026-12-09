//! TLS for peer connections: TLS 1.3 with the X25519 + ML-KEM-1024 key
//! exchange (and HQC-256 as well when switched on, see [`crate::kx`]) and
//! nothing else, so a classical-only peer cannot connect and recorded traffic
//! stays safe from a future quantum computer.
//!
//! The certificates are throwaway self-signed ones. Who a peer is gets proven
//! right after the handshake by the hello exchange, where each side signs this
//! connection's TLS exporter with its Ed25519 + ML-DSA-87 + SLH-DSA device key.
//! A machine-in-the-middle ends up with two different TLS sessions, so the
//! signatures it relays never match and the connection is dropped.

use crate::{P2pError, kx};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use quinn::rustls::crypto::{CryptoProvider, aws_lc_rs};
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use quinn::rustls::{self, DigitallySignedStruct, SignatureScheme};
use std::sync::Arc;
use std::time::Duration;

pub const ALPN: &[u8] = b"cold-quantum-p2p/1";
/// Name used in the TLS handshake. Not checked: identity comes from the hello.
pub const SERVER_NAME: &str = "cold-quantum";

/// TLS 1.3 only, post-quantum key exchange only. Servers accept both groups
/// and prefer HQC; clients offer it only while the HQC switch is on.
pub fn provider() -> Arc<CryptoProvider> {
    provider_with(vec![kx::CQ_X25519_MLKEM1024_HQC256, kx::CQ_X25519_MLKEM1024])
}

fn provider_with(kx_groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>) -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        cipher_suites: vec![
            aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
            aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
            // Required by QUIC for its initial packets.
            aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
        ],
        kx_groups,
        ..aws_lc_rs::default_provider()
    })
}

fn self_signed() -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), P2pError> {
    let ck = rcgen::generate_simple_self_signed(vec![SERVER_NAME.to_string()]).map_err(|e| P2pError::Tls(e.to_string()))?;
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
    Ok((vec![ck.cert.der().clone()], key))
}

/// Accepts any certificate (identity is checked by the hello), but still
/// requires a valid TLS 1.3 handshake signature from it.
#[derive(Debug)]
struct HelloChecksIdentity(Arc<CryptoProvider>);

impl ServerCertVerifier for HelloChecksIdentity {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is not allowed".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn transport() -> Arc<quinn::TransportConfig> {
    let mut t = quinn::TransportConfig::default();
    t.max_idle_timeout(Some(Duration::from_secs(90).try_into().expect("in range")));
    t.keep_alive_interval(Some(Duration::from_secs(20)));
    t.max_concurrent_bidi_streams(64u32.into());
    t.max_concurrent_uni_streams(0u32.into());
    // Category-5 key shares make handshakes bigger (16 KB with HQC).
    t.crypto_buffer_size(64 * 1024);
    Arc::new(t)
}

pub fn server_config() -> Result<quinn::ServerConfig, P2pError> {
    server_config_with(provider())
}

fn server_config_with(provider: Arc<CryptoProvider>) -> Result<quinn::ServerConfig, P2pError> {
    let (certs, key) = self_signed()?;
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| P2pError::Tls(e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| P2pError::Tls(e.to_string()))?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let crypto = QuicServerConfig::try_from(tls).map_err(|e| P2pError::Tls(e.to_string()))?;
    let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    cfg.transport_config(transport());
    Ok(cfg)
}

/// Client settings following the HQC switch ([`cq_core::kem::hqc_enabled`]).
pub fn client_config() -> Result<quinn::ClientConfig, P2pError> {
    client_config_for(cq_core::kem::hqc_enabled())
}

/// Client settings that offer X25519 + ML-KEM-1024 + HQC-256 first (`hqc`),
/// or only X25519 + ML-KEM-1024.
pub fn client_config_for(hqc: bool) -> Result<quinn::ClientConfig, P2pError> {
    client_config_with(if hqc { provider() } else { provider_with(vec![kx::CQ_X25519_MLKEM1024]) })
}

pub(crate) fn client_config_with(provider: Arc<CryptoProvider>) -> Result<quinn::ClientConfig, P2pError> {
    let mut tls = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| P2pError::Tls(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(HelloChecksIdentity(provider)))
        .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN.to_vec()];
    tls.resumption = rustls::client::Resumption::disabled();
    tls.enable_early_data = false;
    let crypto = QuicClientConfig::try_from(tls).map_err(|e| P2pError::Tls(e.to_string()))?;
    let mut cfg = quinn::ClientConfig::new(Arc::new(crypto));
    cfg.transport_config(transport());
    Ok(cfg)
}

/// A server that only accepts the HQC group, for tests proving it is used.
#[cfg(test)]
pub(crate) fn hqc_only_server_config() -> Result<quinn::ServerConfig, P2pError> {
    server_config_with(provider_with(vec![kx::CQ_X25519_MLKEM1024_HQC256]))
}

/// A client that only speaks classical X25519, for tests proving it is refused.
#[cfg(test)]
pub(crate) fn classical_client_config() -> Result<quinn::ClientConfig, P2pError> {
    client_config_with(Arc::new(CryptoProvider { kx_groups: vec![aws_lc_rs::kx_group::X25519], ..(*provider()).clone() }))
}
