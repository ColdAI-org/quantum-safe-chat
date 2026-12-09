//! The hello exchange that proves who is on the other end of a connection.
//!
//! Both sides derive the same 32 bytes from the TLS session (an exporter,
//! RFC 8446 section 7.5) and sign them, with their role and identity, using
//! the hybrid Ed25519 + ML-DSA-87 + SLH-DSA-256f device key. Each hello also carries the
//! device certificate and the account's root key, so the receiver can check
//! the whole chain: root key -> account ID -> certificate -> signature.

use crate::P2pError;
use cq_core::encoding::{Reader, Writer};
use cq_core::identity::DeviceCertificate;
use cq_core::kdf;
use cq_core::sig::{Context, DeviceSigningKey, HybridSignature, RootVerifyingKey};
use std::net::SocketAddr;

pub const ROLE_DIALER: u8 = 0;
pub const ROLE_LISTENER: u8 = 1;
/// Version 2 announces the sender's own addresses.
const VERSION: u8 = 2;
const MAX_ANNOUNCED: usize = 8;
const EXPORTER_LABEL: &[u8] = b"EXPORTER-cold-quantum-peer-hello";

/// This device, as it proves itself to peers.
pub struct Identity {
    pub root: RootVerifyingKey,
    pub certificate: DeviceCertificate,
    pub signing: DeviceSigningKey,
}

impl Identity {
    pub fn account_id(&self) -> [u8; 32] {
        self.certificate.account_id
    }
    pub fn device_id(&self) -> u8 {
        self.certificate.device_id as u8
    }
}

/// A remote device whose identity the hello proved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    pub root: RootVerifyingKey,
    pub certificate: DeviceCertificate,
}

impl Peer {
    pub fn account_id(&self) -> [u8; 32] {
        self.certificate.account_id
    }
    pub fn device_id(&self) -> u8 {
        self.certificate.device_id as u8
    }
    pub fn key(&self) -> ([u8; 32], u8) {
        (self.account_id(), self.device_id())
    }
}

pub fn exporter(conn: &quinn::Connection) -> Result<[u8; 32], P2pError> {
    let mut out = [0u8; 32];
    conn.export_keying_material(&mut out, EXPORTER_LABEL, b"").map_err(|_| P2pError::Tls("no keying material".into()))?;
    Ok(out)
}

fn binding(exporter: &[u8; 32], role: u8, account: &[u8; 32], device: u8) -> [u8; 32] {
    kdf::hash_parts(b"cq/v1/peer-hello", &[exporter, &[role], account, &[device]])
}

fn encode_addr(a: Option<SocketAddr>) -> Vec<u8> {
    a.map(|a| a.to_string().into_bytes()).unwrap_or_default()
}

/// Our hello: who we are (signed over this connection), where we see the
/// other side, and where we can be reached. The addresses travel inside the
/// post-quantum TLS channel, so contacts learn them without the DHT.
pub fn make(id: &Identity, exporter: &[u8; 32], role: u8, observed: Option<SocketAddr>, announced: &[SocketAddr]) -> Vec<u8> {
    let sig = id.signing.sign(Context::PeerHello, &binding(exporter, role, &id.account_id(), id.device_id()));
    let mut w = Writer::new();
    w.u8(VERSION)
        .u8(role)
        .bytes(&id.root.to_bytes())
        .bytes(&id.certificate.to_bytes())
        .bytes(&sig.to_bytes())
        .bytes(&encode_addr(observed));
    w.u8(announced.len().min(MAX_ANNOUNCED) as u8);
    for a in announced.iter().take(MAX_ANNOUNCED) {
        w.bytes(&encode_addr(Some(*a)));
    }
    w.finish()
}

/// What a checked hello tells us.
pub struct Hello {
    pub peer: Peer,
    /// Where the other side sees us.
    pub observed: Option<SocketAddr>,
    /// Where the other side says it can be reached.
    pub announced: Vec<SocketAddr>,
}

/// Check a hello from the other side.
pub fn check(b: &[u8], exporter: &[u8; 32], role: u8) -> Result<Hello, P2pError> {
    let bad = |_| P2pError::Handshake("malformed hello");
    let mut r = Reader::new(b);
    if r.u8().map_err(bad)? != VERSION || r.u8().map_err(bad)? != role {
        return Err(P2pError::Handshake("unexpected hello"));
    }
    let root = RootVerifyingKey::from_bytes(r.bytes().map_err(bad)?).map_err(|_| P2pError::Handshake("bad root key"))?;
    let certificate =
        DeviceCertificate::from_bytes(r.bytes().map_err(bad)?).map_err(|_| P2pError::Handshake("bad certificate"))?;
    let sig = HybridSignature::from_bytes(r.bytes().map_err(bad)?).map_err(|_| P2pError::Handshake("bad signature"))?;
    let observed = std::str::from_utf8(r.bytes().map_err(bad)?).ok().and_then(|s| s.parse().ok());
    let n = r.u8().map_err(bad)? as usize;
    if n > MAX_ANNOUNCED {
        return Err(P2pError::Handshake("too many addresses"));
    }
    let mut announced = Vec::with_capacity(n);
    for _ in 0..n {
        if let Some(a) = std::str::from_utf8(r.bytes().map_err(bad)?).ok().and_then(|s| s.parse().ok()) {
            announced.push(a);
        }
    }
    r.expect_end().map_err(bad)?;

    certificate.verify(&root).map_err(|_| P2pError::Handshake("certificate not signed by the account key"))?;
    if certificate.device_id == 0 || certificate.device_id > 127 {
        return Err(P2pError::Handshake("bad device id"));
    }
    let msg = binding(exporter, role, &certificate.account_id, certificate.device_id as u8);
    certificate
        .signing_key
        .verify(Context::PeerHello, &msg, &sig)
        .map_err(|_| P2pError::Handshake("hello signature does not match this connection"))?;
    Ok(Hello { peer: Peer { root, certificate }, observed, announced })
}
