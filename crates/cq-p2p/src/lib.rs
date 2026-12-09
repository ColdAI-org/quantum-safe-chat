//! Cold Quantum peer-to-peer networking: no servers.
//!
//! * [`tls`]: QUIC with TLS 1.3 restricted to post-quantum key exchange:
//!   X25519 + ML-KEM-1024, plus HQC-256 when switched on ([`kx`]).
//! * [`hello`]: each connection is bound to the devices' Ed25519 + ML-DSA-87
//!   + SLH-DSA-256f identities, so peers are authenticated post-quantum.
//! * [`node`]: dial, listen, and move sealed envelopes, file blobs and prekey
//!   bundles between devices; either side can use a connection.
//! * [`dht`]: find contacts through encrypted, rotating records on the public
//!   BitTorrent Mainline DHT.
//! * [`lan`]: find contacts on the same network with rotating beacons.

pub mod dht;
pub mod hello;
pub mod kx;
pub mod lan;
pub mod node;
pub mod tls;

pub use hello::{Identity, Peer};
pub use node::{Event, Node, PeerKey};

use std::net::{IpAddr, SocketAddr, UdpSocket};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum P2pError {
    #[error("tls: {0}")]
    Tls(String),
    #[error("network: {0}")]
    Io(String),
    #[error("handshake: {0}")]
    Handshake(&'static str),
    #[error("protocol: {0}")]
    Protocol(&'static str),
    #[error("the device could not be reached")]
    Unreachable,
    #[error("the device refused it")]
    Refused,
    #[error("dht: {0}")]
    Dht(String),
}

macro_rules! io_from {
    ($($t:ty),*) => {$(
        impl From<$t> for P2pError {
            fn from(e: $t) -> Self {
                P2pError::Io(e.to_string())
            }
        }
    )*};
}
io_from!(
    std::io::Error,
    quinn::ConnectError,
    quinn::ConnectionError,
    quinn::WriteError,
    quinn::ReadToEndError,
    quinn::ClosedStream
);

impl From<tokio::time::error::Elapsed> for P2pError {
    fn from(_: tokio::time::error::Elapsed) -> Self {
        P2pError::Unreachable
    }
}

/// This machine's addresses on its local networks (best effort, no packets
/// are sent).
pub fn local_ips() -> Vec<IpAddr> {
    let mut out = Vec::new();
    for (bind, probe) in [("0.0.0.0:0", "8.8.8.8:80"), ("[::]:0", "[2001:4860:4860::8888]:80")] {
        if let Ok(s) = UdpSocket::bind(bind)
            && s.connect(probe).is_ok()
            && let Ok(a) = s.local_addr()
            && !a.ip().is_unspecified()
        {
            out.push(a.ip());
        }
    }
    out
}

/// Addresses to publish for a node listening on `port`.
pub fn candidates(port: u16, observed: Option<SocketAddr>) -> Vec<SocketAddr> {
    let mut v: Vec<SocketAddr> = local_ips().into_iter().map(|ip| SocketAddr::new(ip, port)).collect();
    if let Some(o) = observed
        && !v.contains(&o)
    {
        v.insert(0, o);
    }
    v
}
