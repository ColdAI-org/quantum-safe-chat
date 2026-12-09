//! A peer-to-peer node: accepts and dials post-quantum QUIC connections,
//! proves identities with the hello, and moves sealed envelopes, encrypted
//! file blobs and prekey bundles directly between devices.
//!
//! Once two devices are connected, either side can send over the same
//! connection. A phone behind a carrier NAT that dials out can therefore be
//! reached back without any server in the middle.

use crate::P2pError;
use crate::hello::{self, Identity, Peer, ROLE_DIALER, ROLE_LISTENER};
use crate::tls;
use quinn::{Connection, Endpoint, RecvStream, SendStream};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

const KIND_ENVELOPE: u8 = 1;
const KIND_BLOB: u8 = 2;
const KIND_BUNDLE: u8 = 3;
/// Largest single request: a 24 MB file plus padding and framing.
pub const MAX_FRAME: usize = 32 * 1024 * 1024;
/// A hello carries a root key, a device certificate and a device signature at
/// NIST category 5 (ML-DSA-87 + SLH-DSA): about 95 KB.
const MAX_HELLO: usize = 256 * 1024;
const DIAL_TIMEOUT: Duration = Duration::from_secs(8);
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(180);

/// (account ID, device ID)
pub type PeerKey = ([u8; 32], u8);

#[derive(Debug)]
pub enum Event {
    /// A device connected and proved who it is.
    /// `announced`: where the peer says it can be reached (from its hello).
    Connected { peer: Peer, addr: SocketAddr, announced: Vec<SocketAddr> },
    /// A sealed envelope from an authenticated device. Answer `true` once it
    /// is safely stored; the sender then drops it from its outbox.
    Envelope { from: Peer, data: Vec<u8>, accept: oneshot::Sender<bool> },
    /// An encrypted file that a following envelope refers to.
    Blob { from: Peer, id: [u8; 32], data: Vec<u8>, accept: oneshot::Sender<bool> },
    /// The device wants one of our prekey bundles to start a session.
    BundleRequest { from: Peer, reply: oneshot::Sender<Option<Vec<u8>>> },
}

struct Shared {
    id: Identity,
    conns: Mutex<HashMap<PeerKey, (Peer, Connection)>>,
    observed: Mutex<Option<SocketAddr>>,
    announce: Mutex<Vec<SocketAddr>>,
    events: mpsc::Sender<Event>,
}

#[derive(Clone)]
pub struct Node {
    endpoint: Endpoint,
    /// Dialling settings without and with the HQC layer, picked per call.
    dial: [quinn::ClientConfig; 2],
    shared: Arc<Shared>,
}

impl Node {
    /// Listen on `addr` (port 0 picks one). Must run inside a Tokio runtime.
    pub fn bind(id: Identity, addr: SocketAddr) -> Result<(Self, mpsc::Receiver<Event>), P2pError> {
        let endpoint = Endpoint::server(tls::server_config()?, addr)?;
        let dial = [tls::client_config_for(false)?, tls::client_config_for(true)?];
        let (events, rx) = mpsc::channel(256);
        let node = Self {
            endpoint,
            dial,
            shared: Arc::new(Shared {
                id,
                conns: Mutex::new(HashMap::new()),
                observed: Mutex::new(None),
                announce: Mutex::new(Vec::new()),
                events,
            }),
        };
        let n = node.clone();
        tokio::spawn(async move { n.accept_loop().await });
        Ok((node, rx))
    }

    pub fn local_addr(&self) -> Result<SocketAddr, P2pError> {
        Ok(self.endpoint.local_addr()?)
    }

    /// Our address as last seen by a peer (useful behind NAT).
    /// Addresses to tell every device we connect to (sent in our hello).
    pub fn set_announced(&self, addrs: Vec<SocketAddr>) {
        *self.shared.announce.lock().expect("lock") = addrs;
    }

    fn announced(&self) -> Vec<SocketAddr> {
        self.shared.announce.lock().expect("lock").clone()
    }

    pub fn observed_addr(&self) -> Option<SocketAddr> {
        *self.shared.observed.lock().expect("lock")
    }

    pub fn identity(&self) -> &Identity {
        &self.shared.id
    }

    pub fn key(&self) -> PeerKey {
        (self.shared.id.account_id(), self.shared.id.device_id())
    }

    /// Devices we currently hold an open connection to.
    pub fn connected(&self) -> Vec<Peer> {
        self.shared
            .conns
            .lock()
            .expect("lock")
            .values()
            .filter(|(_, c)| c.close_reason().is_none())
            .map(|(p, _)| p.clone())
            .collect()
    }

    pub fn is_connected(&self, to: &PeerKey) -> bool {
        self.cached(to).is_some()
    }

    pub async fn shutdown(&self) {
        self.endpoint.close(0u32.into(), b"bye");
        self.endpoint.wait_idle().await;
    }

    async fn emit(&self, e: Event) {
        let _ = self.shared.events.send(e).await;
    }

    fn cached(&self, k: &PeerKey) -> Option<(Peer, Connection)> {
        self.shared.conns.lock().expect("lock").get(k).filter(|(_, c)| c.close_reason().is_none()).cloned()
    }

    fn forget(&self, k: &PeerKey, conn: &Connection) {
        let mut conns = self.shared.conns.lock().expect("lock");
        if conns.get(k).map(|(_, c)| c.stable_id() == conn.stable_id()).unwrap_or(false) {
            conns.remove(k);
        }
    }

    async fn register(&self, peer: Peer, conn: Connection, addr: SocketAddr, announced: Vec<SocketAddr>) {
        self.shared.conns.lock().expect("lock").insert(peer.key(), (peer.clone(), conn.clone()));
        self.emit(Event::Connected { peer: peer.clone(), addr, announced }).await;
        let n = self.clone();
        tokio::spawn(async move { n.serve(conn, peer).await });
    }

    // -- listening ---------------------------------------------------------------

    async fn accept_loop(self) {
        while let Some(incoming) = self.endpoint.accept().await {
            let n = self.clone();
            tokio::spawn(async move {
                let _ = n.handle_incoming(incoming).await;
            });
        }
    }

    async fn handle_incoming(&self, incoming: quinn::Incoming) -> Result<(), P2pError> {
        let conn = incoming.await?;
        let ex = hello::exporter(&conn)?;
        let (mut send, mut recv) = timeout(HELLO_TIMEOUT, conn.accept_bi()).await??;
        let theirs = timeout(HELLO_TIMEOUT, recv.read_to_end(MAX_HELLO)).await??;
        let h = match hello::check(&theirs, &ex, ROLE_DIALER) {
            Ok(h) => h,
            Err(e) => {
                conn.close(1u32.into(), b"hello rejected");
                return Err(e);
            }
        };
        send.write_all(&hello::make(&self.shared.id, &ex, ROLE_LISTENER, Some(conn.remote_address()), &self.announced())).await?;
        send.finish()?;
        let addr = conn.remote_address();
        self.register(h.peer, conn, addr, h.announced).await;
        Ok(())
    }

    async fn serve(&self, conn: Connection, peer: Peer) {
        while let Ok((send, recv)) = conn.accept_bi().await {
            let (n, p) = (self.clone(), peer.clone());
            tokio::spawn(async move {
                let _ = n.answer(send, recv, p).await;
            });
        }
        self.forget(&peer.key(), &conn);
    }

    async fn answer(&self, mut send: SendStream, mut recv: RecvStream, peer: Peer) -> Result<(), P2pError> {
        let req = timeout(REQUEST_TIMEOUT, recv.read_to_end(MAX_FRAME)).await??;
        let (&kind, body) = req.split_first().ok_or(P2pError::Protocol("empty request"))?;
        let reply = match kind {
            KIND_ENVELOPE => {
                let (tx, rx) = oneshot::channel();
                self.emit(Event::Envelope { from: peer, data: body.to_vec(), accept: tx }).await;
                vec![rx.await.unwrap_or(false) as u8]
            }
            KIND_BLOB if body.len() >= 32 => {
                let id: [u8; 32] = body[..32].try_into().expect("32 bytes");
                let (tx, rx) = oneshot::channel();
                self.emit(Event::Blob { from: peer, id, data: body[32..].to_vec(), accept: tx }).await;
                vec![rx.await.unwrap_or(false) as u8]
            }
            KIND_BUNDLE => {
                let (tx, rx) = oneshot::channel();
                self.emit(Event::BundleRequest { from: peer, reply: tx }).await;
                match rx.await {
                    Ok(Some(bundle)) => [&[1u8][..], &bundle].concat(),
                    _ => vec![0],
                }
            }
            _ => return Err(P2pError::Protocol("unknown request")),
        };
        send.write_all(&reply).await?;
        send.finish()?;
        Ok(())
    }

    // -- dialing -----------------------------------------------------------------

    /// Reach a device: reuse an open connection, or dial `addrs` in turn.
    /// With `expect`, the peer must prove it is that device.
    pub async fn connect(&self, expect: Option<PeerKey>, addrs: &[SocketAddr]) -> Result<Peer, P2pError> {
        if let Some((peer, _)) = expect.and_then(|k| self.cached(&k)) {
            return Ok(peer);
        }
        let mut last = P2pError::Unreachable;
        for &addr in addrs {
            match timeout(DIAL_TIMEOUT, self.dial(addr, expect)).await {
                Ok(Ok(peer)) => return Ok(peer),
                Ok(Err(e)) => last = e,
                Err(_) => last = P2pError::Unreachable,
            }
        }
        Err(last)
    }

    async fn dial(&self, addr: SocketAddr, expect: Option<PeerKey>) -> Result<Peer, P2pError> {
        let dial = self.dial[usize::from(cq_core::kem::hqc_enabled())].clone();
        let conn = self.endpoint.connect_with(dial, addr, tls::SERVER_NAME)?.await?;
        let ex = hello::exporter(&conn)?;
        let (mut send, mut recv) = conn.open_bi().await?;
        send.write_all(&hello::make(&self.shared.id, &ex, ROLE_DIALER, None, &self.announced())).await?;
        send.finish()?;
        let theirs = timeout(HELLO_TIMEOUT, recv.read_to_end(MAX_HELLO)).await??;
        let hello::Hello { peer, observed, announced } = hello::check(&theirs, &ex, ROLE_LISTENER)?;
        if peer.key() == self.key() {
            conn.close(0u32.into(), b"self");
            return Err(P2pError::Handshake("that address is this device"));
        }
        if expect.is_some_and(|k| k != peer.key()) {
            conn.close(0u32.into(), b"unexpected peer");
            return Err(P2pError::Handshake("a different device answered at that address"));
        }
        if let Some(o) = observed {
            *self.shared.observed.lock().expect("lock") = Some(o);
        }
        self.register(peer.clone(), conn, addr, announced).await;
        Ok(peer)
    }

    async fn request(&self, to: PeerKey, addrs: &[SocketAddr], frame: &[u8]) -> Result<Vec<u8>, P2pError> {
        for attempt in 0..2 {
            self.connect(Some(to), addrs).await?;
            let Some((_, conn)) = self.cached(&to) else { continue };
            let result = timeout(REQUEST_TIMEOUT, async {
                let (mut send, mut recv) = conn.open_bi().await?;
                send.write_all(frame).await?;
                send.finish()?;
                Ok::<_, P2pError>(recv.read_to_end(MAX_FRAME).await?)
            })
            .await;
            match result {
                Ok(Ok(reply)) => return Ok(reply),
                // A stale connection (the other side moved networks): drop it
                // and dial again once.
                _ if attempt == 0 => {
                    conn.close(0u32.into(), b"stale");
                    self.forget(&to, &conn);
                }
                Ok(Err(e)) => return Err(e),
                Err(_) => return Err(P2pError::Unreachable),
            }
        }
        Err(P2pError::Unreachable)
    }

    /// Hand a sealed envelope to a device. `Ok` means it confirmed storage.
    pub async fn deliver(&self, to: PeerKey, addrs: &[SocketAddr], envelope: &[u8]) -> Result<(), P2pError> {
        let frame = [&[KIND_ENVELOPE][..], envelope].concat();
        match self.request(to, addrs, &frame).await?.as_slice() {
            [1] => Ok(()),
            _ => Err(P2pError::Refused),
        }
    }

    /// Send an encrypted file ahead of the envelope that refers to it.
    pub async fn send_blob(&self, to: PeerKey, addrs: &[SocketAddr], id: &[u8; 32], data: &[u8]) -> Result<(), P2pError> {
        let frame = [&[KIND_BLOB][..], id, data].concat();
        match self.request(to, addrs, &frame).await?.as_slice() {
            [1] => Ok(()),
            _ => Err(P2pError::Refused),
        }
    }

    /// Ask a device for a prekey bundle (to message it for the first time).
    pub async fn fetch_bundle(&self, to: PeerKey, addrs: &[SocketAddr]) -> Result<Vec<u8>, P2pError> {
        let reply = self.request(to, addrs, &[KIND_BUNDLE]).await?;
        match reply.split_first() {
            Some((1, bundle)) => Ok(bundle.to_vec()),
            _ => Err(P2pError::Refused),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use cq_core::identity::{DeviceCertificate, MasterSeed};
    use cq_core::kem::HybridKemSecretKey;
    use cq_core::sig::{DeviceSigningKey, RootSigningKey};

    pub(crate) fn identity_for(root: &RootSigningKey, device_id: u32) -> Identity {
        let signing = DeviceSigningKey::generate();
        let certificate = DeviceCertificate::issue(
            root,
            device_id,
            signing.verifying_key(),
            HybridKemSecretKey::generate().public_key(),
            vec![5; 33],
            cq_core::now_unix(),
        );
        Identity { root: root.verifying_key(), certificate, signing }
    }

    pub(crate) fn identity() -> Identity {
        identity_for(&MasterSeed::generate().root_key(), 1)
    }

    fn local() -> SocketAddr {
        "127.0.0.1:0".parse().unwrap()
    }

    /// Answer every request the way an app would.
    fn auto_answer(mut rx: mpsc::Receiver<Event>, log: mpsc::UnboundedSender<(PeerKey, Vec<u8>)>) {
        tokio::spawn(async move {
            while let Some(e) = rx.recv().await {
                match e {
                    Event::Envelope { from, data, accept } => {
                        let _ = log.send((from.key(), data));
                        let _ = accept.send(true);
                    }
                    Event::Blob { from, id, data, accept } => {
                        let _ = log.send((from.key(), [&id[..], &data].concat()));
                        let _ = accept.send(true);
                    }
                    Event::BundleRequest { reply, .. } => {
                        let _ = reply.send(Some(b"a prekey bundle".to_vec()));
                    }
                    Event::Connected { .. } => {}
                }
            }
        });
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn devices_talk_both_ways_over_one_connection() {
        let (a, a_rx) = Node::bind(identity(), local()).unwrap();
        let (b, b_rx) = Node::bind(identity(), local()).unwrap();
        let (a_log, mut a_got) = mpsc::unbounded_channel();
        let (b_log, mut b_got) = mpsc::unbounded_channel();
        auto_answer(a_rx, a_log);
        auto_answer(b_rx, b_log);

        let b_addr = b.local_addr().unwrap();
        a.deliver(b.key(), &[b_addr], b"sealed envelope").await.unwrap();
        assert_eq!(b_got.recv().await.unwrap(), (a.key(), b"sealed envelope".to_vec()));

        // B answers over the connection A opened, without knowing A's address.
        b.deliver(a.key(), &[], b"reply").await.unwrap();
        assert_eq!(a_got.recv().await.unwrap(), (b.key(), b"reply".to_vec()));

        // Files and prekey bundles.
        let id = [9u8; 32];
        a.send_blob(b.key(), &[b_addr], &id, &vec![1u8; 100_000]).await.unwrap();
        assert_eq!(b_got.recv().await.unwrap().1.len(), 32 + 100_000);
        assert_eq!(a.fetch_bundle(b.key(), &[b_addr]).await.unwrap(), b"a prekey bundle");
        assert!(a.is_connected(&b.key()) && b.is_connected(&a.key()));
        assert_eq!(a.observed_addr().unwrap().port(), a.local_addr().unwrap().port());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hellos_carry_where_each_side_can_be_reached() {
        let (a, _) = Node::bind(identity(), local()).unwrap();
        let (b, mut b_rx) = Node::bind(identity(), local()).unwrap();
        let elsewhere: SocketAddr = "203.0.113.9:47475".parse().unwrap();
        a.set_announced(vec![elsewhere, a.local_addr().unwrap()]);
        a.connect(Some(b.key()), &[b.local_addr().unwrap()]).await.unwrap();
        loop {
            match b_rx.recv().await.unwrap() {
                Event::Connected { peer, announced, .. } => {
                    assert_eq!(peer.key(), a.key());
                    assert_eq!(announced, vec![elsewhere, a.local_addr().unwrap()]);
                    break;
                }
                _ => continue,
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_different_device_at_the_address_is_refused() {
        let (a, _) = Node::bind(identity(), local()).unwrap();
        let (b, _) = Node::bind(identity(), local()).unwrap();
        let (c, _) = Node::bind(identity(), local()).unwrap();
        let err = a.deliver(b.key(), &[c.local_addr().unwrap()], b"for b").await;
        assert!(matches!(err, Err(P2pError::Handshake(_))), "{err:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn impostors_cannot_claim_an_account() {
        let (b, b_rx) = Node::bind(identity(), local()).unwrap();
        let (log, mut got) = mpsc::unbounded_channel();
        auto_answer(b_rx, log);
        let alice_root = MasterSeed::generate().root_key();
        // Mallory presents Alice's root key with a certificate from her own root.
        let mallory = identity();
        let fake = Identity { root: alice_root.verifying_key(), certificate: mallory.certificate, signing: mallory.signing };
        let (m, _) = Node::bind(fake, local()).unwrap();
        assert!(m.deliver(b.key(), &[b.local_addr().unwrap()], b"x").await.is_err());
        // Or a genuine certificate with a signing key that is not in it.
        let real = identity_for(&alice_root, 2);
        let stolen = Identity { root: real.root, certificate: real.certificate, signing: DeviceSigningKey::generate() };
        let (m2, _) = Node::bind(stolen, local()).unwrap();
        assert!(m2.deliver(b.key(), &[b.local_addr().unwrap()], b"x").await.is_err());
        assert!(got.try_recv().is_err(), "nothing was delivered");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn classical_only_tls_cannot_connect() {
        let (b, _) = Node::bind(identity(), local()).unwrap();
        let mut ep = Endpoint::client(local()).unwrap();
        ep.set_default_client_config(tls::classical_client_config().unwrap());
        let r = ep.connect(b.local_addr().unwrap(), tls::SERVER_NAME).unwrap().await;
        assert!(r.is_err(), "a client without ML-KEM must be refused");
        // The same client with the post-quantum hybrid gets through the TLS layer,
        // with or without the HQC layer.
        for hqc in [false, true] {
            ep.set_default_client_config(tls::client_config_for(hqc).unwrap());
            assert!(ep.connect(b.local_addr().unwrap(), tls::SERVER_NAME).unwrap().await.is_ok());
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hqc_layer_is_negotiated_when_switched_on() {
        let server = Endpoint::server(tls::hqc_only_server_config().unwrap(), local()).unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(async move {
            while let Some(incoming) = server.accept().await {
                tokio::spawn(async move {
                    if let Ok(c) = incoming.await {
                        c.closed().await;
                    }
                });
            }
        });
        let ep = Endpoint::client(local()).unwrap();
        let plain = ep.connect_with(tls::client_config_for(false).unwrap(), addr, tls::SERVER_NAME).unwrap().await;
        assert!(plain.is_err(), "a server that requires HQC refuses a client without it");
        let hqc = ep.connect_with(tls::client_config_for(true).unwrap(), addr, tls::SERVER_NAME).unwrap().await;
        assert!(hqc.is_ok(), "X25519 + ML-KEM-1024 + HQC-256 handshake: {:?}", hqc.err());
    }
}
