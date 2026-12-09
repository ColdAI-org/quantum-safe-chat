//! Cold Quantum Bluetooth mesh: the transport-independent protocol.
//!
//! Inspired by BitChat's design (multi-hop BLE relay with a hop limit,
//! duplicate suppression, fragmentation to BLE-sized frames and
//! store-and-forward), with two changes:
//!
//! * **Payloads are Cold Quantum sealed envelopes**: the same post-quantum
//!   hybrid KEM (ML-KEM-768 + X25519), PQ-signed handshake and Signal Triple
//!   Ratchet as messages that travel through the relay server. Relays carry
//!   ciphertext they cannot read.
//! * **No identities on the air**: packets are addressed with rotating tags,
//!   `HMAC-SHA256(secret, hour)`, where the secret is shared only with the
//!   recipient's contacts inside end-to-end encrypted messages. A bystander
//!   cannot tell who a packet is for or link tags from one hour to the next.
//!   Every node relays every packet, including its own, so delivery is not
//!   visible either.
//!
//! The radio layer (advertising, GATT characteristics, connection handling)
//! lives in the apps; it only moves the byte frames produced here.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::collections::{HashMap, VecDeque};
use thiserror::Error;

pub const VERSION: u8 = 1;
/// Hop limit. Relays clamp larger values to this.
pub const MAX_TTL: u8 = 7;
/// Bytes of payload per fragment, sized for a 512-byte BLE ATT MTU.
pub const FRAGMENT_DATA: usize = 469;
/// Largest message the mesh reassembles: text, small images, and the first
/// message to a new contact, which carries category-5 post-quantum signatures
/// (about 90 KB).
pub const MAX_MESSAGE: usize = 256 * 1024;
/// How long fragments wait for their siblings, in seconds.
pub const REASSEMBLY_TIMEOUT: u64 = 120;
/// How long packets are remembered for duplicate suppression, in seconds.
/// Longer than a packet can survive in the mesh (hops x store window).
pub const SEEN_TTL: u64 = 2 * 3600;
/// How long a relay keeps packets for peers that connect later, in seconds.
pub const STORE_TTL: u64 = 15 * 60;
/// Tag rotation period, in seconds.
pub const TAG_PERIOD: u64 = 3600;

const HEADER: usize = 1 + 1 + 1 + 16 + 16 + 2;
const FRAG_HEADER: usize = 16 + 2 + 2;
const MAX_SEEN: usize = 8192;
const MAX_PARTIALS: usize = 256;
const MAX_STORED: usize = 1024;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum MeshError {
    #[error("malformed packet")]
    Malformed,
    #[error("unsupported packet version {0}")]
    Version(u8),
    #[error("message too large for the mesh")]
    TooLarge,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A whole sealed envelope.
    Message = 1,
    /// One piece of a sealed envelope.
    Fragment = 2,
}

/// One frame on the air.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packet {
    pub kind: Kind,
    pub ttl: u8,
    /// Random per packet; used to drop duplicates.
    pub id: [u8; 16],
    /// Rotating recipient tag.
    pub tag: [u8; 16],
    pub payload: Vec<u8>,
}

impl Packet {
    /// `version | kind | ttl | id | tag | u16 len | payload`
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER + self.payload.len());
        out.push(VERSION);
        out.push(self.kind as u8);
        out.push(self.ttl);
        out.extend_from_slice(&self.id);
        out.extend_from_slice(&self.tag);
        out.extend_from_slice(&(self.payload.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    pub fn decode(b: &[u8]) -> Result<Self, MeshError> {
        if b.len() < HEADER {
            return Err(MeshError::Malformed);
        }
        if b[0] != VERSION {
            return Err(MeshError::Version(b[0]));
        }
        let kind = match b[1] {
            1 => Kind::Message,
            2 => Kind::Fragment,
            _ => return Err(MeshError::Malformed),
        };
        let len = u16::from_be_bytes([b[35], b[36]]) as usize;
        if b.len() != HEADER + len {
            return Err(MeshError::Malformed);
        }
        Ok(Packet {
            kind,
            ttl: b[2],
            id: b[3..19].try_into().expect("16 bytes"),
            tag: b[19..35].try_into().expect("16 bytes"),
            payload: b[HEADER..].to_vec(),
        })
    }
}

fn random16() -> [u8; 16] {
    cq_core::rand::array::<16>()
}

// ---------------------------------------------------------------------------
// Rotating recipient tags
// ---------------------------------------------------------------------------

pub fn epoch(now: u64) -> u64 {
    now / TAG_PERIOD
}

/// The tag for `secret` during `epoch`.
pub fn tag(secret: &[u8; 32], epoch: u64) -> [u8; 16] {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret).expect("HMAC takes any key length");
    mac.update(b"cq/v1/mesh/tag");
    mac.update(&epoch.to_be_bytes());
    mac.finalize().into_bytes()[..16].try_into().expect("16 bytes")
}

/// Whether `t` belongs to `secret` now (allowing one period of clock skew).
pub fn tag_matches(secret: &[u8; 32], t: &[u8; 16], now: u64) -> bool {
    let e = epoch(now);
    [e.saturating_sub(1), e, e + 1].iter().any(|&x| {
        let candidate = tag(secret, x);
        // Constant-time comparison.
        candidate.iter().zip(t).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
    })
}

// ---------------------------------------------------------------------------
// Sending
// ---------------------------------------------------------------------------

/// Turn a sealed envelope into frames, fragmenting when it does not fit
/// `mtu` bytes.
pub fn frames(envelope: &[u8], recipient_tag: [u8; 16], ttl: u8, mtu: usize) -> Result<Vec<Packet>, MeshError> {
    if envelope.len() > MAX_MESSAGE {
        return Err(MeshError::TooLarge);
    }
    let ttl = ttl.clamp(1, MAX_TTL);
    if HEADER + envelope.len() <= mtu {
        return Ok(vec![Packet { kind: Kind::Message, ttl, id: random16(), tag: recipient_tag, payload: envelope.to_vec() }]);
    }
    let chunk = FRAGMENT_DATA.min(mtu.saturating_sub(HEADER + FRAG_HEADER)).max(16);
    let message_id = random16();
    let total = envelope.len().div_ceil(chunk);
    Ok(envelope
        .chunks(chunk)
        .enumerate()
        .map(|(i, data)| {
            let mut payload = Vec::with_capacity(FRAG_HEADER + data.len());
            payload.extend_from_slice(&message_id);
            payload.extend_from_slice(&(i as u16).to_be_bytes());
            payload.extend_from_slice(&(total as u16).to_be_bytes());
            payload.extend_from_slice(data);
            Packet { kind: Kind::Fragment, ttl, id: random16(), tag: recipient_tag, payload }
        })
        .collect())
}

// ---------------------------------------------------------------------------
// Receiving and relaying
// ---------------------------------------------------------------------------

/// What a node should do after receiving a frame.
#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    /// A complete envelope addressed to us: open it with the session layer.
    Deliver(Vec<u8>),
    /// Send this frame on to every other neighbour.
    Relay(Packet),
}

struct Partial {
    total: usize,
    parts: Vec<Option<Vec<u8>>>,
    received: usize,
    bytes: usize,
    started: u64,
}

/// Mesh state for one device.
pub struct Node {
    secrets: Vec<[u8; 32]>,
    seen: HashMap<[u8; 16], u64>,
    seen_order: VecDeque<([u8; 16], u64)>,
    partials: HashMap<[u8; 16], Partial>,
    stored: VecDeque<(u64, Packet)>,
}

impl Node {
    /// `secrets` are this device's tag secrets (usually one).
    pub fn new(secrets: Vec<[u8; 32]>) -> Self {
        Self { secrets, seen: HashMap::new(), seen_order: VecDeque::new(), partials: HashMap::new(), stored: VecDeque::new() }
    }

    fn for_us(&self, t: &[u8; 16], now: u64) -> bool {
        self.secrets.iter().any(|s| tag_matches(s, t, now))
    }

    /// Remember our own frames so echoes from neighbours are ignored.
    pub fn mark_sent(&mut self, packets: &[Packet], now: u64) {
        for p in packets {
            self.remember(p.id, now);
        }
    }

    fn remember(&mut self, id: [u8; 16], now: u64) -> bool {
        if self.seen.contains_key(&id) {
            return false;
        }
        self.seen.insert(id, now);
        self.seen_order.push_back((id, now));
        while self.seen_order.len() > MAX_SEEN {
            if let Some((old, _)) = self.seen_order.pop_front() {
                self.seen.remove(&old);
            }
        }
        true
    }

    /// Handle a frame from a neighbour.
    pub fn receive(&mut self, raw: &[u8], now: u64) -> Vec<Action> {
        self.prune(now);
        let Ok(packet) = Packet::decode(raw) else { return Vec::new() };
        if !self.remember(packet.id, now) {
            return Vec::new();
        }
        let mut actions = Vec::new();
        let mine = self.for_us(&packet.tag, now);
        if mine {
            match packet.kind {
                Kind::Message => actions.push(Action::Deliver(packet.payload.clone())),
                Kind::Fragment => {
                    if let Some(whole) = self.reassemble(&packet.payload, now) {
                        actions.push(Action::Deliver(whole));
                    }
                }
            }
        }
        // Relay everything, including our own mail, so neighbours cannot tell
        // which packets were for us.
        let ttl = packet.ttl.min(MAX_TTL);
        if ttl > 1 {
            let fwd = Packet { ttl: ttl - 1, ..packet };
            if !mine {
                self.stored.push_back((now, fwd.clone()));
                while self.stored.len() > MAX_STORED {
                    self.stored.pop_front();
                }
            }
            actions.push(Action::Relay(fwd));
        }
        actions
    }

    fn reassemble(&mut self, payload: &[u8], now: u64) -> Option<Vec<u8>> {
        if payload.len() <= FRAG_HEADER {
            return None;
        }
        let message_id: [u8; 16] = payload[..16].try_into().ok()?;
        let index = u16::from_be_bytes([payload[16], payload[17]]) as usize;
        let total = u16::from_be_bytes([payload[18], payload[19]]) as usize;
        let data = &payload[FRAG_HEADER..];
        if total == 0 || index >= total || total > MAX_MESSAGE.div_ceil(16) {
            return None;
        }
        if !self.partials.contains_key(&message_id) && self.partials.len() >= MAX_PARTIALS {
            return None;
        }
        let p = self.partials.entry(message_id).or_insert_with(|| Partial {
            total,
            parts: vec![None; total],
            received: 0,
            bytes: 0,
            started: now,
        });
        if p.total != total || p.parts[index].is_some() {
            return None;
        }
        if p.bytes + data.len() > MAX_MESSAGE {
            self.partials.remove(&message_id);
            return None;
        }
        p.parts[index] = Some(data.to_vec());
        p.received += 1;
        p.bytes += data.len();
        if p.received < p.total {
            return None;
        }
        let p = self.partials.remove(&message_id)?;
        Some(p.parts.into_iter().flatten().flatten().collect())
    }

    /// Frames to hand to a neighbour that just connected (store-and-forward).
    pub fn on_peer_connected(&mut self, now: u64) -> Vec<Packet> {
        self.prune(now);
        self.stored.iter().map(|(_, p)| p.clone()).collect()
    }

    /// Drop expired state.
    pub fn prune(&mut self, now: u64) {
        while let Some((id, t)) = self.seen_order.front() {
            if now.saturating_sub(*t) <= SEEN_TTL {
                break;
            }
            self.seen.remove(id);
            self.seen_order.pop_front();
        }
        self.partials.retain(|_, p| now.saturating_sub(p.started) <= REASSEMBLY_TIMEOUT);
        while let Some((t, _)) = self.stored.front() {
            if now.saturating_sub(*t) <= STORE_TTL {
                break;
            }
            self.stored.pop_front();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_796_601_600;

    fn secret(n: u8) -> [u8; 32] {
        [n; 32]
    }

    #[test]
    fn packets_round_trip_and_reject_garbage() {
        let p = Packet { kind: Kind::Message, ttl: 7, id: [1; 16], tag: [2; 16], payload: b"sealed".to_vec() };
        assert_eq!(Packet::decode(&p.encode()).unwrap(), p);
        let mut bad = p.encode();
        bad[0] = 9;
        assert_eq!(Packet::decode(&bad), Err(MeshError::Version(9)));
        assert_eq!(Packet::decode(&p.encode()[..20]), Err(MeshError::Malformed));
        let mut long = p.encode();
        long.push(0);
        assert_eq!(Packet::decode(&long), Err(MeshError::Malformed));
    }

    #[test]
    fn tags_rotate_and_only_match_their_secret() {
        let s = secret(1);
        let t = tag(&s, epoch(NOW));
        assert!(tag_matches(&s, &t, NOW));
        assert!(tag_matches(&s, &t, NOW + TAG_PERIOD)); // clock skew
        assert!(!tag_matches(&s, &t, NOW + 3 * TAG_PERIOD));
        assert!(!tag_matches(&secret(2), &t, NOW));
        assert_ne!(tag(&s, 1), tag(&s, 2));
    }

    #[test]
    fn fragments_reassemble_in_any_order_with_duplicates() {
        let envelope: Vec<u8> = (0..5000u32).map(|i| (i % 253) as u8).collect();
        let mut frames = frames(&envelope, tag(&secret(1), epoch(NOW)), 7, 512).unwrap();
        assert!(frames.len() > 10);
        assert!(frames.iter().all(|f| f.encode().len() <= 512));
        frames.reverse();
        let dup = frames[3].clone();
        frames.insert(5, dup);
        let mut node = Node::new(vec![secret(1)]);
        let delivered: Vec<Vec<u8>> = frames
            .iter()
            .flat_map(|f| node.receive(&f.encode(), NOW))
            .filter_map(|a| match a {
                Action::Deliver(d) => Some(d),
                _ => None,
            })
            .collect();
        assert_eq!(delivered, vec![envelope]);
    }

    #[test]
    fn incomplete_messages_expire() {
        let envelope = vec![7u8; 3000];
        let frames = frames(&envelope, tag(&secret(1), epoch(NOW)), 7, 512).unwrap();
        let mut node = Node::new(vec![secret(1)]);
        for f in &frames[..frames.len() - 1] {
            node.receive(&f.encode(), NOW);
        }
        let last = frames.last().unwrap().encode();
        let late = node.receive(&last, NOW + REASSEMBLY_TIMEOUT + 1);
        assert!(!late.iter().any(|a| matches!(a, Action::Deliver(_))));
    }

    /// A line of phones: 0 - 1 - 2 - ... Each relays to its neighbours.
    fn run_line(n: usize, ttl: u8, recipient: usize) -> (usize, Vec<Vec<u8>>) {
        let mut nodes: Vec<Node> = (0..n).map(|i| Node::new(vec![secret(i as u8 + 1)])).collect();
        let envelope = b"post-quantum sealed envelope".to_vec();
        let first = frames(&envelope, tag(&secret(recipient as u8 + 1), epoch(NOW)), ttl, 512).unwrap();
        nodes[0].mark_sent(&first, NOW);
        let mut queue: VecDeque<(usize, Vec<u8>)> = first.iter().map(|p| (1usize, p.encode())).collect();
        let mut transmissions = 0;
        let mut delivered = Vec::new();
        while let Some((at, raw)) = queue.pop_front() {
            transmissions += 1;
            for action in nodes[at].receive(&raw, NOW) {
                match action {
                    Action::Deliver(d) => delivered.push(d),
                    Action::Relay(p) => {
                        for next in [at.wrapping_sub(1), at + 1] {
                            if next < n {
                                queue.push_back((next, p.encode()));
                            }
                        }
                    }
                }
            }
        }
        (transmissions, delivered)
    }

    #[test]
    fn multi_hop_delivery_respects_the_hop_limit() {
        let (_, got) = run_line(6, 7, 5);
        assert_eq!(got, vec![b"post-quantum sealed envelope".to_vec()]);
        let (_, got) = run_line(6, 3, 5);
        assert!(got.is_empty(), "three hops cannot reach the sixth phone");
        // Floods stay finite thanks to duplicate suppression.
        let (tx, _) = run_line(20, 7, 19);
        assert!(tx < 40, "{tx} transmissions");
    }

    #[test]
    fn relays_clamp_ttl_store_and_forward() {
        let mut relay = Node::new(vec![secret(9)]);
        let p = Packet { kind: Kind::Message, ttl: 200, id: [5; 16], tag: [6; 16], payload: vec![1, 2, 3] };
        let out = relay.receive(&p.encode(), NOW);
        assert_eq!(out, vec![Action::Relay(Packet { ttl: MAX_TTL - 1, ..p.clone() })]);
        // The same frame again is ignored.
        assert!(relay.receive(&p.encode(), NOW + 1).is_empty());
        // A phone that comes into range later still gets it...
        assert_eq!(relay.on_peer_connected(NOW + 60).len(), 1);
        // ...but not after the store window.
        assert!(relay.on_peer_connected(NOW + STORE_TTL + 1).is_empty());
        // Echoes arriving after the store window are still recognised.
        assert!(relay.receive(&p.encode(), NOW + STORE_TTL + 2).is_empty());
    }

    #[test]
    fn oversized_messages_are_refused() {
        assert_eq!(frames(&vec![0; MAX_MESSAGE + 1], [0; 16], 7, 512), Err(MeshError::TooLarge));
    }
}
