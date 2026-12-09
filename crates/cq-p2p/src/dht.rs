//! Finding contacts with no server: encrypted, rotating records on the
//! BitTorrent Mainline DHT (BEP 44 mutable items), a public network that
//! nobody owns.
//!
//! Every device has a locator secret that it shares only with its contacts,
//! inside end-to-end encrypted messages or the contact QR code. Each hour that
//! secret yields a fresh DHT signing key and a fresh encryption key, so:
//!
//! * only contacts can find the record, and only they can read the addresses;
//! * nobody else can link one hour's record to the next.
//!
//! A contact could overwrite the record (they can derive the signing key). The
//! worst that does is point people at a wrong address: connections are still
//! authenticated by the post-quantum hello, so nobody can impersonate you.
//!
//! Most devices sit behind a home or mobile router that drops calls nobody
//! asked for. So each record also carries a *door* key. A device that cannot
//! dial a contact leaves a sealed [`Knock`] at the contact's door (another
//! rotating DHT item); the contact dials back while the knocker keeps dialling,
//! and the packets going out on both sides open both routers (UDP hole
//! punching). Only the contact can read a knock.

use crate::P2pError;
use cq_core::aead;
use cq_core::encoding::{Reader, Writer};
use hmac::{Hmac, KeyInit, Mac};
use mainline::{MutableItem, SigningKey};
use sha2::Sha256;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use x25519_dalek::{PublicKey as DoorKey, StaticSecret};

pub const EPOCH_SECS: u64 = 3600;
/// Version 2 added the door key.
const VERSION: u8 = 2;
const MAX_ADDRS: usize = 8;
/// BEP 44 limit for an item's value.
const MAX_VALUE: usize = 1000;
/// How long a knock stays valid.
pub const KNOCK_TTL: u64 = 300;
/// Addresses carried in a knock (they share a door with other knocks).
pub const MAX_KNOCK_ADDRS: usize = 4;

/// Where a device can be reached right now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub device_id: u8,
    pub addrs: Vec<SocketAddr>,
    pub timestamp: u64,
    /// X25519 key for knocks this hour (see [`Knock`]).
    pub door: Option<[u8; 32]>,
}

/// "Please dial me back": left at a contact's door when dialling them failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Knock {
    /// The device that knocks: the one that will answer the call-back.
    pub from: ([u8; 32], u8),
    /// Where to dial it.
    pub addrs: Vec<SocketAddr>,
    pub timestamp: u64,
}

fn derive(secret: &[u8; 32], label: &[u8], epoch: u64) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret).expect("any key length");
    mac.update(label);
    mac.update(&epoch.to_be_bytes());
    mac.finalize().into_bytes().into()
}

/// BEP 44 requires Ed25519 signatures on DHT items, so a quantum computer
/// could forge an item and push our record out (it still could not read or
/// fake its sealed contents). Each record is therefore published under
/// [`RECORD_KEYS`] independent keys that change every hour: blocking a device
/// means breaking all of them within the hour, and contacts also remember
/// addresses they learned over post-quantum connections.
pub const RECORD_KEYS: usize = 2;

pub fn signing_key(secret: &[u8; 32], epoch: u64) -> SigningKey {
    signing_key_n(secret, epoch, 0)
}

fn signing_key_n(secret: &[u8; 32], epoch: u64, n: usize) -> SigningKey {
    let label: &[u8] = if n == 0 { b"cq/v1/dht/sign" } else { b"cq/v2/dht/sign-backup" };
    SigningKey::from_bytes(&derive(secret, label, epoch))
}

pub fn public_key(secret: &[u8; 32], epoch: u64) -> [u8; 32] {
    signing_key(secret, epoch).verifying_key().to_bytes()
}

fn write_addrs(w: &mut Writer, addrs: &[SocketAddr], max: usize) {
    w.u8(addrs.len().min(max) as u8);
    for a in addrs.iter().take(max) {
        match a.ip() {
            IpAddr::V4(ip) => w.u8(4).bytes(&ip.octets()),
            IpAddr::V6(ip) => w.u8(6).bytes(&ip.octets()),
        };
        w.u32(a.port() as u32);
    }
}

fn read_addrs(r: &mut Reader, max: usize) -> Option<Vec<SocketAddr>> {
    let n = r.u8().ok()? as usize;
    if n > max {
        return None;
    }
    let mut addrs = Vec::with_capacity(n);
    for _ in 0..n {
        let ip: IpAddr = match (r.u8().ok()?, r.bytes().ok()?) {
            (4, o) => <[u8; 4]>::try_from(o).ok()?.into(),
            (6, o) => <[u8; 16]>::try_from(o).ok()?.into(),
            _ => return None,
        };
        let port = u16::try_from(r.u32().ok()?).ok()?;
        addrs.push(SocketAddr::new(ip, port));
    }
    Some(addrs)
}

fn encode(r: &Record) -> Vec<u8> {
    let mut w = Writer::new();
    w.u8(VERSION).u8(r.device_id).u64(r.timestamp);
    write_addrs(&mut w, &r.addrs, MAX_ADDRS);
    match &r.door {
        Some(d) => w.u8(1).bytes(d),
        None => w.u8(0),
    };
    w.finish()
}

fn decode(b: &[u8]) -> Option<Record> {
    let mut r = Reader::new(b);
    let version = r.u8().ok()?;
    if version != 1 && version != VERSION {
        return None;
    }
    let device_id = r.u8().ok()?;
    let timestamp = r.u64().ok()?;
    let addrs = read_addrs(&mut r, MAX_ADDRS)?;
    let door = if version >= 2 && r.u8().ok()? == 1 { Some(<[u8; 32]>::try_from(r.bytes().ok()?).ok()?) } else { None };
    r.expect_end().ok()?;
    Some(Record { device_id, addrs, timestamp, door })
}

// -- knocks ---------------------------------------------------------------------

fn door_signing_key(secret: &[u8; 32], epoch: u64) -> SigningKey {
    SigningKey::from_bytes(&derive(secret, b"cq/v1/dht/door", epoch))
}

fn door_secret(root: &[u8; 32], epoch: u64) -> StaticSecret {
    StaticSecret::from(derive(root, b"cq/v1/dht/door-x25519", epoch))
}

/// This hour's door key for a device whose private door root is `root`.
pub fn door_public(root: &[u8; 32], epoch: u64) -> [u8; 32] {
    DoorKey::from(&door_secret(root, epoch)).to_bytes()
}

/// A knock's key needs both the X25519 secret (only the door owner and the
/// knocker have it) and a key from the contact's locator secret (only people
/// holding the contact's link have that). A quantum computer that breaks
/// X25519 still lacks the second, a 256-bit symmetric secret.
fn knock_key(shared: &[u8; 32], ephemeral: &[u8; 32], door: &[u8; 32], secret: &[u8; 32]) -> [u8; 32] {
    let psk = derive(secret, b"cq/v2/dht/knock-psk", 0);
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&psk).expect("any key length");
    mac.update(b"cq/v2/dht/knock");
    mac.update(shared);
    mac.update(ephemeral);
    mac.update(door);
    mac.finalize().into_bytes().into()
}

fn encode_knock(k: &Knock) -> Vec<u8> {
    let mut w = Writer::new();
    w.bytes(&k.from.0).u8(k.from.1).u64(k.timestamp);
    write_addrs(&mut w, &k.addrs, MAX_KNOCK_ADDRS);
    w.finish()
}

fn decode_knock(b: &[u8]) -> Option<Knock> {
    let mut r = Reader::new(b);
    let account = <[u8; 32]>::try_from(r.bytes().ok()?).ok()?;
    let device = r.u8().ok()?;
    let timestamp = r.u64().ok()?;
    let addrs = read_addrs(&mut r, MAX_KNOCK_ADDRS)?;
    r.expect_end().ok()?;
    Some(Knock { from: (account, device), addrs, timestamp })
}

/// Seal a knock so only the holder of `door`'s private key, who also holds
/// the locator `secret`, can read it.
pub fn seal_knock(secret: &[u8; 32], door: &[u8; 32], k: &Knock) -> Vec<u8> {
    let ephemeral = StaticSecret::from(cq_core::rand::array::<32>());
    let e = DoorKey::from(&ephemeral).to_bytes();
    let shared = ephemeral.diffie_hellman(&DoorKey::from(*door));
    let mut out = e.to_vec();
    out.extend(aead::seal(&knock_key(shared.as_bytes(), &e, door, secret), b"cq/v2/knock", &encode_knock(k)));
    out
}

pub fn open_knock(secret: &[u8; 32], root: &[u8; 32], epoch: u64, b: &[u8]) -> Option<Knock> {
    let e = <[u8; 32]>::try_from(b.get(..32)?).ok()?;
    let door_key = door_secret(root, epoch);
    let door = DoorKey::from(&door_key).to_bytes();
    let shared = door_key.diffie_hellman(&DoorKey::from(e));
    decode_knock(&aead::open(&knock_key(shared.as_bytes(), &e, &door, secret), b"cq/v2/knock", &b[32..]).ok()?)
}

fn encode_door(entries: &[(u64, Vec<u8>)]) -> Vec<u8> {
    let mut w = Writer::new();
    w.u8(entries.len() as u8);
    for (t, e) in entries {
        w.u64(*t).bytes(e);
    }
    w.finish()
}

fn decode_door(b: &[u8]) -> Vec<(u64, Vec<u8>)> {
    let mut r = Reader::new(b);
    let n = r.u8().unwrap_or(0);
    let mut out = Vec::new();
    for _ in 0..n {
        match (r.u64(), r.bytes()) {
            (Ok(t), Ok(e)) => out.push((t, e.to_vec())),
            _ => break,
        }
    }
    out
}

// -- notes between your own devices ---------------------------------------------
//
// A subscription is bought once, in the App Store or on Google Play, but it
// belongs to the identity: your computer (which has no store) and a second
// phone should have it too. There is no server to ask, so each device that
// has a store writes what its store said into a *note* on the DHT, sealed
// under a secret only your own devices hold (it comes from your recovery key;
// contacts never see it). Your other devices read the note, and every device
// writes back what it knows, so the note stays alive while any of them is
// online. Like records, notes move to fresh keys every hour.

/// How long an entry stays in the note once its subscription has ended and
/// its device has not checked again.
pub const NOTE_KEEP_SECS: u64 = 40 * 86_400;
/// Devices one note has room for.
pub const MAX_NOTE_ENTRIES: usize = 24;
const NOTE_VERSION: u8 = 1;

/// One device's word in the note: what its store last said, and when.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoteEntry {
    /// A random number the device picked for itself (not its device ID, which
    /// two devices of an identity can share by chance).
    pub device: u32,
    /// 1: App Store, 2: Google Play.
    pub store: u8,
    /// When the device last heard from its store. A later word replaces an
    /// earlier one from the same device.
    pub checked_at: u64,
    /// When the subscription ends. In the past: it ended or was refunded.
    pub until: u64,
}

/// Merge `incoming` into `notes`: per device, the entry checked last wins.
/// Entries from the future (more than a day ahead) are ignored, entries whose
/// subscription ended and that nobody has checked for [`NOTE_KEEP_SECS`] are
/// dropped, and at most [`MAX_NOTE_ENTRIES`] stay, the most recently checked.
pub fn merge_notes(notes: &mut Vec<NoteEntry>, incoming: &[NoteEntry], now: u64) {
    for e in incoming.iter().filter(|e| e.checked_at <= now + 86_400) {
        match notes.iter_mut().find(|n| n.device == e.device) {
            Some(n) if n.checked_at >= e.checked_at => {}
            Some(n) => *n = *e,
            None => notes.push(*e),
        }
    }
    let cutoff = now.saturating_sub(NOTE_KEEP_SECS);
    notes.retain(|n| n.until >= cutoff || n.checked_at >= cutoff);
    notes.sort_by(|a, b| b.checked_at.cmp(&a.checked_at).then(a.device.cmp(&b.device)));
    notes.truncate(MAX_NOTE_ENTRIES);
}

fn note_key(secret: &[u8; 32], epoch: u64, n: usize) -> SigningKey {
    let label: &[u8] = if n == 0 { b"cq/v1/dht/note-sign" } else { b"cq/v1/dht/note-sign-backup" };
    SigningKey::from_bytes(&derive(secret, label, epoch))
}

fn encode_note(entries: &[NoteEntry]) -> Vec<u8> {
    let mut w = Writer::new();
    w.u8(NOTE_VERSION).u8(entries.len().min(MAX_NOTE_ENTRIES) as u8);
    for e in entries.iter().take(MAX_NOTE_ENTRIES) {
        w.u32(e.device).u8(e.store).u64(e.checked_at).u64(e.until);
    }
    w.finish()
}

fn decode_note(b: &[u8]) -> Option<Vec<NoteEntry>> {
    let mut r = Reader::new(b);
    if r.u8().ok()? != NOTE_VERSION {
        return None;
    }
    let n = r.u8().ok()? as usize;
    if n > MAX_NOTE_ENTRIES {
        return None;
    }
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        out.push(NoteEntry { device: r.u32().ok()?, store: r.u8().ok()?, checked_at: r.u64().ok()?, until: r.u64().ok()? });
    }
    r.expect_end().ok()?;
    Some(out)
}

pub fn seal_note(secret: &[u8; 32], epoch: u64, entries: &[NoteEntry]) -> Vec<u8> {
    aead::seal(&derive(secret, b"cq/v1/dht/note-seal", epoch), b"cq/v1/dht-note", &encode_note(entries))
}

pub fn open_note(secret: &[u8; 32], epoch: u64, b: &[u8]) -> Option<Vec<NoteEntry>> {
    decode_note(&aead::open(&derive(secret, b"cq/v1/dht/note-seal", epoch), b"cq/v1/dht-note", b).ok()?)
}

pub fn seal(secret: &[u8; 32], epoch: u64, r: &Record) -> Vec<u8> {
    aead::seal(&derive(secret, b"cq/v1/dht/seal", epoch), b"cq/v1/dht-record", &encode(r))
}

pub fn open(secret: &[u8; 32], epoch: u64, b: &[u8]) -> Option<Record> {
    decode(&aead::open(&derive(secret, b"cq/v1/dht/seal", epoch), b"cq/v1/dht-record", b).ok()?)
}

/// A handle to the DHT.
pub struct Dht(mainline::async_dht::AsyncDht);

impl Dht {
    /// Join the public Mainline DHT as a client.
    pub fn public() -> Result<Self, P2pError> {
        Ok(Self(mainline::Dht::client()?.as_async()))
    }

    /// Join a separate DHT through the given bootstrap nodes (tests, or a
    /// community network).
    pub fn with_bootstrap(bootstrap: &[String], bind: Ipv4Addr) -> Result<Self, P2pError> {
        let mut b = mainline::Dht::builder();
        b.bootstrap(bootstrap).bind_address(bind);
        Ok(Self(b.build()?.as_async()))
    }

    /// Publish where this device can be reached, for this hour. Reads the
    /// current item first so the new one always has a higher sequence number.
    pub async fn publish(&self, secret: &[u8; 32], record: &Record) -> Result<(), P2pError> {
        let epoch = record.timestamp / EPOCH_SECS;
        let value = seal(secret, epoch, record);
        let mut last_err = None;
        let mut published = false;
        for n in 0..RECORD_KEYS {
            match self.put(&signing_key_n(secret, epoch, n), &value, record.timestamp).await {
                Ok(()) => published = true,
                Err(e) => last_err = Some(e),
            }
        }
        if published { Ok(()) } else { Err(last_err.unwrap_or(P2pError::Dht("not published".into()))) }
    }

    async fn put(&self, key: &SigningKey, value: &[u8], timestamp: u64) -> Result<(), P2pError> {
        let mut last_err = None;
        for _ in 0..3 {
            let current = self.0.get_mutable_most_recent(&key.verifying_key().to_bytes(), None).await;
            let cas = current.as_ref().map(|c| c.seq());
            let seq = (timestamp as i64).max(cas.map(|s| s + 1).unwrap_or(0));
            match self.0.put_mutable(MutableItem::new(key.clone(), value, seq, None), cas).await {
                Ok(_) => return Ok(()),
                Err(e) => last_err = Some(e.to_string()),
            }
        }
        Err(P2pError::Dht(last_err.unwrap_or_default()))
    }

    /// Our IPv4 address as other DHT nodes see it (the router's public
    /// address when we are behind one).
    pub async fn public_ip(&self) -> Option<IpAddr> {
        self.0.info().await.public_address().map(|a| IpAddr::V4(*a.ip()))
    }

    /// Leave a knock at the door of the device whose locator secret is
    /// `secret` and whose record gave `door`.
    pub async fn knock(&self, secret: &[u8; 32], door: &[u8; 32], knock: &Knock) -> Result<(), P2pError> {
        let epoch = knock.timestamp / EPOCH_SECS;
        let key = door_signing_key(secret, epoch);
        let entry = seal_knock(secret, door, knock);
        let mut last_err = None;
        for _ in 0..3 {
            let current = self.0.get_mutable_most_recent(&key.verifying_key().to_bytes(), None).await;
            let cas = current.as_ref().map(|c| c.seq());
            let mut entries = current.map(|c| decode_door(c.value())).unwrap_or_default();
            entries.retain(|(t, _)| knock.timestamp.saturating_sub(*t) < KNOCK_TTL);
            entries.push((knock.timestamp, entry.clone()));
            while entries.len() > 1 && encode_door(&entries).len() > MAX_VALUE {
                entries.remove(0);
            }
            let seq = (knock.timestamp as i64).max(cas.map(|s| s + 1).unwrap_or(0));
            match self.0.put_mutable(MutableItem::new(key.clone(), &encode_door(&entries), seq, None), cas).await {
                Ok(_) => return Ok(()),
                Err(e) => last_err = Some(e.to_string()),
            }
        }
        Err(P2pError::Dht(last_err.unwrap_or_default()))
    }

    /// Knocks waiting at our door (locator `secret`, private door `root`).
    pub async fn knocks(&self, secret: &[u8; 32], root: &[u8; 32], now: u64) -> Vec<Knock> {
        let e = now / EPOCH_SECS;
        let mut epochs = vec![e];
        if now % EPOCH_SECS < KNOCK_TTL {
            epochs.push(e.saturating_sub(1));
        }
        let mut out: Vec<Knock> = Vec::new();
        for epoch in epochs {
            let Some(item) =
                self.0.get_mutable_most_recent(&door_signing_key(secret, epoch).verifying_key().to_bytes(), None).await
            else {
                continue;
            };
            for (t, entry) in decode_door(item.value()) {
                if now.saturating_sub(t) >= KNOCK_TTL {
                    continue;
                }
                let k = open_knock(secret, root, e, &entry).or_else(|| open_knock(secret, root, e.saturating_sub(1), &entry));
                if let Some(k) = k.filter(|k| now.saturating_sub(k.timestamp) < KNOCK_TTL && k.timestamp <= now + 60)
                    && !out.contains(&k)
                {
                    out.push(k);
                }
            }
        }
        out
    }

    /// Add `entries` to this hour's note between your own devices (`secret`
    /// is the one only they hold) and return everything the note now says.
    /// Writes only when it adds something, under both note keys.
    pub async fn leave_note(&self, secret: &[u8; 32], entries: &[NoteEntry], now: u64) -> Result<Vec<NoteEntry>, P2pError> {
        let epoch = now / EPOCH_SECS;
        let mut all = Vec::new();
        merge_notes(&mut all, entries, now);
        let mut last_err = None;
        let mut written = false;
        for n in 0..RECORD_KEYS {
            match self.merge_note(secret, epoch, &note_key(secret, epoch, n), entries, now).await {
                Ok(note) => {
                    merge_notes(&mut all, &note, now);
                    written = true;
                }
                Err(e) => last_err = Some(e),
            }
        }
        if written { Ok(all) } else { Err(last_err.unwrap_or(P2pError::Dht("note not written".into()))) }
    }

    async fn merge_note(
        &self,
        secret: &[u8; 32],
        epoch: u64,
        key: &SigningKey,
        entries: &[NoteEntry],
        now: u64,
    ) -> Result<Vec<NoteEntry>, P2pError> {
        let mut last_err = None;
        for _ in 0..3 {
            let current = self.0.get_mutable_most_recent(&key.verifying_key().to_bytes(), None).await;
            let cas = current.as_ref().map(|c| c.seq());
            let existing = current.as_ref().and_then(|c| open_note(secret, epoch, c.value()));
            let mut merged = existing.clone().unwrap_or_default();
            merge_notes(&mut merged, entries, now);
            if existing.as_ref() == Some(&merged) {
                return Ok(merged);
            }
            let seq = (now as i64).max(cas.map(|s| s + 1).unwrap_or(0));
            let value = seal_note(secret, epoch, &merged);
            match self.0.put_mutable(MutableItem::new(key.clone(), &value, seq, None), cas).await {
                Ok(_) => return Ok(merged),
                Err(e) => last_err = Some(e.to_string()),
            }
        }
        Err(P2pError::Dht(last_err.unwrap_or_default()))
    }

    /// What your devices wrote in the note this hour and the last.
    pub async fn notes(&self, secret: &[u8; 32], now: u64) -> Vec<NoteEntry> {
        let e = now / EPOCH_SECS;
        let mut out = Vec::new();
        for epoch in [e, e.saturating_sub(1)] {
            for n in 0..RECORD_KEYS {
                let key = note_key(secret, epoch, n).verifying_key().to_bytes();
                if let Some(item) = self.0.get_mutable_most_recent(&key, None).await
                    && let Some(entries) = open_note(secret, epoch, item.value())
                {
                    merge_notes(&mut out, &entries, now);
                }
            }
        }
        out
    }

    /// Find a contact's device from its locator secret. A copy that does not
    /// open (someone forged the item) is skipped for the next key.
    pub async fn lookup(&self, secret: &[u8; 32], now: u64) -> Option<Record> {
        let e = now / EPOCH_SECS;
        for epoch in [e, e.saturating_sub(1)] {
            for n in 0..RECORD_KEYS {
                let key = signing_key_n(secret, epoch, n).verifying_key().to_bytes();
                if let Some(item) = self.0.get_mutable_most_recent(&key, None).await
                    && let Some(r) = open(secret, epoch, item.value())
                {
                    return Some(r);
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(t: u64) -> Record {
        Record {
            device_id: 3,
            addrs: vec!["192.168.1.20:50000".parse().unwrap(), "[2001:db8::1]:443".parse().unwrap()],
            timestamp: t,
            door: Some(door_public(&[9u8; 32], t / EPOCH_SECS)),
        }
    }

    fn knock(t: u64) -> Knock {
        Knock {
            from: ([5u8; 32], 2),
            addrs: vec!["203.0.113.7:47475".parse().unwrap(), "[2001:db8::7]:47475".parse().unwrap()],
            timestamp: t,
        }
    }

    #[test]
    fn only_the_door_owner_reads_a_knock() {
        let (root, secret) = ([9u8; 32], [4u8; 32]);
        let e = 499_056;
        let sealed = seal_knock(&secret, &door_public(&root, e), &knock(e * EPOCH_SECS));
        assert_eq!(open_knock(&secret, &root, e, &sealed), Some(knock(e * EPOCH_SECS)));
        assert_eq!(open_knock(&secret, &[8u8; 32], e, &sealed), None);
        assert_eq!(open_knock(&secret, &root, e + 1, &sealed), None);
        // The door key alone is not enough: the locator secret is mixed in,
        // so breaking X25519 does not open a knock without the contact's link.
        assert_eq!(open_knock(&[5u8; 32], &root, e, &sealed), None);
        // Five knocks fit one door.
        let entries: Vec<_> = (0..5).map(|i| (i, sealed.clone())).collect();
        assert!(encode_door(&entries).len() <= MAX_VALUE);
        assert_eq!(decode_door(&encode_door(&entries)), entries);
    }

    #[test]
    fn records_have_independent_backup_keys() {
        let s = [3u8; 32];
        let a = signing_key_n(&s, 10, 0).verifying_key().to_bytes();
        let b = signing_key_n(&s, 10, 1).verifying_key().to_bytes();
        assert_ne!(a, b);
        assert_eq!(a, public_key(&s, 10));
        assert_ne!(b, signing_key_n(&s, 11, 1).verifying_key().to_bytes());
    }

    #[test]
    fn version_1_records_still_open() {
        let s = [7u8; 32];
        let mut w = Writer::new();
        w.u8(1).u8(4).u64(1_796_601_600);
        write_addrs(&mut w, &["192.168.1.20:50000".parse().unwrap()], MAX_ADDRS);
        let e = 1_796_601_600 / EPOCH_SECS;
        let sealed = aead::seal(&derive(&s, b"cq/v1/dht/seal", e), b"cq/v1/dht-record", &w.finish());
        let r = open(&s, e, &sealed).unwrap();
        assert_eq!((r.device_id, r.door), (4, None));
    }

    #[test]
    fn records_are_private_and_rotate() {
        let s = [7u8; 32];
        let r = record(1_796_601_600);
        let e = r.timestamp / EPOCH_SECS;
        let sealed = seal(&s, e, &r);
        assert!(sealed.len() < 1000, "fits a BEP 44 item");
        assert_eq!(open(&s, e, &sealed), Some(r));
        assert_eq!(open(&[8u8; 32], e, &sealed), None);
        assert_eq!(open(&s, e + 1, &sealed), None);
        assert_ne!(public_key(&s, e), public_key(&s, e + 1));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn contacts_find_each_other_on_a_dht() {
        let testnet = tokio::task::spawn_blocking(|| mainline::Testnet::builder(8).build()).await.unwrap().unwrap();
        let alice = Dht::with_bootstrap(&testnet.bootstrap, Ipv4Addr::LOCALHOST).unwrap();
        let bob = Dht::with_bootstrap(&testnet.bootstrap, Ipv4Addr::LOCALHOST).unwrap();
        let secret = [42u8; 32];
        let now = cq_core::now_unix();
        alice.publish(&secret, &record(now)).await.unwrap();
        assert_eq!(bob.lookup(&secret, now).await, Some(record(now)));
        // Someone without the secret finds nothing.
        assert_eq!(bob.lookup(&[1u8; 32], now).await, None);

        // Bob cannot dial Alice, so he knocks at her door; only she reads it.
        let root = [9u8; 32];
        let door = bob.lookup(&secret, now).await.unwrap().door.unwrap();
        bob.knock(&secret, &door, &knock(now)).await.unwrap();
        let mut second = knock(now);
        second.from.1 = 3;
        alice.knock(&secret, &door, &second).await.unwrap();
        let knocks = alice.knocks(&secret, &root, now).await;
        assert_eq!(knocks, vec![knock(now), second]);
        assert!(alice.knocks(&secret, &[1u8; 32], now).await.is_empty());
        assert!(alice.knocks(&secret, &root, now + KNOCK_TTL + 1).await.is_empty());

        // Alice's phone notes its subscription; her computer reads it and
        // writes back what it knows, and the phone's later word wins.
        let own = [77u8; 32];
        let phone = NoteEntry { device: 11, store: 1, checked_at: now - 60, until: now + 30 * 86_400 };
        let laptop = Dht::with_bootstrap(&testnet.bootstrap, Ipv4Addr::LOCALHOST).unwrap();
        assert!(laptop.notes(&own, now).await.is_empty());
        alice.leave_note(&own, &[phone], now).await.unwrap();
        assert_eq!(laptop.notes(&own, now).await, vec![phone]);
        assert!(laptop.notes(&secret, now).await.is_empty(), "a contact's secret opens nothing");
        let other = NoteEntry { device: 12, store: 2, checked_at: now - 30, until: now + 86_400 };
        assert_eq!(laptop.leave_note(&own, &[phone, other], now).await.unwrap(), vec![other, phone]);
        let refunded = NoteEntry { checked_at: now, until: now, ..phone };
        alice.leave_note(&own, &[refunded], now).await.unwrap();
        // The laptop still holds the old word, but writing it back changes nothing.
        laptop.leave_note(&own, &[phone], now).await.unwrap();
        assert_eq!(bob.notes(&own, now).await, vec![refunded, other]);
    }

    #[test]
    fn notes_keep_each_devices_latest_word() {
        let now = 1_800_000_000;
        let a = NoteEntry { device: 1, store: 1, checked_at: now - 100, until: now + 1000 };
        let b = NoteEntry { device: 2, store: 2, checked_at: now - 50, until: now + 10 };
        let mut notes = vec![a];
        merge_notes(&mut notes, &[b], now);
        assert_eq!(notes, vec![b, a], "latest check first");
        // An older word from a device never replaces a newer one.
        merge_notes(&mut notes, &[NoteEntry { checked_at: now - 200, until: now + 99_999, ..a }], now);
        assert_eq!(notes, vec![b, a]);
        // A newer one does: here a refund.
        let refund = NoteEntry { checked_at: now, until: now - 1, ..a };
        merge_notes(&mut notes, &[refund], now);
        assert_eq!(notes, vec![refund, b]);
        // Words from the future are ignored; long-ended, long-unchecked ones go.
        merge_notes(&mut notes, &[NoteEntry { device: 3, store: 1, checked_at: now + 2 * 86_400, until: now }], now);
        assert_eq!(notes.len(), 2);
        merge_notes(&mut notes, &[], now + NOTE_KEEP_SECS + 2000);
        assert!(notes.is_empty());

        // A full note fits a DHT item and opens only with the right secret.
        let many: Vec<NoteEntry> =
            (0..40).map(|i| NoteEntry { device: i, store: 1, checked_at: now - i as u64, until: now }).collect();
        let mut full = Vec::new();
        merge_notes(&mut full, &many, now);
        assert_eq!(full.len(), MAX_NOTE_ENTRIES);
        assert_eq!(full[0].device, 0);
        let sealed = seal_note(&[5u8; 32], 7, &full);
        assert!(sealed.len() <= MAX_VALUE);
        assert_eq!(open_note(&[5u8; 32], 7, &sealed), Some(full.clone()));
        assert_eq!(open_note(&[5u8; 32], 8, &sealed), None, "next hour, other keys");
        assert_eq!(open_note(&[6u8; 32], 7, &sealed), None);
        assert_ne!(note_key(&[5u8; 32], 7, 0).verifying_key(), note_key(&[5u8; 32], 7, 1).verifying_key());
        assert_ne!(note_key(&[5u8; 32], 7, 0).verifying_key(), signing_key(&[5u8; 32], 7).verifying_key());
    }
}
