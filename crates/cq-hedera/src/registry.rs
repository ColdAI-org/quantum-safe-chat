//! Unique @handles on the Hedera Consensus Service.
//!
//! A claim says "this handle belongs to the account with this root key" and
//! is signed by that root key (Ed25519 + ML-DSA-87 + SLH-DSA-SHA2-256s; all three
//! must verify). Claims are published on one public topic. Hedera's consensus
//! puts every message in one global order, so whoever's valid claim for a
//! handle comes first owns it, and every app reading the topic reaches the
//! same answer without trusting anyone. The topic is also a public,
//! append-only log of every binding: the key transparency the relay used to
//! provide, now kept by the ledger itself.
//!
//! A signed claim is about 37 KB (the SLH-DSA signature alone is 29.8 KB),
//! so it is split into 1 KB chunks. Only
//! chunks paid for by the account that started the claim are accepted, so
//! nobody can inject pieces into someone else's claim.

use crate::HederaError;
use crate::mirror::{self, TopicMessage};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use cq_core::encoding::{Reader, Writer, serde_b64};
use cq_core::identity::normalize_handle;
use cq_core::kdf;
use cq_core::sig::{Context, RootSignature, RootSigningKey, RootVerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const MAGIC: &[u8; 4] = b"CQH1";
const MAX_PENDING: usize = 1_000;
/// Hedera's chunk size for topic messages.
pub const CHUNK_SIZE: usize = 1024;

/// A signed claim of a handle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandleClaim {
    pub handle: String,
    pub root_key: Vec<u8>,
    /// Lets anyone who looks the handle up find the account's devices on the
    /// DHT to send a first message (being findable by handle means people
    /// who look you up can reach you).
    pub public_locator: [u8; 32],
    pub timestamp: u64,
    pub signature: Vec<u8>,
}

fn signed_message(handle: &str, root_key: &[u8], locator: &[u8; 32], timestamp: u64) -> [u8; 32] {
    kdf::hash_parts(b"cq/v1/handle-claim", &[handle.as_bytes(), root_key, locator, &timestamp.to_be_bytes()])
}

impl HandleClaim {
    pub fn create(root: &RootSigningKey, handle: &str, public_locator: [u8; 32], timestamp: u64) -> Result<Self, HederaError> {
        let handle = normalize_handle(handle).map_err(|e| HederaError::Invalid(e.to_string()))?;
        let root_key = root.verifying_key().to_bytes();
        let signature =
            root.sign(Context::HandleClaim, &signed_message(&handle, &root_key, &public_locator, timestamp)).to_bytes();
        Ok(Self { handle, root_key, public_locator, timestamp, signature })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.extend(
            Writer::new()
                .bytes(self.handle.as_bytes())
                .bytes(&self.root_key)
                .bytes(&self.public_locator)
                .u64(self.timestamp)
                .bytes(&self.signature)
                .finish(),
        );
        out
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        let rest = b.strip_prefix(MAGIC.as_slice())?;
        let mut r = Reader::new(rest);
        let handle = String::from_utf8(r.bytes().ok()?.to_vec()).ok()?;
        let root_key = r.bytes().ok()?.to_vec();
        let public_locator = r.bytes().ok()?.try_into().ok()?;
        let timestamp = r.u64().ok()?;
        let signature = r.bytes().ok()?.to_vec();
        r.expect_end().ok()?;
        Some(Self { handle, root_key, public_locator, timestamp, signature })
    }

    /// The claiming account's ID if the claim is well formed and signed.
    pub fn verify(&self) -> Option<[u8; 32]> {
        if normalize_handle(&self.handle).ok()? != self.handle {
            return None;
        }
        let root = RootVerifyingKey::from_bytes(&self.root_key).ok()?;
        let sig = RootSignature::from_bytes(&self.signature).ok()?;
        root.verify(
            Context::HandleClaim,
            &signed_message(&self.handle, &self.root_key, &self.public_locator, self.timestamp),
            &sig,
        )
        .ok()?;
        Some(root.account_id())
    }

    /// The claim split into topic-message chunks, in order.
    pub fn chunks(&self) -> Vec<Vec<u8>> {
        self.to_bytes().chunks(CHUNK_SIZE).map(<[u8]>::to_vec).collect()
    }
}

/// Who owns a handle.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub handle: String,
    pub account_id: String,
    #[serde(with = "serde_b64")]
    pub root_key: Vec<u8>,
    #[serde(with = "serde_b64")]
    pub public_locator: Vec<u8>,
    /// Topic sequence number at which the claim completed.
    pub sequence: u64,
    pub consensus_timestamp: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
struct Pending {
    total: u32,
    /// Chunk number to base64 data.
    chunks: BTreeMap<u32, String>,
}

/// A local, verified copy of the registry, updated from the mirror node.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Registry {
    pub topic: String,
    pub entries: BTreeMap<String, Entry>,
    pub last_sequence: u64,
    #[serde(default)]
    pending: BTreeMap<String, Pending>,
}

impl Registry {
    pub fn new(topic: &str) -> Self {
        Self { topic: topic.to_string(), ..Default::default() }
    }

    /// Feed topic messages in consensus order. Returns handles newly claimed.
    pub fn apply(&mut self, messages: &[TopicMessage]) -> Vec<String> {
        let mut claimed = Vec::new();
        let mut sorted: Vec<&TopicMessage> = messages.iter().collect();
        sorted.sort_by_key(|m| m.sequence_number);
        for m in sorted {
            if m.sequence_number <= self.last_sequence {
                continue;
            }
            self.last_sequence = m.sequence_number;
            let Ok(data) = STANDARD.decode(&m.message) else { continue };
            let complete = match &m.chunk_info {
                Some(ci) if ci.total > 1 => {
                    let id = &ci.initial_transaction_id;
                    // Only the account that started a claim may add to it.
                    if m.payer_account_id != id.account_id || ci.number == 0 || ci.number > ci.total || ci.total > 64 {
                        continue;
                    }
                    let key = format!("{}@{}#{}", id.account_id, id.transaction_valid_start, id.nonce);
                    if !self.pending.contains_key(&key) && self.pending.len() >= MAX_PENDING {
                        continue;
                    }
                    let p =
                        self.pending.entry(key.clone()).or_insert_with(|| Pending { total: ci.total, chunks: BTreeMap::new() });
                    if p.total != ci.total {
                        continue;
                    }
                    p.chunks.entry(ci.number).or_insert_with(|| m.message.clone());
                    if p.chunks.len() as u32 == p.total {
                        let p = self.pending.remove(&key).expect("present");
                        let mut all = Vec::new();
                        for c in p.chunks.values() {
                            all.extend(STANDARD.decode(c).unwrap_or_default());
                        }
                        Some(all)
                    } else {
                        None
                    }
                }
                _ => Some(data),
            };
            let Some(bytes) = complete else { continue };
            let Some(claim) = HandleClaim::from_bytes(&bytes) else { continue };
            let Some(account) = claim.verify() else { continue };
            if self.entries.contains_key(&claim.handle) {
                continue; // First claim wins.
            }
            claimed.push(claim.handle.clone());
            self.entries.insert(
                claim.handle.clone(),
                Entry {
                    handle: claim.handle,
                    account_id: hex::encode(account),
                    root_key: claim.root_key,
                    public_locator: claim.public_locator.to_vec(),
                    sequence: m.sequence_number,
                    consensus_timestamp: m.consensus_timestamp.clone(),
                },
            );
        }
        claimed
    }

    pub fn resolve(&self, handle: &str) -> Option<&Entry> {
        self.entries.get(&normalize_handle(handle).ok()?)
    }

    pub fn handles_of(&self, account_id: &str) -> Vec<String> {
        self.entries.values().filter(|e| e.account_id == account_id).map(|e| e.handle.clone()).collect()
    }

    /// Catch up with the topic on a mirror node.
    pub async fn sync(&mut self, http: &reqwest::Client, mirror_url: &str) -> Result<Vec<String>, HederaError> {
        if !mirror::is_entity_id(&self.topic) {
            return Err(HederaError::NotConfigured("registry topic"));
        }
        let mut claimed = Vec::new();
        let mut path =
            format!("/api/v1/topics/{}/messages?order=asc&limit=100&sequencenumber=gt:{}", self.topic, self.last_sequence);
        for _ in 0..1_000 {
            let page: mirror::TopicMessages = mirror::get(http, mirror_url, &path).await?;
            claimed.extend(self.apply(&page.messages));
            match page.links.next {
                Some(next) if !page.messages.is_empty() && next.starts_with("/api/v1/topics/") => path = next,
                _ => break,
            }
        }
        Ok(claimed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mirror::{ChunkInfo, InitialTransactionId};
    use cq_core::identity::MasterSeed;

    fn messages(claim: &HandleClaim, payer: &str, start_seq: u64, start: &str) -> Vec<TopicMessage> {
        let chunks = claim.chunks();
        let total = chunks.len() as u32;
        chunks
            .into_iter()
            .enumerate()
            .map(|(i, c)| TopicMessage {
                chunk_info: Some(ChunkInfo {
                    initial_transaction_id: InitialTransactionId {
                        account_id: payer.into(),
                        nonce: 0,
                        transaction_valid_start: start.into(),
                    },
                    number: i as u32 + 1,
                    total,
                }),
                consensus_timestamp: format!("1700000000.{:09}", start_seq + i as u64),
                message: STANDARD.encode(c),
                payer_account_id: payer.into(),
                sequence_number: start_seq + i as u64,
            })
            .collect()
    }

    #[test]
    fn claims_are_signed_by_all_three_root_schemes() {
        let root = MasterSeed::generate().root_key();
        let claim = HandleClaim::create(&root, "@Shayan", [1; 32], 1_796_601_600).unwrap();
        assert_eq!(claim.handle, "shayan");
        assert_eq!(claim.verify(), Some(root.verifying_key().account_id()));
        let back = HandleClaim::from_bytes(&claim.to_bytes()).unwrap();
        assert_eq!(back, claim);
        assert_eq!(claim.chunks().len(), 37, "about 37 KB in 1 KB chunks");
        let mut forged = claim.clone();
        forged.handle = "shay4n".into();
        assert!(forged.verify().is_none());
        let mut forged = claim.clone();
        forged.public_locator = [2; 32];
        assert!(forged.verify().is_none());
    }

    #[test]
    fn first_claim_wins_and_strangers_cannot_inject_chunks() {
        let alice = MasterSeed::generate().root_key();
        let mallory = MasterSeed::generate().root_key();
        let a = HandleClaim::create(&alice, "alice", [1; 32], 1).unwrap();
        let m = HandleClaim::create(&mallory, "alice", [2; 32], 2).unwrap();
        let mut reg = Registry::new("0.0.5005");

        // Mallory slips a chunk of her own into Alice's claim, paid by herself.
        let mut alice_msgs = messages(&a, "0.0.100", 1, "1700000000.000000001");
        let mut evil = alice_msgs[2].clone();
        evil.payer_account_id = "0.0.666".into();
        evil.message = STANDARD.encode(b"garbage");
        evil.sequence_number = 2;
        for x in alice_msgs.iter_mut().skip(1) {
            x.sequence_number += 1;
        }
        let mut all = vec![alice_msgs[0].clone(), evil];
        all.extend(alice_msgs[1..].iter().cloned());
        // Mallory's own (later) claim for the same handle.
        all.extend(messages(&m, "0.0.666", 100, "1700000001.000000001"));

        let claimed = reg.apply(&all);
        assert_eq!(claimed, vec!["alice".to_string()]);
        let e = reg.resolve("@Alice").unwrap();
        assert_eq!(e.account_id, hex::encode(alice.verifying_key().account_id()));
        assert_eq!(reg.handles_of(&hex::encode(mallory.verifying_key().account_id())), Vec::<String>::new());

        // Replaying old messages changes nothing.
        assert!(reg.apply(&all).is_empty());
        // The registry survives a save and load.
        let saved: Registry = serde_json::from_str(&serde_json::to_string(&reg).unwrap()).unwrap();
        assert_eq!(saved.resolve("alice"), reg.resolve("alice"));
    }
}
