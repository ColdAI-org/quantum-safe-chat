//! Cold Quantum on Hedera, with no Cold Quantum server.
//!
//! * [`registry`]: unique @handles are claims published on a Hedera Consensus
//!   Service topic. The ledger orders them, so the first valid claim for a
//!   handle wins. Each claim is signed by the account's root key (Ed25519 +
//!   ML-DSA-87 + SLH-DSA-256s, all three required) and anyone can check it.
//! * [`licence`]: HBAR payments for accounts on an optional self-hosted
//!   relay, checked on a public mirror node. (The apps sell their
//!   subscription only in the App Store and on Google Play.)
//! * [`mirror`]: the read-only mirror node API both rely on. Anyone can run a
//!   mirror node, and the app can be pointed at any of them.

pub mod licence;
pub mod mirror;
pub mod registry;

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum HederaError {
    #[error("mirror node: {0}")]
    Mirror(String),
    #[error("{0}")]
    Invalid(String),
    #[error("payment: {0}")]
    Payment(&'static str),
    #[error("not configured: {0}")]
    NotConfigured(&'static str),
}

impl From<reqwest::Error> for HederaError {
    fn from(e: reqwest::Error) -> Self {
        HederaError::Mirror(e.to_string())
    }
}

/// Which Hedera network and which ColdAI accounts to use.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HederaConfig {
    /// `mainnet`, `testnet` or `previewnet`.
    pub network: String,
    pub mirror_url: String,
    /// ColdAI's account that receives subscription payments.
    pub pay_to: Option<String>,
    /// Accepted tokens: (token ID, symbol, smallest units for Pro).
    pub tokens: Vec<(String, String, u64)>,
    /// The Consensus Service topic holding @handle claims.
    pub registry_topic: Option<String>,
    /// Hedera's Ethereum JSON-RPC relay, for the post-quantum wallet.
    #[serde(default)]
    pub json_rpc_url: String,
    /// The post-quantum vault contract (`0x…`), if the wallet is enabled.
    #[serde(default)]
    pub vault: Option<String>,
}

/// The vault deployed on Hedera testnet (see `contracts/deployments`).
pub const TESTNET_VAULT: &str = "0x9e79f0D6EFd0191572e90e385eE37F96CFCBaF59";

impl HederaConfig {
    pub fn new(network: &str) -> Self {
        Self {
            network: network.into(),
            mirror_url: Self::default_mirror(network),
            pay_to: None,
            tokens: Vec::new(),
            registry_topic: None,
            json_rpc_url: Self::default_json_rpc(network),
            vault: (network == "testnet").then(|| TESTNET_VAULT.to_string()),
        }
    }

    pub fn default_json_rpc(network: &str) -> String {
        match network {
            "mainnet" => "https://mainnet.hashio.io/api".into(),
            "previewnet" => "https://previewnet.hashio.io/api".into(),
            _ => "https://testnet.hashio.io/api".into(),
        }
    }

    /// The EVM chain ID of the network.
    pub fn chain_id(&self) -> u64 {
        match self.network.as_str() {
            "mainnet" => 295,
            "testnet" => 296,
            "previewnet" => 297,
            _ => 298,
        }
    }

    pub fn default_mirror(network: &str) -> String {
        match network {
            "mainnet" => "https://mainnet-public.mirrornode.hedera.com".into(),
            "previewnet" => "https://previewnet.mirrornode.hedera.com".into(),
            _ => "https://testnet.mirrornode.hedera.com".into(),
        }
    }

    /// Parse `0.0.456858:USDC:14990000,0.0.1234:XYZ:100`.
    pub fn parse_tokens(spec: &str) -> Vec<(String, String, u64)> {
        spec.split(',')
            .filter_map(|t| {
                let mut p = t.trim().split(':');
                let id = p.next()?.trim().to_string();
                let sym = p.next()?.trim().to_string();
                let amt = p.next()?.trim().parse().ok()?;
                mirror::is_entity_id(&id).then_some((id, sym, amt))
            })
            .collect()
    }
}
