//! Payments to ColdAI's Hedera account, checked on a public mirror node:
//! there is no licence server.
//!
//! The payment memo carries a hash of a secret derived from the user's
//! recovery key. Nobody watching the ledger can link the payment to a Cold
//! Quantum account, but the owner can always prove it is theirs, even after
//! recovering onto a new phone. Only the optional self-hosted relay uses
//! these payments now; the apps sell their subscription in the App Store
//! and on Google Play.

use crate::mirror;
use crate::{HederaConfig, HederaError};
use cq_core::kdf;

pub const MEMO_PREFIX: &str = "cq-pro:";
/// Exchange-rate movement allowed between quoting and paying.
pub const RATE_TOLERANCE_PERCENT: u64 = 3;

/// The memo to put on the payment.
pub fn memo(licence_secret: &[u8; 32]) -> String {
    let h = kdf::hash_parts(b"cq/v1/licence-memo", &[licence_secret]);
    format!("{MEMO_PREFIX}{}", hex::encode(&h[..16]))
}

/// HBAR to pay now (in tinybars), with a small margin for rate movement.
pub async fn quote_tinybars(http: &reqwest::Client, cfg: &HederaConfig, price_cents: u64) -> Result<u64, HederaError> {
    let rate = mirror::exchange_rate(http, &cfg.mirror_url, None).await?;
    let exact = mirror::tinybars_for_cents(price_cents, rate.cent_equivalent, rate.hbar_equivalent);
    Ok(exact + exact * RATE_TOLERANCE_PERCENT / 100)
}

/// Check that transaction `tx_id` paid for Pro with this device's memo.
pub async fn verify(
    http: &reqwest::Client,
    cfg: &HederaConfig,
    tx_id: &str,
    memo: &str,
    price_cents: u64,
) -> Result<(), HederaError> {
    let pay_to = cfg.pay_to.as_deref().ok_or(HederaError::NotConfigured("payment account"))?;
    let tx = mirror::transaction(http, &cfg.mirror_url, tx_id).await?;
    let at = tx.transactions.first().map(|t| t.consensus_timestamp.clone()).unwrap_or_default();
    let rate = mirror::exchange_rate(http, &cfg.mirror_url, Some(&at)).await?;
    let exact = mirror::tinybars_for_cents(price_cents, rate.cent_equivalent, rate.hbar_equivalent);
    let min = exact - exact * RATE_TOLERANCE_PERCENT / 100;
    mirror::check_payment(&tx, pay_to, memo, min, &cfg.tokens).map_err(HederaError::Payment)
}

#[cfg(test)]
mod tests {
    #[test]
    fn memos_are_stable_and_unlinkable() {
        let a = super::memo(&[1; 32]);
        assert!(a.starts_with("cq-pro:") && a.len() == 7 + 32);
        assert_eq!(a, super::memo(&[1; 32]));
        assert_ne!(a, super::memo(&[2; 32]));
    }
}
