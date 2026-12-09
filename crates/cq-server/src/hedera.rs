//! Payment checks for the optional self-hosted relay. The logic itself lives
//! in `cq-hedera`, shared with the apps, so there is one implementation.

pub use cq_hedera::HederaConfig;
pub use cq_hedera::mirror::{
    Transactions as MirrorTransactions, check_payment, is_entity_id, tinybars_for_cents,
    transaction_path as mirror_transaction_id,
};

pub async fn quote_tinybars(http: &reqwest::Client, cfg: &HederaConfig, cents: u64) -> anyhow::Result<u64> {
    Ok(cq_hedera::licence::quote_tinybars(http, cfg, cents).await?)
}

pub async fn fetch_transaction(
    http: &reqwest::Client,
    cfg: &HederaConfig,
    mirror_id: &str,
) -> anyhow::Result<MirrorTransactions> {
    Ok(cq_hedera::mirror::get(http, &cfg.mirror_url, &format!("/api/v1/transactions/{mirror_id}")).await?)
}
