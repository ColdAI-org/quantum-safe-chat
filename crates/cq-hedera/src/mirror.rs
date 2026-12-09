//! Read-only access to a Hedera mirror node.

use crate::HederaError;
use base64::Engine;
use serde::Deserialize;
use serde::de::DeserializeOwned;

/// `shard.realm.num`, digits only.
pub fn is_entity_id(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 3 && parts.iter().all(|p| !p.is_empty() && p.len() <= 19 && p.bytes().all(|b| b.is_ascii_digit()))
}

/// Accept `0.0.123@1700000000.123456789` or the mirror form
/// `0.0.123-1700000000-123456789`, returning the mirror form.
pub fn transaction_path(id: &str) -> Option<String> {
    let id = id.trim();
    let (payer, rest) = if let Some((a, b)) = id.split_once('@') {
        (a, b.replacen('.', "-", 1))
    } else {
        let (a, b) = id.split_once('-')?;
        (a, b.to_string())
    };
    if !is_entity_id(payer) {
        return None;
    }
    let mut t = rest.split('-');
    let secs = t.next()?;
    let nanos = t.next()?;
    if t.next().is_some() || !secs.bytes().all(|b| b.is_ascii_digit()) || !nanos.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(format!("{payer}-{secs}-{nanos}"))
}

pub async fn get<T: DeserializeOwned>(http: &reqwest::Client, mirror_url: &str, path: &str) -> Result<T, HederaError> {
    let url = format!("{}{}", mirror_url.trim_end_matches('/'), path);
    let resp = http.get(url).send().await?;
    if !resp.status().is_success() {
        return Err(HederaError::Mirror(format!("{} answered {}", mirror_url, resp.status())));
    }
    Ok(resp.json().await?)
}

// -- exchange rates ---------------------------------------------------------------

#[derive(Deserialize, Debug, Clone)]
pub struct ExchangeRates {
    pub current_rate: Rate,
}

#[derive(Deserialize, Debug, Clone)]
pub struct Rate {
    pub cent_equivalent: u64,
    pub hbar_equivalent: u64,
}

/// Tinybars worth `cents` US cents at a network exchange rate.
pub fn tinybars_for_cents(cents: u64, cent_equivalent: u64, hbar_equivalent: u64) -> u64 {
    let num = cents as u128 * hbar_equivalent as u128 * 100_000_000u128;
    num.div_ceil(cent_equivalent.max(1) as u128) as u64
}

/// The network exchange rate now, or at a consensus timestamp.
pub async fn exchange_rate(http: &reqwest::Client, mirror_url: &str, at: Option<&str>) -> Result<Rate, HederaError> {
    let path = match at {
        Some(ts) if ts.bytes().all(|b| b.is_ascii_digit() || b == b'.') => format!("/api/v1/network/exchangerate?timestamp={ts}"),
        _ => "/api/v1/network/exchangerate".to_string(),
    };
    Ok(get::<ExchangeRates>(http, mirror_url, &path).await?.current_rate)
}

// -- transactions -------------------------------------------------------------------

#[derive(Deserialize, Debug)]
pub struct Transactions {
    pub transactions: Vec<Transaction>,
}

#[derive(Deserialize, Debug)]
pub struct Transaction {
    pub result: String,
    #[serde(default)]
    pub consensus_timestamp: String,
    #[serde(default)]
    pub memo_base64: String,
    #[serde(default)]
    pub transfers: Vec<Transfer>,
    #[serde(default)]
    pub token_transfers: Vec<TokenTransfer>,
}

#[derive(Deserialize, Debug)]
pub struct Transfer {
    pub account: String,
    pub amount: i64,
}

#[derive(Deserialize, Debug)]
pub struct TokenTransfer {
    pub token_id: String,
    pub account: String,
    pub amount: i64,
}

pub async fn transaction(http: &reqwest::Client, mirror_url: &str, id: &str) -> Result<Transactions, HederaError> {
    let path = transaction_path(id).ok_or_else(|| HederaError::Invalid("not a Hedera transaction ID".into()))?;
    get(http, mirror_url, &format!("/api/v1/transactions/{path}")).await
}

/// Tinybars a successful transaction with exactly `memo` paid to `pay_to`.
pub fn received_tinybars(tx: &Transactions, pay_to: &str, memo: &str) -> Result<u64, &'static str> {
    let t = tx.transactions.first().ok_or("transaction not found")?;
    if t.result != "SUCCESS" {
        return Err("transaction did not succeed");
    }
    let got_memo = base64::engine::general_purpose::STANDARD.decode(&t.memo_base64).map_err(|_| "bad memo encoding")?;
    if got_memo != memo.as_bytes() {
        return Err("memo does not match");
    }
    let hbar: i64 = t.transfers.iter().filter(|x| x.account == pay_to && x.amount > 0).map(|x| x.amount).sum();
    if hbar <= 0 {
        return Err("nothing was paid to the Cold Quantum account");
    }
    Ok(hbar as u64)
}

/// Whether a transaction paid at least `min_tinybar` (or an accepted token
/// amount) to `pay_to` with exactly `memo`.
pub fn check_payment(
    tx: &Transactions,
    pay_to: &str,
    memo: &str,
    min_tinybar: u64,
    tokens: &[(String, String, u64)],
) -> Result<(), &'static str> {
    let t = tx.transactions.first().ok_or("transaction not found")?;
    if t.result != "SUCCESS" {
        return Err("transaction did not succeed");
    }
    let got_memo = base64::engine::general_purpose::STANDARD.decode(&t.memo_base64).map_err(|_| "bad memo encoding")?;
    if got_memo != memo.as_bytes() {
        return Err("memo does not match");
    }
    let hbar: i64 = t.transfers.iter().filter(|x| x.account == pay_to && x.amount > 0).map(|x| x.amount).sum();
    if hbar > 0 && hbar as u64 >= min_tinybar {
        return Ok(());
    }
    for (token_id, _, need) in tokens {
        let got: i64 = t
            .token_transfers
            .iter()
            .filter(|x| &x.token_id == token_id && x.account == pay_to && x.amount > 0)
            .map(|x| x.amount)
            .sum();
        if got > 0 && got as u64 >= *need {
            return Ok(());
        }
    }
    Err("payment amount too low or sent to the wrong account")
}

// -- consensus topics -----------------------------------------------------------------

#[derive(Deserialize, Debug, Clone)]
pub struct TopicMessages {
    pub messages: Vec<TopicMessage>,
    #[serde(default)]
    pub links: Links,
}

#[derive(Deserialize, Debug, Clone, Default)]
pub struct Links {
    pub next: Option<String>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct TopicMessage {
    #[serde(default)]
    pub chunk_info: Option<ChunkInfo>,
    pub consensus_timestamp: String,
    /// Base64.
    pub message: String,
    pub payer_account_id: String,
    pub sequence_number: u64,
}

#[derive(Deserialize, Debug, Clone)]
pub struct ChunkInfo {
    pub initial_transaction_id: InitialTransactionId,
    pub number: u32,
    pub total: u32,
}

#[derive(Deserialize, Debug, Clone)]
pub struct InitialTransactionId {
    pub account_id: String,
    #[serde(default)]
    pub nonce: i64,
    pub transaction_valid_start: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_and_prices() {
        assert_eq!(transaction_path("0.0.1234@1700000000.000000123").as_deref(), Some("0.0.1234-1700000000-000000123"));
        assert_eq!(transaction_path("0.0.1234-1700000000-1").as_deref(), Some("0.0.1234-1700000000-1"));
        assert!(transaction_path("evil/../path").is_none());
        // 30 cents per 1 HBAR: $14.99 = 49.97 HBAR (rounded up to the tinybar).
        assert_eq!(tinybars_for_cents(1499, 30, 1), 4_996_666_667);
    }

    #[test]
    fn payment_checks() {
        let memo_b64 = base64::engine::general_purpose::STANDARD.encode("cq-pro:abc");
        let json = format!(
            r#"{{"transactions":[{{"result":"SUCCESS","consensus_timestamp":"1700000000.000000001","memo_base64":"{memo_b64}",
               "transfers":[{{"account":"0.0.99","amount":-6000000000}},{{"account":"0.0.42","amount":5000000000}}],
               "token_transfers":[]}}]}}"#
        );
        let tx: Transactions = serde_json::from_str(&json).unwrap();
        assert!(check_payment(&tx, "0.0.42", "cq-pro:abc", 4_996_666_667, &[]).is_ok());
        assert!(check_payment(&tx, "0.0.42", "cq-pro:xyz", 4_996_666_667, &[]).is_err());
        assert!(check_payment(&tx, "0.0.43", "cq-pro:abc", 4_996_666_667, &[]).is_err());
        assert!(check_payment(&tx, "0.0.42", "cq-pro:abc", 9_000_000_000, &[]).is_err());

        let json = format!(
            r#"{{"transactions":[{{"result":"SUCCESS","memo_base64":"{memo_b64}","transfers":[],
               "token_transfers":[{{"token_id":"0.0.456858","account":"0.0.42","amount":14990000}}]}}]}}"#
        );
        let tx: Transactions = serde_json::from_str(&json).unwrap();
        let toks = vec![("0.0.456858".to_string(), "USDC".to_string(), 14_990_000)];
        assert!(check_payment(&tx, "0.0.42", "cq-pro:abc", u64::MAX, &toks).is_ok());
    }
}
