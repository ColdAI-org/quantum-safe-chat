//! Wire types shared by the Cold Quantum server and clients, plus the scheme
//! devices use to sign their API requests.
//!
//! Request authentication: a device signs
//! `hash(method, path, unix_time, sha256(body))` with its hybrid key
//! (Ed25519 + ML-DSA-87 + SLH-DSA-256f) and sends it in headers. There are no passwords or
//! bearer tokens to steal. Sending messages is *not* authenticated (sealed
//! sender); it is paid for with an anonymous token instead.

use cq_core::encoding::{b64, serde_b64};
use cq_core::kdf;
use cq_core::prekeys::{DeviceBundle, OneTimePrekey, SignedPrekeys};
use cq_core::sig::{Context, DeviceSigningKey};
use cq_tokens::policy::Plan;
use cq_tokens::{IssuerPublic, Purpose, Token};
use serde::{Deserialize, Serialize};

pub const API_VERSION: &str = "v1";

pub const HDR_ACCOUNT: &str = "x-cq-account";
pub const HDR_DEVICE: &str = "x-cq-device";
pub const HDR_TIME: &str = "x-cq-time";
pub const HDR_SIGNATURE: &str = "x-cq-signature";

/// Requests older or newer than this are refused.
pub const AUTH_WINDOW_SECS: u64 = 300;

/// Maximum deliveries (device mailboxes) one paid send may reach.
pub const MAX_DELIVERIES: usize = 64;
/// Maximum attachment bytes in one send (before base64).
pub const MAX_ATTACHMENT_BYTES: usize = 25 * 1024 * 1024;
/// Undelivered envelopes and attachments are deleted after this.
pub const RETENTION_SECS: u64 = 30 * 86_400;

/// The bytes a device signs to authenticate an API request.
pub fn auth_message(method: &str, path: &str, time: u64, body: &[u8]) -> Vec<u8> {
    let body_hash = kdf::hash_parts(b"cq/v1/request-body", &[body]);
    kdf::hash_parts(b"cq/v1/request", &[method.as_bytes(), path.as_bytes(), &time.to_be_bytes(), &body_hash]).to_vec()
}

/// Header values for an authenticated request.
pub struct AuthHeaders {
    pub account: String,
    pub device: String,
    pub time: String,
    pub signature: String,
}

pub fn sign_request(
    key: &DeviceSigningKey,
    account_id: &[u8; 32],
    device_id: u8,
    method: &str,
    path: &str,
    body: &[u8],
) -> AuthHeaders {
    let time = cq_core::now_unix();
    let sig = key.sign(Context::RequestAuth, &auth_message(method, path, time, body));
    AuthHeaders {
        account: hex_encode(account_id),
        device: device_id.to_string(),
        time: time.to_string(),
        signature: b64(&sig.to_bytes()),
    }
}

fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Root-signed body for registration.
pub fn registration_message(handle: &str, account_id: &[u8; 32], certificate: &[u8], challenge: &str) -> Vec<u8> {
    kdf::hash_parts(b"cq/v1/register", &[handle.as_bytes(), account_id, certificate, challenge.as_bytes()]).to_vec()
}

/// Root-signed body for linking (or, after recovery, replacing) devices.
pub fn device_link_message(
    account_id: &[u8; 32],
    certificate: &[u8],
    mailbox_id: &str,
    timestamp: u64,
    replace_existing: bool,
) -> Vec<u8> {
    kdf::hash_parts(
        b"cq/v1/link-device",
        &[account_id, certificate, mailbox_id.as_bytes(), &timestamp.to_be_bytes(), &[replace_existing as u8]],
    )
    .to_vec()
}

// ---------------------------------------------------------------------------
// JSON bodies
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ApiError {
    pub error: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ServerInfo {
    pub name: String,
    pub api: String,
    pub pow_bits: u8,
    pub send_issuers: Vec<IssuerPublic>,
    pub pro_pass_issuer: IssuerPublic,
    /// Hybrid key that signs key-transparency tree heads.
    #[serde(with = "serde_b64")]
    pub log_key: Vec<u8>,
    pub payments: PaymentInfo,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct PaymentInfo {
    pub network: String,
    pub pay_to: Option<String>,
    pub price_usd_cents: u64,
    pub accepted_tokens: Vec<AcceptedToken>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct AcceptedToken {
    pub token_id: String,
    pub symbol: String,
    /// Smallest units needed for lifetime Pro.
    pub amount: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Challenge {
    pub challenge: String,
    pub bits: u8,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct DeviceUpload {
    pub device_id: u8,
    #[serde(with = "serde_b64")]
    pub certificate: Vec<u8>,
    pub mailbox_id: String,
    pub prekeys: SignedPrekeys,
    pub one_time: Vec<OneTimePrekey>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct RegisterRequest {
    pub handle: String,
    #[serde(with = "serde_b64")]
    pub root_key: Vec<u8>,
    #[serde(with = "serde_b64")]
    pub registration_signature: Vec<u8>,
    pub device: DeviceUpload,
    pub challenge: String,
    pub pow_nonce: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct KtReceipt {
    pub index: u64,
    pub tree_size: u64,
    #[serde(with = "serde_b64")]
    pub entry: Vec<u8>,
    pub proof: Vec<String>,
    #[serde(with = "serde_b64")]
    pub root: Vec<u8>,
    pub timestamp: u64,
    #[serde(with = "serde_b64")]
    pub head_signature: Vec<u8>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct RegisterResponse {
    pub account_id: String,
    pub kt: KtReceipt,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct DeviceInfo {
    pub device_id: u8,
    #[serde(with = "serde_b64")]
    pub certificate: Vec<u8>,
    pub mailbox_id: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct AccountInfo {
    pub account_id: String,
    pub handle: String,
    #[serde(with = "serde_b64")]
    pub root_key: Vec<u8>,
    pub devices: Vec<DeviceInfo>,
    pub kt: KtReceipt,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct BundleResponse {
    pub bundle: DeviceBundle,
    pub mailbox_id: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Delivery {
    pub mailbox_id: String,
    #[serde(with = "serde_b64")]
    pub envelope: Vec<u8>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct AttachmentUpload {
    pub id: String,
    #[serde(with = "serde_b64")]
    pub data: Vec<u8>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct SendRequest {
    pub token: Token,
    pub deliveries: Vec<Delivery>,
    #[serde(default)]
    pub attachments: Vec<AttachmentUpload>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct MailboxItem {
    pub id: String,
    #[serde(with = "serde_b64")]
    pub envelope: Vec<u8>,
    pub received_at: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct MailboxResponse {
    pub items: Vec<MailboxItem>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct AckRequest {
    pub ids: Vec<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct PrekeyUpload {
    pub prekeys: SignedPrekeys,
    pub one_time: Vec<OneTimePrekey>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct AddDeviceRequest {
    pub device: DeviceUpload,
    pub timestamp: u64,
    pub replace_existing: bool,
    #[serde(with = "serde_b64")]
    pub root_signature: Vec<u8>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct TokenRequest {
    pub purpose: Purpose,
    pub blinded: Vec<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct TokenResponse {
    pub issuer: IssuerPublic,
    pub signatures: Vec<String>,
    pub remaining: u32,
    pub plan: Plan,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct PaymentQuote {
    pub network: String,
    pub pay_to: String,
    /// Put this exact text in the transaction memo.
    pub memo: String,
    pub amount_tinybar: u64,
    pub accepted_tokens: Vec<AcceptedToken>,
    pub expires_at: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct HederaPaymentClaim {
    pub transaction_id: String,
    pub memo: String,
    #[serde(with = "serde_b64")]
    pub blinded: Vec<u8>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct BlindSignatureResponse {
    pub issuer: IssuerPublic,
    #[serde(with = "serde_b64")]
    pub signature: Vec<u8>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct RedeemRequest {
    pub pass: Token,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct RedeemResponse {
    pub pro_until: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct KtConsistency {
    pub from: u64,
    pub to: u64,
    pub proof: Vec<String>,
}

/// Plan and allowance of the authenticated account.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct AccountStatus {
    pub account_id: String,
    pub handle: String,
    pub plan: Plan,
    pub pro_until: u64,
    /// Send tokens this account may still fetch right now.
    pub tokens_available: u32,
}
