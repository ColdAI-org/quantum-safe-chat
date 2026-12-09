//! HTTP API.

use crate::{AppState, Inner, PRO_PASS_EPOCH, db, hedera, previous_month};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use cq_api::*;
use cq_core::encoding::{b64, unb64};
use cq_core::identity::{DeviceCertificate, normalize_handle};
use cq_core::merkle;
use cq_core::prekeys::{OneTimePrekey, SignedPrekeys};
use cq_core::sig::{Context, HybridSignature, RootSignature, RootVerifyingKey};
use cq_tokens::policy::{self, Plan};
use cq_tokens::{Purpose, Token};
use rusqlite::{OptionalExtension, params};

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

pub struct ApiErr(StatusCode, String);

impl IntoResponse for ApiErr {
    fn into_response(self) -> Response {
        (self.0, Json(ApiError { error: self.1 })).into_response()
    }
}

type R<T> = Result<T, ApiErr>;

fn bad(msg: impl Into<String>) -> ApiErr {
    ApiErr(StatusCode::BAD_REQUEST, msg.into())
}
fn unauthorized(msg: impl Into<String>) -> ApiErr {
    ApiErr(StatusCode::UNAUTHORIZED, msg.into())
}
fn not_found(msg: impl Into<String>) -> ApiErr {
    ApiErr(StatusCode::NOT_FOUND, msg.into())
}
fn conflict(msg: impl Into<String>) -> ApiErr {
    ApiErr(StatusCode::CONFLICT, msg.into())
}

impl From<rusqlite::Error> for ApiErr {
    fn from(e: rusqlite::Error) -> Self {
        tracing::error!(error = %e, "database error");
        ApiErr(StatusCode::INTERNAL_SERVER_ERROR, "storage error".into())
    }
}
impl From<cq_core::CoreError> for ApiErr {
    fn from(e: cq_core::CoreError) -> Self {
        bad(e.to_string())
    }
}
impl From<anyhow::Error> for ApiErr {
    fn from(e: anyhow::Error) -> Self {
        tracing::error!(error = %e, "internal error");
        ApiErr(StatusCode::INTERNAL_SERVER_ERROR, "internal error".into())
    }
}

fn parse_json<T: serde::de::DeserializeOwned>(body: &[u8]) -> R<T> {
    serde_json::from_slice(body).map_err(|e| bad(format!("invalid JSON: {e}")))
}

fn now() -> u64 {
    cq_core::now_unix()
}

fn is_hex(s: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(home))
        .route("/v1/info", get(info))
        .route("/v1/challenge", post(challenge))
        .route("/v1/accounts", post(register))
        .route("/v1/accounts/{account_id}", get(account_by_id))
        .route("/v1/handles/{handle}", get(account_by_handle))
        .route("/v1/accounts/{account_id}/devices/{device_id}/bundle", post(bundle))
        .route("/v1/devices", post(add_device))
        .route("/v1/prekeys", put(upload_prekeys))
        .route("/v1/messages", post(send))
        .route("/v1/mailbox", get(mailbox))
        .route("/v1/mailbox/ack", post(ack))
        .route("/v1/tokens", post(tokens))
        .route("/v1/status", get(status))
        .route("/v1/attachments/{id}", get(attachment))
        .route("/v1/payments/quote", post(quote))
        .route("/v1/payments/hedera", post(pay_hedera))
        .route("/v1/pro/redeem", post(redeem))
        .route("/v1/kt/head", get(kt_head))
        .route("/v1/kt/consistency", get(kt_consistency))
        .route("/v1/test/pro-pass", post(test_pro_pass))
        .layer(DefaultBodyLimit::max(40 * 1024 * 1024))
        .with_state(state)
}

async fn home() -> &'static str {
    "Cold Quantum relay. This server stores only public keys and ciphertext.\n"
}

// ---------------------------------------------------------------------------
// Device request authentication
// ---------------------------------------------------------------------------

struct Authed {
    account_id: String,
    cert: DeviceCertificate,
    mailbox_id: String,
}

fn header<'a>(h: &'a HeaderMap, name: &str) -> R<&'a str> {
    h.get(name).and_then(|v| v.to_str().ok()).ok_or_else(|| unauthorized(format!("missing {name}")))
}

fn authenticate(st: &Inner, method: &Method, uri: &Uri, headers: &HeaderMap, body: &[u8]) -> R<Authed> {
    let account_id = header(headers, HDR_ACCOUNT)?.to_string();
    let device_id: u8 = header(headers, HDR_DEVICE)?.parse().map_err(|_| unauthorized("bad device id"))?;
    let time: u64 = header(headers, HDR_TIME)?.parse().map_err(|_| unauthorized("bad time"))?;
    let sig_bytes = unb64(header(headers, HDR_SIGNATURE)?).map_err(|_| unauthorized("bad signature encoding"))?;
    if !is_hex(&account_id, 64, 64) {
        return Err(unauthorized("bad account id"));
    }
    if now().abs_diff(time) > AUTH_WINDOW_SECS {
        return Err(unauthorized("request time outside the allowed window; check the device clock"));
    }
    let row = {
        let c = st.db.lock().unwrap();
        db::device(&c, &account_id, device_id)?
    }
    .ok_or_else(|| unauthorized("unknown device"))?;
    let cert = DeviceCertificate::from_bytes(&row.certificate)?;
    let sig = HybridSignature::from_bytes(&sig_bytes).map_err(|_| unauthorized("bad signature"))?;
    cert.signing_key
        .verify(Context::RequestAuth, &auth_message(method.as_str(), uri.path(), time, body), &sig)
        .map_err(|_| unauthorized("signature check failed"))?;
    // Refuse replays of a signed request within the window.
    let fp = cq_core::kdf::hash_parts(b"cq/v1/replay", &[&sig_bytes]);
    let mut replay = st.replay.lock().unwrap();
    if replay.insert(fp, time).is_some() {
        return Err(unauthorized("replayed request"));
    }
    Ok(Authed { account_id, cert, mailbox_id: row.mailbox_id })
}

// ---------------------------------------------------------------------------
// Key transparency log
// ---------------------------------------------------------------------------

fn kt_entry(kind: &str, handle: &str, account_id: &[u8; 32], root_key: &[u8], ts: u64) -> Vec<u8> {
    cq_core::encoding::Writer::new()
        .u8(1)
        .bytes(kind.as_bytes())
        .bytes(handle.as_bytes())
        .bytes(account_id)
        .bytes(&cq_core::kdf::hash_parts(b"cq/v1/kt-root-key", &[root_key]))
        .u64(ts)
        .finish()
}

fn kt_append(c: &rusqlite::Connection, entry: &[u8], ts: u64) -> rusqlite::Result<u64> {
    let next: i64 = c.query_row("SELECT COALESCE(MAX(idx) + 1, 0) FROM kt_log", [], |r| r.get(0))?;
    c.execute(
        "INSERT INTO kt_log(idx, leaf, entry, created_at) VALUES (?1, ?2, ?3, ?4)",
        params![next, merkle::leaf_hash(entry).to_vec(), entry, ts as i64],
    )?;
    Ok(next as u64)
}

fn kt_leaves(c: &rusqlite::Connection) -> rusqlite::Result<Vec<merkle::Hash>> {
    let mut s = c.prepare("SELECT leaf FROM kt_log ORDER BY idx")?;
    let rows = s.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
    rows.map(|l| l.map(|v| v.try_into().unwrap_or([0u8; 32]))).collect()
}

fn kt_receipt(st: &Inner, c: &rusqlite::Connection, index: u64) -> R<KtReceipt> {
    let leaves = kt_leaves(c)?;
    if index as usize >= leaves.len() {
        return Err(not_found("log entry"));
    }
    let entry: Vec<u8> = c.query_row("SELECT entry FROM kt_log WHERE idx = ?1", params![index as i64], |r| r.get(0))?;
    let root = merkle::root(&leaves);
    let ts = now();
    let head_sig = st.log_key.sign(Context::TreeHead, &merkle::tree_head_message(leaves.len() as u64, &root, ts));
    Ok(KtReceipt {
        index,
        tree_size: leaves.len() as u64,
        entry,
        proof: merkle::inclusion_proof(&leaves, index as usize).iter().map(|h| b64(h)).collect(),
        root: root.to_vec(),
        timestamp: ts,
        head_signature: head_sig.to_bytes(),
    })
}

async fn kt_head(State(st): State<AppState>) -> R<Json<serde_json::Value>> {
    let c = st.db.lock().unwrap();
    let leaves = kt_leaves(&c)?;
    let root = merkle::root(&leaves);
    let ts = now();
    let sig = st.log_key.sign(Context::TreeHead, &merkle::tree_head_message(leaves.len() as u64, &root, ts));
    Ok(Json(serde_json::json!({
        "tree_size": leaves.len(),
        "root": b64(&root),
        "timestamp": ts,
        "signature": b64(&sig.to_bytes()),
    })))
}

#[derive(serde::Deserialize)]
struct ConsistencyQuery {
    from: u64,
    to: u64,
}

/// Proof that the log of `to` entries extends the log of `from` entries, so
/// clients can check the server never rewrote history.
async fn kt_consistency(State(st): State<AppState>, Query(q): Query<ConsistencyQuery>) -> R<Json<KtConsistency>> {
    let c = st.db.lock().unwrap();
    let leaves = kt_leaves(&c)?;
    if q.from > q.to || q.to as usize > leaves.len() {
        return Err(bad("sizes out of range"));
    }
    let proof = merkle::consistency_proof(&leaves[..q.to as usize], q.from as usize);
    Ok(Json(KtConsistency { from: q.from, to: q.to, proof: proof.iter().map(|h| b64(h)).collect() }))
}

// ---------------------------------------------------------------------------
// Info, challenges, registration, directory
// ---------------------------------------------------------------------------

async fn info(State(st): State<AppState>) -> R<Json<ServerInfo>> {
    let month = policy::month_epoch(now());
    let mut send_issuers = vec![st.issuer(Purpose::Send, month)?.public()];
    if let Some(prev) = st.existing_issuer(Purpose::Send, previous_month(month)) {
        send_issuers.push(prev.public());
    }
    Ok(Json(ServerInfo {
        name: st.cfg.name.clone(),
        api: API_VERSION.into(),
        pow_bits: st.cfg.pow_bits,
        send_issuers,
        pro_pass_issuer: st.issuer(Purpose::ProPass, PRO_PASS_EPOCH)?.public(),
        log_key: st.log_key.verifying_key().to_bytes(),
        payments: PaymentInfo {
            network: st.cfg.hedera.network.clone(),
            pay_to: st.cfg.hedera.pay_to.clone(),
            price_usd_cents: policy::PRO_PRICE_USD_CENTS,
            accepted_tokens: st
                .cfg
                .hedera
                .tokens
                .iter()
                .map(|(id, sym, amt)| AcceptedToken { token_id: id.clone(), symbol: sym.clone(), amount: *amt })
                .collect(),
        },
    }))
}

async fn challenge(State(st): State<AppState>) -> R<Json<Challenge>> {
    let ch = hex::encode(cq_core::rand::array::<32>());
    let c = st.db.lock().unwrap();
    c.execute(
        "INSERT INTO challenges(challenge, kind, data, created_at) VALUES (?1, 'pow', NULL, ?2)",
        params![ch, now() as i64],
    )?;
    Ok(Json(Challenge { challenge: ch, bits: st.cfg.pow_bits }))
}

fn validate_device(upload: &DeviceUpload, root: &RootVerifyingKey) -> R<DeviceCertificate> {
    let cert = DeviceCertificate::from_bytes(&upload.certificate)?;
    cert.verify(root)?;
    if cert.device_id != upload.device_id as u32 || upload.device_id == 0 || upload.device_id > 127 {
        return Err(bad("device id must match the certificate and be 1 to 127"));
    }
    if !is_hex(&upload.mailbox_id, 32, 64) {
        return Err(bad("mailbox id must be 32 to 64 lower-case hex characters"));
    }
    upload.prekeys.verify(&cert)?;
    if upload.one_time.len() > 200 {
        return Err(bad("at most 200 one-time prekeys per upload"));
    }
    for o in &upload.one_time {
        o.verify(&cert)?;
    }
    Ok(cert)
}

fn insert_device(c: &rusqlite::Connection, account_hex: &str, up: &DeviceUpload, ts: u64) -> R<()> {
    c.execute(
        "INSERT INTO devices(account_id, device_id, certificate, mailbox_id, prekeys, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(account_id, device_id) DO UPDATE SET certificate = excluded.certificate,
           mailbox_id = excluded.mailbox_id, prekeys = excluded.prekeys, created_at = excluded.created_at",
        params![
            account_hex,
            up.device_id as i64,
            up.certificate,
            up.mailbox_id,
            serde_json::to_string(&up.prekeys).expect("serializable"),
            ts as i64
        ],
    )
    .map_err(|e| match e {
        rusqlite::Error::SqliteFailure(f, _) if f.code == rusqlite::ErrorCode::ConstraintViolation => {
            conflict("mailbox id already in use")
        }
        other => other.into(),
    })?;
    c.execute(
        "DELETE FROM one_time_prekeys WHERE account_id = ?1 AND device_id = ?2",
        params![account_hex, up.device_id as i64],
    )?;
    insert_one_time(c, account_hex, up.device_id, &up.one_time)
}

fn insert_one_time(c: &rusqlite::Connection, account_hex: &str, device_id: u8, keys: &[OneTimePrekey]) -> R<()> {
    let mut s = c.prepare("INSERT OR REPLACE INTO one_time_prekeys(account_id, device_id, id, data) VALUES (?1, ?2, ?3, ?4)")?;
    for k in keys {
        s.execute(params![account_hex, device_id as i64, k.id as i64, serde_json::to_string(k).expect("serializable")])?;
    }
    Ok(())
}

async fn register(State(st): State<AppState>, Json(req): Json<RegisterRequest>) -> R<Json<RegisterResponse>> {
    let handle = normalize_handle(&req.handle)?;
    {
        let c = st.db.lock().unwrap();
        let n = c.execute(
            "DELETE FROM challenges WHERE challenge = ?1 AND kind = 'pow' AND created_at >= ?2",
            params![req.challenge, (now().saturating_sub(900)) as i64],
        )?;
        if n != 1 {
            return Err(bad("unknown or expired challenge"));
        }
    }
    if !cq_tokens::pow::verify(req.challenge.as_bytes(), st.cfg.pow_bits, req.pow_nonce) {
        return Err(bad("proof of work is wrong"));
    }
    let root = RootVerifyingKey::from_bytes(&req.root_key)?;
    let account = root.account_id();
    let account_hex = hex::encode(account);
    let sig = RootSignature::from_bytes(&req.registration_signature)?;
    root.verify(Context::Registration, &registration_message(&handle, &account, &req.device.certificate, &req.challenge), &sig)?;
    validate_device(&req.device, &root)?;

    let ts = now();
    let index = {
        let mut c = st.db.lock().unwrap();
        let tx = c.transaction()?;
        if db::account_by_handle(&tx, &handle)?.is_some() {
            return Err(conflict("that handle is taken"));
        }
        if db::account_by_id(&tx, &account_hex)?.is_some() {
            return Err(conflict("account already registered; use recovery to add a device"));
        }
        let entry = kt_entry("register", &handle, &account, &req.root_key, ts);
        let index = kt_append(&tx, &entry, ts)?;
        tx.execute(
            "INSERT INTO accounts(account_id, handle, root_key, kt_index, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![account_hex, handle, req.root_key, index as i64, ts as i64],
        )?;
        insert_device(&tx, &account_hex, &req.device, ts)?;
        tx.commit()?;
        index
    };
    let c = st.db.lock().unwrap();
    Ok(Json(RegisterResponse { account_id: account_hex, kt: kt_receipt(&st, &c, index)? }))
}

fn account_info(st: &Inner, c: &rusqlite::Connection, row: db::AccountRow) -> R<AccountInfo> {
    let devices = db::devices(c, &row.account_id)?
        .into_iter()
        .map(|d| DeviceInfo { device_id: d.device_id, certificate: d.certificate, mailbox_id: d.mailbox_id })
        .collect();
    Ok(AccountInfo {
        account_id: row.account_id,
        handle: row.handle,
        root_key: row.root_key,
        devices,
        kt: kt_receipt(st, c, row.kt_index)?,
    })
}

async fn account_by_handle(State(st): State<AppState>, Path(handle): Path<String>) -> R<Json<AccountInfo>> {
    let handle = normalize_handle(&handle).map_err(|_| not_found("no such handle"))?;
    let c = st.db.lock().unwrap();
    let row = db::account_by_handle(&c, &handle)?.ok_or_else(|| not_found("no such handle"))?;
    Ok(Json(account_info(&st, &c, row)?))
}

async fn account_by_id(State(st): State<AppState>, Path(account_id): Path<String>) -> R<Json<AccountInfo>> {
    let c = st.db.lock().unwrap();
    let row = db::account_by_id(&c, &account_id)?.ok_or_else(|| not_found("no such account"))?;
    Ok(Json(account_info(&st, &c, row)?))
}

/// Hand out one device bundle, consuming a one-time prekey if any are left.
async fn bundle(State(st): State<AppState>, Path((account_id, device_id)): Path<(String, u8)>) -> R<Json<BundleResponse>> {
    let mut c = st.db.lock().unwrap();
    let tx = c.transaction()?;
    let dev = db::device(&tx, &account_id, device_id)?.ok_or_else(|| not_found("no such device"))?;
    let prekeys: SignedPrekeys = serde_json::from_str(&dev.prekeys).map_err(|_| bad("stored prekeys unreadable"))?;
    let otp: Option<(i64, String)> = tx
        .query_row(
            "SELECT id, data FROM one_time_prekeys WHERE account_id = ?1 AND device_id = ?2 ORDER BY id LIMIT 1",
            params![account_id, device_id as i64],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let one_time = match otp {
        Some((id, data)) => {
            tx.execute(
                "DELETE FROM one_time_prekeys WHERE account_id = ?1 AND device_id = ?2 AND id = ?3",
                params![account_id, device_id as i64, id],
            )?;
            serde_json::from_str(&data).ok()
        }
        None => None,
    };
    tx.commit()?;
    Ok(Json(BundleResponse {
        bundle: cq_core::prekeys::DeviceBundle { device_id, certificate: dev.certificate, prekeys, one_time },
        mailbox_id: dev.mailbox_id,
    }))
}

/// Link a new device, or (after recovery) replace every existing device.
/// Authorised by a root-key signature, which only the recovery key can make.
async fn add_device(State(st): State<AppState>, Json(req): Json<AddDeviceRequest>) -> R<StatusCode> {
    let cert = DeviceCertificate::from_bytes(&req.device.certificate)?;
    let account_hex = hex::encode(cert.account_id);
    let row = {
        let c = st.db.lock().unwrap();
        db::account_by_id(&c, &account_hex)?
    }
    .ok_or_else(|| not_found("no such account"))?;
    let root = RootVerifyingKey::from_bytes(&row.root_key)?;
    if now().abs_diff(req.timestamp) > AUTH_WINDOW_SECS {
        return Err(bad("timestamp outside the allowed window"));
    }
    let sig = RootSignature::from_bytes(&req.root_signature)?;
    root.verify(
        Context::DeviceLink,
        &device_link_message(
            &cert.account_id,
            &req.device.certificate,
            &req.device.mailbox_id,
            req.timestamp,
            req.replace_existing,
        ),
        &sig,
    )?;
    validate_device(&req.device, &root)?;
    let mut c = st.db.lock().unwrap();
    let tx = c.transaction()?;
    if req.replace_existing {
        for d in db::devices(&tx, &account_hex)? {
            tx.execute("DELETE FROM mailbox WHERE mailbox_id = ?1", params![d.mailbox_id])?;
        }
        tx.execute("DELETE FROM devices WHERE account_id = ?1", params![account_hex])?;
        tx.execute("DELETE FROM one_time_prekeys WHERE account_id = ?1", params![account_hex])?;
    }
    insert_device(&tx, &account_hex, &req.device, now())?;
    tx.commit()?;
    Ok(StatusCode::CREATED)
}

async fn upload_prekeys(State(st): State<AppState>, method: Method, uri: Uri, headers: HeaderMap, body: Bytes) -> R<StatusCode> {
    let a = authenticate(&st, &method, &uri, &headers, &body)?;
    let up: PrekeyUpload = parse_json(&body)?;
    up.prekeys.verify(&a.cert)?;
    if up.one_time.len() > 200 {
        return Err(bad("at most 200 one-time prekeys per upload"));
    }
    for o in &up.one_time {
        o.verify(&a.cert)?;
    }
    let device_id = a.cert.device_id as u8;
    let c = st.db.lock().unwrap();
    c.execute(
        "UPDATE devices SET prekeys = ?1 WHERE account_id = ?2 AND device_id = ?3",
        params![serde_json::to_string(&up.prekeys).expect("serializable"), a.account_id, device_id as i64],
    )?;
    insert_one_time(&c, &a.account_id, device_id, &up.one_time)?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Messages and attachments (sealed sender: no account authentication)
// ---------------------------------------------------------------------------

fn verify_send_token(st: &Inner, token: &Token) -> R<()> {
    if token.purpose != Purpose::Send {
        return Err(ApiErr(StatusCode::PAYMENT_REQUIRED, "a send token is required".into()));
    }
    let month = policy::month_epoch(now());
    let candidates = [Some(st.issuer(Purpose::Send, month)?), st.existing_issuer(Purpose::Send, previous_month(month))];
    let issuer = candidates
        .into_iter()
        .flatten()
        .find(|k| k.public().key_id() == token.key_id)
        .ok_or_else(|| ApiErr(StatusCode::PAYMENT_REQUIRED, "token key expired; fetch new tokens".into()))?;
    issuer.verify(token).map_err(|_| ApiErr(StatusCode::PAYMENT_REQUIRED, "invalid send token".into()))
}

async fn send(State(st): State<AppState>, Json(req): Json<SendRequest>) -> R<(StatusCode, Json<serde_json::Value>)> {
    if req.deliveries.is_empty() || req.deliveries.len() > MAX_DELIVERIES {
        return Err(bad(format!("1 to {MAX_DELIVERIES} deliveries per send")));
    }
    if req.deliveries.iter().any(|d| d.envelope.len() > 2 * 1024 * 1024) {
        return Err(bad("envelope too large; send big files as attachments"));
    }
    let total: usize = req.attachments.iter().map(|a| a.data.len()).sum();
    if total > MAX_ATTACHMENT_BYTES {
        return Err(bad("attachments exceed 25 MB"));
    }
    if req.attachments.iter().any(|a| !is_hex(&a.id, 64, 64)) {
        return Err(bad("attachment ids must be 64 hex characters"));
    }
    verify_send_token(&st, &req.token)?;

    let ts = now();
    let mut c = st.db.lock().unwrap();
    let tx = c.transaction()?;
    for d in &req.deliveries {
        if !db::mailbox_exists(&tx, &d.mailbox_id)? {
            return Err(not_found("unknown mailbox"));
        }
    }
    if !db::spend(&tx, &req.token.spend_id(), ts)? {
        return Err(ApiErr(StatusCode::PAYMENT_REQUIRED, "token already spent".into()));
    }
    for d in &req.deliveries {
        tx.execute(
            "INSERT INTO mailbox(id, mailbox_id, envelope, received_at) VALUES (?1, ?2, ?3, ?4)",
            params![hex::encode(cq_core::rand::array::<16>()), d.mailbox_id, d.envelope, ts as i64],
        )?;
    }
    for a in &req.attachments {
        let n = tx.execute(
            "INSERT OR IGNORE INTO attachments(id, data, created_at) VALUES (?1, ?2, ?3)",
            params![a.id, a.data, ts as i64],
        )?;
        if n != 1 {
            return Err(conflict("attachment id already exists"));
        }
    }
    tx.commit()?;
    Ok((StatusCode::ACCEPTED, Json(serde_json::json!({ "accepted": req.deliveries.len() }))))
}

async fn mailbox(State(st): State<AppState>, method: Method, uri: Uri, headers: HeaderMap) -> R<Json<MailboxResponse>> {
    let a = authenticate(&st, &method, &uri, &headers, b"")?;
    let c = st.db.lock().unwrap();
    let mut s =
        c.prepare("SELECT id, envelope, received_at FROM mailbox WHERE mailbox_id = ?1 ORDER BY received_at, rowid LIMIT 200")?;
    let items = s
        .query_map(params![a.mailbox_id], |r| {
            Ok(MailboxItem { id: r.get(0)?, envelope: r.get(1)?, received_at: r.get::<_, i64>(2)? as u64 })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Json(MailboxResponse { items }))
}

async fn ack(State(st): State<AppState>, method: Method, uri: Uri, headers: HeaderMap, body: Bytes) -> R<StatusCode> {
    let a = authenticate(&st, &method, &uri, &headers, &body)?;
    let req: AckRequest = parse_json(&body)?;
    let c = st.db.lock().unwrap();
    for id in req.ids.iter().take(500) {
        c.execute("DELETE FROM mailbox WHERE id = ?1 AND mailbox_id = ?2", params![id, a.mailbox_id])?;
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn attachment(State(st): State<AppState>, Path(id): Path<String>) -> R<Response> {
    if !is_hex(&id, 64, 64) {
        return Err(not_found("no such attachment"));
    }
    let c = st.db.lock().unwrap();
    let data: Vec<u8> = c
        .query_row("SELECT data FROM attachments WHERE id = ?1", params![id], |r| r.get(0))
        .optional()?
        .ok_or_else(|| not_found("no such attachment"))?;
    Ok(([("content-type", "application/octet-stream")], data).into_response())
}

// ---------------------------------------------------------------------------
// Tokens, payments and Pro
// ---------------------------------------------------------------------------

async fn tokens(State(st): State<AppState>, method: Method, uri: Uri, headers: HeaderMap, body: Bytes) -> R<Json<TokenResponse>> {
    let a = authenticate(&st, &method, &uri, &headers, &body)?;
    let req: TokenRequest = parse_json(&body)?;
    if req.purpose != Purpose::Send {
        return Err(bad("only send tokens are issued here; Pro passes come from payments"));
    }
    if req.blinded.is_empty() || req.blinded.len() > 100 {
        return Err(bad("request 1 to 100 tokens"));
    }
    let ts = now();
    let month = policy::month_epoch(ts);
    let day = policy::day_epoch(ts);
    let issuer = st.issuer(Purpose::Send, month)?;
    let c = st.db.lock().unwrap();
    let row = db::account_by_id(&c, &a.account_id)?.ok_or_else(|| unauthorized("unknown account"))?;
    let plan = if row.pro_until > ts { Plan::Pro } else { Plan::Free };
    let (pm, pd) = (format!("m{month}"), format!("d{day}"));
    let remaining = policy::remaining(plan, db::token_count(&c, &a.account_id, &pm)?, db::token_count(&c, &a.account_id, &pd)?);
    let n = remaining.min(req.blinded.len() as u32);
    if n == 0 {
        let msg = match plan {
            Plan::Free => "Free plan: your 3 messages this month are used. You can still reply to Pro users, or upgrade.",
            Plan::Pro => "Daily fair-use limit reached; try again tomorrow.",
        };
        return Err(ApiErr(StatusCode::TOO_MANY_REQUESTS, msg.into()));
    }
    let mut signatures = Vec::with_capacity(n as usize);
    for blinded in req.blinded.iter().take(n as usize) {
        let blinded = unb64(blinded).map_err(|_| bad("bad blinded token"))?;
        signatures.push(b64(&issuer.sign_blinded(&blinded).map_err(|_| bad("bad blinded token"))?));
    }
    db::add_token_count(&c, &a.account_id, &pm, n)?;
    db::add_token_count(&c, &a.account_id, &pd, n)?;
    Ok(Json(TokenResponse { issuer: issuer.public(), signatures, remaining: remaining - n, plan }))
}

async fn status(State(st): State<AppState>, method: Method, uri: Uri, headers: HeaderMap) -> R<Json<AccountStatus>> {
    let a = authenticate(&st, &method, &uri, &headers, b"")?;
    let ts = now();
    let c = st.db.lock().unwrap();
    let row = db::account_by_id(&c, &a.account_id)?.ok_or_else(|| unauthorized("unknown account"))?;
    let plan = if row.pro_until > ts { Plan::Pro } else { Plan::Free };
    let month = format!("m{}", policy::month_epoch(ts));
    let day = format!("d{}", policy::day_epoch(ts));
    let available =
        policy::remaining(plan, db::token_count(&c, &a.account_id, &month)?, db::token_count(&c, &a.account_id, &day)?);
    Ok(Json(AccountStatus {
        account_id: row.account_id,
        handle: row.handle,
        plan,
        pro_until: row.pro_until,
        tokens_available: available,
    }))
}

async fn quote(State(st): State<AppState>) -> R<Json<PaymentQuote>> {
    let pay_to = st
        .cfg
        .hedera
        .pay_to
        .clone()
        .ok_or_else(|| ApiErr(StatusCode::SERVICE_UNAVAILABLE, "payments are not configured on this server".into()))?;
    let amount_tinybar = hedera::quote_tinybars(&st.http, &st.cfg.hedera, policy::PRO_PRICE_USD_CENTS)
        .await
        .map_err(|_| ApiErr(StatusCode::SERVICE_UNAVAILABLE, "Hedera mirror node unavailable".into()))?;
    let memo = format!("cq-{}", hex::encode(cq_core::rand::array::<8>()));
    let expires_at = now() + 3600;
    let c = st.db.lock().unwrap();
    c.execute(
        "INSERT INTO challenges(challenge, kind, data, created_at) VALUES (?1, 'quote', ?2, ?3)",
        params![memo, amount_tinybar.to_string(), now() as i64],
    )?;
    Ok(Json(PaymentQuote {
        network: st.cfg.hedera.network.clone(),
        pay_to,
        memo,
        amount_tinybar,
        accepted_tokens: st
            .cfg
            .hedera
            .tokens
            .iter()
            .map(|(id, sym, amt)| AcceptedToken { token_id: id.clone(), symbol: sym.clone(), amount: *amt })
            .collect(),
        expires_at,
    }))
}

async fn pay_hedera(State(st): State<AppState>, Json(req): Json<HederaPaymentClaim>) -> R<Json<BlindSignatureResponse>> {
    let pay_to = st
        .cfg
        .hedera
        .pay_to
        .clone()
        .ok_or_else(|| ApiErr(StatusCode::SERVICE_UNAVAILABLE, "payments are not configured".into()))?;
    let mirror_id = hedera::mirror_transaction_id(&req.transaction_id).ok_or_else(|| bad("bad transaction id"))?;
    let amount: u64 = {
        let c = st.db.lock().unwrap();
        let data: Option<String> = c
            .query_row(
                "SELECT data FROM challenges WHERE challenge = ?1 AND kind = 'quote' AND created_at >= ?2",
                params![req.memo, (now().saturating_sub(3600)) as i64],
                |r| r.get(0),
            )
            .optional()?;
        data.and_then(|d| d.parse().ok()).ok_or_else(|| bad("unknown or expired quote"))?
    };
    let tx = hedera::fetch_transaction(&st.http, &st.cfg.hedera, &mirror_id).await.map_err(|_| {
        ApiErr(StatusCode::BAD_GATEWAY, "could not read the transaction from the mirror node yet; retry in a few seconds".into())
    })?;
    hedera::check_payment(&tx, &pay_to, &req.memo, amount, &st.cfg.hedera.tokens)
        .map_err(|e| ApiErr(StatusCode::PAYMENT_REQUIRED, e.into()))?;
    let issuer = st.issuer(Purpose::ProPass, PRO_PASS_EPOCH)?;
    let signature = issuer.sign_blinded(&req.blinded).map_err(|_| bad("bad blinded pass"))?;
    let c = st.db.lock().unwrap();
    let n =
        c.execute("INSERT OR IGNORE INTO payments(transaction_id, used_at) VALUES (?1, ?2)", params![mirror_id, now() as i64])?;
    if n != 1 {
        return Err(conflict("this payment was already used"));
    }
    c.execute("DELETE FROM challenges WHERE challenge = ?1", params![req.memo])?;
    Ok(Json(BlindSignatureResponse { issuer: issuer.public(), signature }))
}

async fn redeem(
    State(st): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> R<Json<RedeemResponse>> {
    let a = authenticate(&st, &method, &uri, &headers, &body)?;
    let req: RedeemRequest = parse_json(&body)?;
    let issuer = st.issuer(Purpose::ProPass, PRO_PASS_EPOCH)?;
    issuer.verify(&req.pass).map_err(|_| bad("invalid Pro pass"))?;
    let ts = now();
    let c = st.db.lock().unwrap();
    let row = db::account_by_id(&c, &a.account_id)?.ok_or_else(|| unauthorized("unknown account"))?;
    // Checked before spending, so the pass stays usable for another account.
    if policy::is_lifetime(row.pro_until) {
        return Err(ApiErr(
            StatusCode::UNPROCESSABLE_ENTITY,
            "this account already has Pro for life; keep the pass for another account".into(),
        ));
    }
    if !db::spend(&c, &req.pass.spend_id(), ts)? {
        return Err(conflict("this Pro pass was already redeemed"));
    }
    let pro_until = policy::PRO_LIFETIME_UNTIL;
    c.execute("UPDATE accounts SET pro_until = ?1 WHERE account_id = ?2", params![pro_until as i64, a.account_id])?;
    Ok(Json(RedeemResponse { pro_until }))
}

#[derive(serde::Deserialize)]
struct TestPassRequest {
    #[serde(with = "cq_core::encoding::serde_b64")]
    blinded: Vec<u8>,
}

/// Free Pro passes for automated tests. Disabled unless `CQ_TEST_MODE` is set.
async fn test_pro_pass(State(st): State<AppState>, Json(req): Json<TestPassRequest>) -> R<Json<BlindSignatureResponse>> {
    if !st.cfg.test_mode {
        return Err(not_found("not found"));
    }
    let issuer = st.issuer(Purpose::ProPass, PRO_PASS_EPOCH)?;
    let signature = issuer.sign_blinded(&req.blinded).map_err(|_| bad("bad blinded pass"))?;
    Ok(Json(BlindSignatureResponse { issuer: issuer.public(), signature }))
}
