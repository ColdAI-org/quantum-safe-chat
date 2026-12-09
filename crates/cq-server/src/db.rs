//! SQLite storage. The server only ever stores public keys, ciphertext,
//! blinded-token counters and spent-token hashes. No IP addresses, no message
//! contents, no sender identities.

use rusqlite::{Connection, OptionalExtension, params};

pub const SCHEMA: &str = r#"
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS accounts (
    account_id TEXT PRIMARY KEY,
    handle TEXT UNIQUE NOT NULL,
    root_key BLOB NOT NULL,
    kt_index INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    pro_until INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS devices (
    account_id TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
    device_id INTEGER NOT NULL,
    certificate BLOB NOT NULL,
    mailbox_id TEXT UNIQUE NOT NULL,
    prekeys TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (account_id, device_id)
);
CREATE TABLE IF NOT EXISTS one_time_prekeys (
    account_id TEXT NOT NULL,
    device_id INTEGER NOT NULL,
    id INTEGER NOT NULL,
    data TEXT NOT NULL,
    PRIMARY KEY (account_id, device_id, id)
);
CREATE TABLE IF NOT EXISTS mailbox (
    id TEXT PRIMARY KEY,
    mailbox_id TEXT NOT NULL,
    envelope BLOB NOT NULL,
    received_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS mailbox_by_box ON mailbox(mailbox_id, received_at);
CREATE TABLE IF NOT EXISTS attachments (
    id TEXT PRIMARY KEY,
    data BLOB NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS kt_log (
    idx INTEGER PRIMARY KEY,
    leaf BLOB NOT NULL,
    entry BLOB NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS token_counts (
    account_id TEXT NOT NULL,
    period TEXT NOT NULL,
    count INTEGER NOT NULL,
    PRIMARY KEY (account_id, period)
);
CREATE TABLE IF NOT EXISTS spent_tokens (spend_id TEXT PRIMARY KEY, spent_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS issuer_keys (purpose TEXT NOT NULL, epoch INTEGER NOT NULL, der BLOB NOT NULL, PRIMARY KEY (purpose, epoch));
CREATE TABLE IF NOT EXISTS challenges (challenge TEXT PRIMARY KEY, kind TEXT NOT NULL, data TEXT, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS payments (transaction_id TEXT PRIMARY KEY, used_at INTEGER NOT NULL);
"#;

pub fn open(path: &str) -> rusqlite::Result<Connection> {
    let conn = Connection::open(path)?;
    conn.execute_batch(SCHEMA)?;
    Ok(conn)
}

pub fn meta_get(c: &Connection, key: &str) -> rusqlite::Result<Option<Vec<u8>>> {
    c.query_row("SELECT value FROM meta WHERE key = ?1", params![key], |r| r.get(0)).optional()
}

pub fn meta_put(c: &Connection, key: &str, value: &[u8]) -> rusqlite::Result<()> {
    c.execute(
        "INSERT INTO meta(key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, value],
    )?;
    Ok(())
}

pub struct AccountRow {
    pub account_id: String,
    pub handle: String,
    pub root_key: Vec<u8>,
    pub kt_index: u64,
    pub pro_until: u64,
}

fn row_to_account(r: &rusqlite::Row) -> rusqlite::Result<AccountRow> {
    Ok(AccountRow {
        account_id: r.get(0)?,
        handle: r.get(1)?,
        root_key: r.get(2)?,
        kt_index: r.get::<_, i64>(3)? as u64,
        pro_until: r.get::<_, i64>(4)? as u64,
    })
}

pub fn account_by_handle(c: &Connection, handle: &str) -> rusqlite::Result<Option<AccountRow>> {
    c.query_row(
        "SELECT account_id, handle, root_key, kt_index, pro_until FROM accounts WHERE handle = ?1",
        params![handle],
        row_to_account,
    )
    .optional()
}

pub fn account_by_id(c: &Connection, id: &str) -> rusqlite::Result<Option<AccountRow>> {
    c.query_row(
        "SELECT account_id, handle, root_key, kt_index, pro_until FROM accounts WHERE account_id = ?1",
        params![id],
        row_to_account,
    )
    .optional()
}

pub struct DeviceRow {
    pub device_id: u8,
    pub certificate: Vec<u8>,
    pub mailbox_id: String,
    pub prekeys: String,
}

pub fn devices(c: &Connection, account_id: &str) -> rusqlite::Result<Vec<DeviceRow>> {
    let mut s =
        c.prepare("SELECT device_id, certificate, mailbox_id, prekeys FROM devices WHERE account_id = ?1 ORDER BY device_id")?;
    let rows = s.query_map(params![account_id], |r| {
        Ok(DeviceRow { device_id: r.get::<_, i64>(0)? as u8, certificate: r.get(1)?, mailbox_id: r.get(2)?, prekeys: r.get(3)? })
    })?;
    rows.collect()
}

pub fn device(c: &Connection, account_id: &str, device_id: u8) -> rusqlite::Result<Option<DeviceRow>> {
    c.query_row(
        "SELECT device_id, certificate, mailbox_id, prekeys FROM devices WHERE account_id = ?1 AND device_id = ?2",
        params![account_id, device_id as i64],
        |r| {
            Ok(DeviceRow {
                device_id: r.get::<_, i64>(0)? as u8,
                certificate: r.get(1)?,
                mailbox_id: r.get(2)?,
                prekeys: r.get(3)?,
            })
        },
    )
    .optional()
}

pub fn mailbox_exists(c: &Connection, mailbox_id: &str) -> rusqlite::Result<bool> {
    Ok(c.query_row("SELECT 1 FROM devices WHERE mailbox_id = ?1", params![mailbox_id], |_| Ok(())).optional()?.is_some())
}

pub fn token_count(c: &Connection, account_id: &str, period: &str) -> rusqlite::Result<u32> {
    Ok(c.query_row("SELECT count FROM token_counts WHERE account_id = ?1 AND period = ?2", params![account_id, period], |r| {
        r.get::<_, i64>(0)
    })
    .optional()?
    .unwrap_or(0) as u32)
}

pub fn add_token_count(c: &Connection, account_id: &str, period: &str, n: u32) -> rusqlite::Result<()> {
    c.execute(
        "INSERT INTO token_counts(account_id, period, count) VALUES (?1, ?2, ?3)
         ON CONFLICT(account_id, period) DO UPDATE SET count = count + excluded.count",
        params![account_id, period, n as i64],
    )?;
    Ok(())
}

/// Record a spent token. Returns false if it was already spent.
pub fn spend(c: &Connection, spend_id: &str, now: u64) -> rusqlite::Result<bool> {
    let n = c.execute("INSERT OR IGNORE INTO spent_tokens(spend_id, spent_at) VALUES (?1, ?2)", params![spend_id, now as i64])?;
    Ok(n == 1)
}

/// Delete expired data. Returns rows removed.
pub fn cleanup(c: &Connection, now: u64, retention: u64) -> rusqlite::Result<usize> {
    let cutoff = now.saturating_sub(retention) as i64;
    let mut n = c.execute("DELETE FROM mailbox WHERE received_at < ?1", params![cutoff])?;
    n += c.execute("DELETE FROM attachments WHERE created_at < ?1", params![cutoff])?;
    n += c.execute("DELETE FROM challenges WHERE created_at < ?1", params![(now.saturating_sub(3600)) as i64])?;
    // Spent tokens only matter while their issuer keys are accepted (two months).
    n += c.execute("DELETE FROM spent_tokens WHERE spent_at < ?1", params![(now.saturating_sub(70 * 86_400)) as i64])?;
    Ok(n)
}
