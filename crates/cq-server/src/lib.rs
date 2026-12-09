//! Cold Quantum relay server.
//!
//! A deliberately thin service. It stores public keys (directory, prekeys and
//! a key-transparency log), sealed envelopes until they are fetched, encrypted
//! attachments for up to 30 days, and blinded-token counters. It never sees
//! message contents or who sent a message, and it keeps no IP or request logs.

pub mod db;
pub mod hedera;
pub mod routes;

use cq_core::sig::DeviceSigningKey;
use cq_tokens::{IssuerKey, Purpose};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

#[derive(Clone, Debug)]
pub struct Config {
    pub name: String,
    pub db_path: String,
    pub pow_bits: u8,
    pub hedera: hedera::HederaConfig,
    /// Enables `/v1/test/pro-pass` (free Pro passes). Never set in production.
    pub test_mode: bool,
}

impl Config {
    pub fn from_env() -> Self {
        let network = std::env::var("CQ_HEDERA_NETWORK").unwrap_or_else(|_| "testnet".into());
        Self {
            name: std::env::var("CQ_SERVER_NAME").unwrap_or_else(|_| "Cold Quantum".into()),
            db_path: std::env::var("CQ_DB_PATH").unwrap_or_else(|_| "cq.db".into()),
            pow_bits: std::env::var("CQ_POW_BITS").ok().and_then(|v| v.parse().ok()).unwrap_or(cq_tokens::pow::SIGNUP_BITS),
            hedera: hedera::HederaConfig {
                mirror_url: std::env::var("CQ_HEDERA_MIRROR").unwrap_or_else(|_| hedera::HederaConfig::default_mirror(&network)),
                network,
                pay_to: std::env::var("CQ_HEDERA_ACCOUNT").ok().filter(|a| hedera::is_entity_id(a)),
                tokens: std::env::var("CQ_HEDERA_TOKENS").map(|s| hedera::HederaConfig::parse_tokens(&s)).unwrap_or_default(),
                registry_topic: None,
                json_rpc_url: String::new(),
                vault: None,
            },
            test_mode: std::env::var("CQ_TEST_MODE").map(|v| v == "1" || v == "true").unwrap_or(false),
        }
    }

    pub fn for_tests(db_path: &str) -> Self {
        Self {
            name: "Cold Quantum (test)".into(),
            db_path: db_path.into(),
            pow_bits: 8,
            hedera: hedera::HederaConfig {
                network: "testnet".into(),
                mirror_url: hedera::HederaConfig::default_mirror("testnet"),
                pay_to: None,
                tokens: vec![],
                registry_topic: None,
                json_rpc_url: String::new(),
                vault: None,
            },
            test_mode: true,
        }
    }
}

pub struct Inner {
    pub cfg: Config,
    pub db: Mutex<rusqlite::Connection>,
    pub log_key: DeviceSigningKey,
    pub issuers: Mutex<HashMap<(Purpose, u32), Arc<IssuerKey>>>,
    pub replay: Mutex<HashMap<[u8; 32], u64>>,
    pub http: reqwest::Client,
}

pub type AppState = Arc<Inner>;

/// Epoch used for the single long-lived Pro-pass key.
pub const PRO_PASS_EPOCH: u32 = 0;

impl Inner {
    pub fn open(cfg: Config) -> anyhow::Result<AppState> {
        let conn = db::open(&cfg.db_path)?;
        let log_key = match db::meta_get(&conn, "log_key_seed")? {
            Some(seed) => DeviceSigningKey::from_seed(seed.as_slice().try_into().map_err(|_| anyhow::anyhow!("bad log key"))?),
            None => {
                let k = DeviceSigningKey::generate();
                db::meta_put(&conn, "log_key_seed", k.seed())?;
                k
            }
        };
        let state = Arc::new(Inner {
            cfg,
            db: Mutex::new(conn),
            log_key,
            issuers: Mutex::new(HashMap::new()),
            replay: Mutex::new(HashMap::new()),
            http: reqwest::Client::builder().timeout(std::time::Duration::from_secs(15)).build()?,
        });
        // Make sure this month's send key and the Pro-pass key exist.
        let month = cq_tokens::policy::month_epoch(cq_core::now_unix());
        state.issuer(Purpose::Send, month)?;
        state.issuer(Purpose::ProPass, PRO_PASS_EPOCH)?;
        Ok(state)
    }

    /// Load (or create and persist) the issuer key for a purpose and epoch.
    pub fn issuer(&self, purpose: Purpose, epoch: u32) -> anyhow::Result<Arc<IssuerKey>> {
        if let Some(k) = self.issuers.lock().unwrap().get(&(purpose, epoch)) {
            return Ok(k.clone());
        }
        let label = purpose.label();
        let stored: Option<Vec<u8>> = {
            let c = self.db.lock().unwrap();
            use rusqlite::OptionalExtension;
            c.query_row(
                "SELECT der FROM issuer_keys WHERE purpose = ?1 AND epoch = ?2",
                rusqlite::params![label, epoch as i64],
                |r| r.get(0),
            )
            .optional()?
        };
        let key = match stored {
            Some(der) => IssuerKey::from_secret_der(purpose, epoch, &der)?,
            None => {
                let k = IssuerKey::generate(purpose, epoch)?;
                let c = self.db.lock().unwrap();
                c.execute(
                    "INSERT OR IGNORE INTO issuer_keys(purpose, epoch, der) VALUES (?1, ?2, ?3)",
                    rusqlite::params![label, epoch as i64, k.secret_der()?],
                )?;
                k
            }
        };
        let key = Arc::new(key);
        self.issuers.lock().unwrap().insert((purpose, epoch), key.clone());
        Ok(key)
    }

    /// The issuer key for an epoch only if it already exists (no generation).
    pub fn existing_issuer(&self, purpose: Purpose, epoch: u32) -> Option<Arc<IssuerKey>> {
        if let Some(k) = self.issuers.lock().unwrap().get(&(purpose, epoch)) {
            return Some(k.clone());
        }
        let exists = {
            let c = self.db.lock().unwrap();
            c.query_row(
                "SELECT 1 FROM issuer_keys WHERE purpose = ?1 AND epoch = ?2",
                rusqlite::params![purpose.label(), epoch as i64],
                |_| Ok(()),
            )
            .is_ok()
        };
        exists.then(|| self.issuer(purpose, epoch).ok()).flatten()
    }
}

/// Previous `YYYYMM` epoch.
pub fn previous_month(epoch: u32) -> u32 {
    let (y, m) = (epoch / 100, epoch % 100);
    if m == 1 { (y - 1) * 100 + 12 } else { y * 100 + m - 1 }
}

/// Build the HTTP router.
pub fn router(state: AppState) -> axum::Router {
    routes::router(state)
}

/// Periodically delete expired envelopes, attachments and challenges.
pub fn spawn_cleanup(state: AppState) {
    tokio::spawn(async move {
        loop {
            {
                let now = cq_core::now_unix();
                if let Ok(c) = state.db.lock() {
                    match db::cleanup(&c, now, cq_api::RETENTION_SECS) {
                        Ok(n) if n > 0 => tracing::info!(removed = n, "cleanup"),
                        Err(e) => tracing::warn!(error = %e, "cleanup failed"),
                        _ => {}
                    }
                }
                state.replay.lock().unwrap().retain(|_, t| now.saturating_sub(*t) < 2 * cq_api::AUTH_WINDOW_SECS);
            }
            tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
        }
    });
}

/// Serve the API on an already-bound listener (used by tests and embedders).
pub async fn serve(listener: tokio::net::TcpListener, state: AppState) -> std::io::Result<()> {
    axum::serve(listener, router(state)).await
}
