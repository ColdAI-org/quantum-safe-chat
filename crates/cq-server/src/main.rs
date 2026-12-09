use cq_server::{Config, Inner, router, spawn_cleanup};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info,hyper=warn".into()))
        .with_target(false)
        .init();

    let cfg = Config::from_env();
    if cfg.test_mode {
        tracing::warn!("CQ_TEST_MODE is on: free Pro passes are enabled. Never use this in production.");
    }
    let port: u16 = std::env::var("PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(8080);
    let bind = std::env::var("CQ_BIND").unwrap_or_else(|_| "0.0.0.0".into());
    let state = tokio::task::spawn_blocking(move || Inner::open(cfg)).await??;
    spawn_cleanup(state.clone());

    let listener = tokio::net::TcpListener::bind((bind.as_str(), port)).await?;
    tracing::info!(port, "Cold Quantum relay listening");
    axum::serve(listener, router(state))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}
