use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{bail, Result};
use clap::Parser;
use tracing::info;

use looking_glass::config::Config;
use looking_glass::service::LookingGlass;
use looking_glass::startup;

mod rpc_server;

#[derive(Parser)]
#[command(name = "lg-server", about = "Looking glass RPC backend")]
struct Cli {
    /// Path to configuration file
    #[arg(short, long, default_value = "/etc/looking-glass/lg-server.yml")]
    config: PathBuf,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    info!("Loading configuration from {}", cli.config.display());
    let cfg = Config::load(&cli.config)?;
    info!("Starting {} looking glass RPC server", cfg.service.name);

    // The RPC boundary is the only authentication gate in front of admin-level
    // command execution, so refuse to start without a secret rather than
    // falling open to an empty one. Checked before any background work starts.
    let secret_env = &cfg.rpc.secret_env;
    let rpc_secret = match std::env::var(secret_env) {
        Err(_) => bail!("RPC secret env var '{secret_env}' not set; refusing to start with an empty RPC secret"),
        Ok(s) if s.is_empty() => {
            bail!("RPC secret env var '{secret_env}' is empty; refusing to start with an empty RPC secret")
        }
        Ok(s) => s,
    };

    let lg = Arc::new(LookingGlass::from_config(&cfg));
    startup::spawn_device_cache_refresh(lg.clone());
    if let Some(disc) = &cfg.discovered {
        looking_glass::discovered::spawn_poll_loop(lg.clone(), disc);
    }
    if let Some(source) = &cfg.participants {
        startup::start_netbox(&lg, source).await;
    }

    let metrics = cfg.metrics.clone().map(|m| {
        info!(prometheus = %m.prometheus_url, "metrics RPC enabled");
        Arc::new(looking_glass::metrics::MetricsService::new(m))
    });
    let app = rpc_server::router(Arc::new(rpc_server::RpcState { lg, rpc_secret, metrics }));
    let listener = tokio::net::TcpListener::bind(&cfg.rpc.bind).await?;
    info!("RPC server listening on {}", cfg.rpc.bind);
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            tokio::signal::ctrl_c().await.ok();
            info!("Shutting down RPC server");
        })
        .await?;
    Ok(())
}
