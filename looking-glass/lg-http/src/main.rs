use std::path::PathBuf;

use anyhow::Result;
use clap::Parser;
use tracing::info;

use lg_client::client::RpcClient;
use looking_glass::oidc::OidcClient;

mod auth;
mod mcp;
mod rest;

#[derive(Parser)]
#[command(name = "lg-http", about = "Looking glass HTTP frontend (REST API + MCP)")]
struct Cli {
    /// Path to configuration file
    #[arg(short, long, default_value = "/etc/looking-glass/lg-http.yml")]
    config: PathBuf,
}

#[derive(Debug, serde::Deserialize)]
struct HttpConfig {
    /// RPC backend URL (e.g. "http://127.0.0.1:9090")
    rpc_url: String,
    /// Env var name holding the shared secret for RPC authentication
    #[serde(default = "default_rpc_secret_env")]
    rpc_secret_env: String,
    /// HTTP listen address
    #[serde(default = "default_bind")]
    bind: String,
    /// OIDC config for Bearer token verification
    #[serde(default)]
    auth: Option<looking_glass::config::AuthConfig>,
    /// Short slug identifying this network/deployment, used to namespace MCP tool names.
    /// e.g. "sfmix" produces tools named "looking_glass__sfmix__show_interfaces_status"
    #[serde(default = "default_network_slug")]
    network_slug: String,
}

fn default_bind() -> String {
    "[::]:8080".to_string()
}
fn default_rpc_secret_env() -> String {
    "LG_RPC_SECRET".to_string()
}
fn default_network_slug() -> String {
    "my_network".to_string()
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    // jsonwebtoken 10 routes RSA/EC verification through a process-level
    // CryptoProvider. With more than one backend compiled into the dependency
    // graph (aws-lc-rs via rustls, ring via russh) it cannot auto-select one
    // and panics the worker thread on the first token verification — surfacing
    // as a 502 for every authenticated request. Install the provider explicitly
    // once at startup. Idempotent: Err means it was already set, which is fine.
    let _ = jsonwebtoken::crypto::aws_lc::DEFAULT_PROVIDER.install_default();

    let cli = Cli::parse();
    info!("Loading configuration from {}", cli.config.display());
    let config: HttpConfig = serde_yaml::from_str(&std::fs::read_to_string(&cli.config)?)?;

    let (rpc, _) = RpcClient::connect(&config.rpc_url, &config.rpc_secret_env).await?;
    let state = rest::HttpState {
        rpc,
        oidc_client: OidcClient::from_auth(config.auth.as_ref()),
        oidc: config.auth.map(|a| a.oidc),
    };

    let ct = tokio_util::sync::CancellationToken::new();
    let app = rest::router(state.clone()).merge(mcp::router(state, ct, config.network_slug));

    let listener = tokio::net::TcpListener::bind(&config.bind).await?;
    info!("HTTP server listening on {}", config.bind);
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            tokio::signal::ctrl_c().await.ok();
            info!("Shutting down HTTP server");
        })
        .await?;
    Ok(())
}
