use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Result;
use clap::Parser;
use tracing::{error, info};

use looking_glass::config::{AuthConfig, FrontendLimitsConfig};
use looking_glass::oidc::OidcClient;
use looking_glass::ratelimit::ConnectionTracker;

mod dispatch;
mod pager;
mod session;
mod ssh;
mod telnet;

use dispatch::ServiceContext;

#[derive(Parser)]
#[command(name = "lg-cli", about = "Looking glass CLI frontend (telnet + SSH)")]
struct Cli {
    /// Path to configuration file
    #[arg(short, long, default_value = "/etc/looking-glass/lg-cli.yml")]
    config: PathBuf,
}

/// Configuration for lg-cli.
#[derive(Debug, serde::Deserialize)]
struct CliConfig {
    /// RPC backend URL (e.g. "http://127.0.0.1:9090")
    rpc_url: String,
    /// Env var name holding the shared secret for RPC authentication
    #[serde(default = "default_rpc_secret_env")]
    rpc_secret_env: String,
    #[serde(default)]
    telnet: Option<TelnetConfig>,
    #[serde(default)]
    ssh: Option<SshConfig>,
    /// OIDC config for the login command and SSH certificate identities
    #[serde(default)]
    auth: Option<AuthConfig>,
    /// Connection limits + idle timeout for telnet/SSH
    #[serde(default)]
    frontend_limits: FrontendLimitsConfig,
}

#[derive(Debug, serde::Deserialize)]
struct TelnetConfig {
    /// One "addr:port" or a list of them (one listener each, e.g. the public
    /// IPv4 and IPv6 addresses while the OS sshd keeps the management one).
    #[serde(default = "default_telnet_bind", deserialize_with = "one_or_many")]
    bind: Vec<String>,
    #[serde(default = "default_true")]
    enabled: bool,
}

#[derive(Debug, serde::Deserialize)]
pub(crate) struct SshConfig {
    #[serde(default = "default_ssh_bind", deserialize_with = "one_or_many")]
    bind: Vec<String>,
    #[serde(default = "default_true")]
    enabled: bool,
    pub host_key: String,
    #[serde(default)]
    pub ca_key: Option<String>,
}

/// Accept `bind: "addr:port"` as well as `bind: ["a:p", "b:p"]`.
fn one_or_many<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<String>),
    }
    Ok(match <OneOrMany as serde::Deserialize>::deserialize(d)? {
        OneOrMany::One(s) => vec![s],
        OneOrMany::Many(v) => v,
    })
}

fn default_rpc_secret_env() -> String {
    "LG_RPC_SECRET".to_string()
}
fn default_telnet_bind() -> Vec<String> {
    vec!["[::]:23".to_string()]
}
fn default_ssh_bind() -> Vec<String> {
    vec!["[::]:2222".to_string()]
}
fn default_true() -> bool {
    true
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
    let config: Arc<CliConfig> = Arc::new(serde_yaml::from_str(&std::fs::read_to_string(&cli.config)?)?);

    let limits = &config.frontend_limits;
    let connections =
        ConnectionTracker::new(limits.max_connections, limits.max_connections_per_source, limits.idle_timeout_secs);
    let ctx = Arc::new(ServiceContext::connect(&config.rpc_url, &config.rpc_secret_env, connections).await?);

    let oidc_client = OidcClient::from_auth(config.auth.as_ref());

    if let Some(telnet_cfg) = config.telnet.as_ref().filter(|t| t.enabled) {
        for bind in telnet_cfg.bind.clone() {
            let ctx = ctx.clone();
            tokio::spawn(async move {
                if let Err(e) = telnet::run(&bind, ctx).await {
                    error!("Telnet server error on {bind}: {e}");
                }
            });
        }
    }

    if let Some(ssh_cfg) = config.ssh.as_ref().filter(|s| s.enabled) {
        for bind in ssh_cfg.bind.clone() {
            let (ctx, oidc, config) = (ctx.clone(), oidc_client.clone(), config.clone());
            tokio::spawn(async move {
                let ssh_cfg = config.ssh.as_ref().expect("checked above");
                if let Err(e) = ssh::run(&bind, ssh_cfg, config.auth.as_ref(), oidc, ctx).await {
                    error!("SSH server error on {bind}: {e}");
                }
            });
        }
    }

    info!("lg-cli ready");
    tokio::signal::ctrl_c().await?;
    info!("Shutting down");
    Ok(())
}
