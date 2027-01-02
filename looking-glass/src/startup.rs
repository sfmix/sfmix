//! Building the `LookingGlass` from lg-server's config, and the background
//! loops that keep its device and NetBox state fresh.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use tracing::{debug, info, warn};

use crate::backend::pool::DevicePool;
use crate::config::{Config, ParticipantsSourceConfig, PeeringdbConfig};
use crate::netbox::{self, NetboxFetchResult, NetboxStatus};
use crate::participants::{ParticipantMap, PortMap};
use crate::peeringdb;
use crate::policy::PolicyEngine;
use crate::ratelimit::{DeviceRateLimiter, RateLimiter};
use crate::service::LookingGlass;

impl LookingGlass {
    /// Assemble the service from config. NetBox data starts empty; see
    /// [`start_netbox`] for the fetch.
    pub fn from_config(cfg: &Config) -> Self {
        let (participants, port_map) = match &cfg.participants {
            Some(ParticipantsSourceConfig::File { file }) => {
                info!("Loading participants from {}", file);
                ParticipantMap::load_with_port_map(Path::new(file)).unwrap_or_else(|e| {
                    warn!("Failed to load participants: {e}, using empty map");
                    (ParticipantMap::empty(), PortMap::empty())
                })
            }
            Some(ParticipantsSourceConfig::Netbox { .. }) => (ParticipantMap::empty(), PortMap::empty()),
            None => {
                info!("No participant source configured, using empty map");
                (ParticipantMap::empty(), PortMap::empty())
            }
        };

        let policy = match &cfg.policies {
            Some(ps) => {
                info!("Loading policies from {}", ps.file);
                PolicyEngine::load(Path::new(&ps.file)).unwrap_or_else(|e| {
                    warn!("Failed to load policies: {e}, using default public policy");
                    PolicyEngine::default_public()
                })
            }
            None => {
                info!("No policy file configured, using default public policy");
                PolicyEngine::default_public()
            }
        }
        .with_admin_group(&cfg.admin_group());

        let rl = cfg.rate_limits.as_ref();
        let rate_limiter = RateLimiter::new(
            rl.map_or(10, |r| r.global.max_concurrent),
            rl.map_or(60, |r| r.global.commands_per_minute),
            rl.map_or(10, |r| r.per_user.commands_per_minute),
        );

        let routing_limits = rl.map_or_else(crate::config::default_routing_limits, |r| r.routing.clone());
        let routing_rate_limiter = RateLimiter::new(
            routing_limits.max_concurrent,
            routing_limits.commands_per_minute,
            rl.map_or(10, |r| r.per_user.commands_per_minute),
        );
        let alice = cfg.alice.as_ref().map(|a| {
            info!(url = %a.url, route_servers = ?a.route_servers, "routing commands read Alice");
            crate::alice::AliceClient::new(a, routing_limits.max_concurrent)
        });

        let device_pool = DevicePool::new(cfg.devices.clone(), &cfg.device_cache);
        info!("Configured devices: {:?}", device_pool.device_names());
        let device_rate_limiter = DeviceRateLimiter::new(
            &device_pool.device_names(),
            rl.map_or(2, |r| r.per_device.max_concurrent),
            rl.map_or(20, |r| r.per_device.commands_per_minute),
        );

        LookingGlass {
            service_name: cfg.service.name.clone(),
            policy,
            rate_limiter,
            device_rate_limiter,
            participants: ArcSwap::from_pointee(participants),
            port_map: ArcSwap::from_pointee(port_map),
            device_pool,
            public_vlans: cfg.vlans.public.clone(),
            netbox_status: Default::default(),
            ixp_data: Default::default(),
            netbox_participants: Default::default(),
            device_state_cache: Default::default(),
            device_cache_cfg: cfg.device_cache.clone(),
            peeringdb_cache: Default::default(),
            discovered: ArcSwap::from_pointee(crate::discovered::DiscoveredCache::empty()),
            // ND-anomaly event store (SQLite). None when not configured.
            anomaly: cfg.discovered.as_ref().and_then(crate::anomaly::open_from_config),
            anomaly_sensor_url: cfg.discovered.as_ref().map(|d| d.sensor_url.clone()),
            alice,
            routing_rate_limiter,
            metrics: cfg.metrics.clone().map(|m| {
                info!(prometheus = %m.prometheus_url, "metrics RPC enabled");
                Arc::new(crate::metrics::MetricsService::new(m))
            }),
        }
    }

    /// Replace the NetBox-derived state with a fresh fetch.
    pub fn apply_netbox(&self, result: NetboxFetchResult, status: &NetboxStatus) -> NetboxStatus {
        let pmap = ParticipantMap::build_from_netbox(&result.participants);
        let port_map = PortMap::from_netbox(&result);
        let status = NetboxStatus {
            participant_count: pmap.all().count(),
            peering_port_count: result.participants.iter().map(|p| p.ports.len()).sum(),
            core_port_count: result.core_ports.len(),
            port_map_size: port_map.len(),
            last_success: Some(Instant::now()),
            last_error: None,
            ..status.clone()
        };
        self.participants.store(Arc::new(pmap));
        self.port_map.store(Arc::new(port_map));
        self.ixp_data.store(Arc::new(result.ixp_data));
        self.netbox_participants.store(Arc::new(result.participants));
        self.netbox_status.store(Arc::new(status.clone()));
        status
    }
}

/// Device state cache: initial warm-up + background refresh (no-op when
/// `poll_interval_secs` is 0).
///
/// The initial poll runs inside the spawned task, not before the RPC bind.
/// Polling every device takes minutes, and lg-cli/lg-http give up waiting for
/// the RPC listener after their readiness timeout. Binding first is safe
/// because a cold cache is not served: `execute` serves the cache only once it
/// is non-empty and otherwise dispatches live, so queries during the warm
/// window are correct, just slower and heavier on the devices.
pub fn spawn_device_cache_refresh(lg: Arc<LookingGlass>) {
    let cfg = &lg.device_cache_cfg;
    if cfg.poll_interval_secs == 0 {
        return;
    }
    info!("Warming device state cache in background (poll interval: {}s)", cfg.poll_interval_secs);
    // Persistent MAC-table store: stamps first/last-seen onto polled entries
    // and survives restarts (incl. serving last-known data for down devices).
    let mut mac_store = crate::mac_table::MacTableStore::load(
        cfg.mac_table_state_file.clone().map(PathBuf::from),
        cfg.mac_table_retention_secs,
    );
    let interval = Duration::from_secs(cfg.poll_interval_secs);
    tokio::spawn(async move {
        let initial = poll_and_stamp(&lg, &mut mac_store).await;
        info!("Device state cache ready: {} devices", initial.len());
        lg.device_state_cache.store(Arc::new(initial));

        // Refresh cadence starts once the initial warm lands, so the first
        // refresh is one interval after the cache first goes live.
        let mut tick = tokio::time::interval(interval);
        tick.tick().await;
        loop {
            tick.tick().await;
            let fresh = poll_and_stamp(&lg, &mut mac_store).await;
            debug!("Device state cache refreshed: {} devices", fresh.len());
            lg.device_state_cache.store(Arc::new(fresh));
        }
    });
}

/// Poll every device and stamp the MAC tables with first/last-seen.
async fn poll_and_stamp(
    lg: &LookingGlass,
    mac_store: &mut crate::mac_table::MacTableStore,
) -> std::collections::HashMap<String, crate::structured::DeviceStateCache> {
    let mut fresh = lg.device_pool.poll_all_devices().await;
    mac_store.update(&mut fresh);
    if let Err(e) = mac_store.save() {
        warn!("Failed to save MAC-table store: {e}");
    }
    fresh
}

/// NetBox participant source: load the PeeringDB cache, do the initial fetch
/// (awaited, so the first RPC answers have NetBox data), then refresh in the
/// background every `refresh_interval_secs`. Does nothing for other sources.
pub async fn start_netbox(lg: &Arc<LookingGlass>, source: &ParticipantsSourceConfig) {
    let ParticipantsSourceConfig::Netbox { url, token_env, refresh_interval_secs, domain_suffix, peeringdb } = source
    else {
        return;
    };
    if let Some(pdb) = peeringdb {
        let cache = peeringdb::load_cache(Path::new(&pdb.cache_file));
        if !cache.networks.is_empty() {
            info!("Loaded PeeringDB cache: {} entries", cache.networks.len());
        }
        lg.peeringdb_cache.store(Arc::new(cache));
    }
    lg.netbox_status.store(Arc::new(NetboxStatus {
        configured: true,
        refresh_interval_secs: *refresh_interval_secs,
        url: Some(url.clone()),
        ..Default::default()
    }));

    let token = std::env::var(token_env).unwrap_or_else(|_| {
        warn!("NetBox token env var '{token_env}' not set");
        String::new()
    });
    if token.is_empty() {
        return;
    }

    let fetcher = NetboxFetcher {
        lg: lg.clone(),
        url: url.clone(),
        token,
        domain_suffix: domain_suffix.clone(),
        peeringdb: peeringdb.clone(),
    };
    info!("Fetching port map from NetBox: {url}");
    fetcher.refresh(true).await;

    if *refresh_interval_secs > 0 {
        let interval = Duration::from_secs(*refresh_interval_secs);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(interval);
            tick.tick().await;
            loop {
                tick.tick().await;
                fetcher.refresh(false).await;
            }
        });
    }
}

struct NetboxFetcher {
    lg: Arc<LookingGlass>,
    url: String,
    token: String,
    domain_suffix: Option<String>,
    peeringdb: Option<PeeringdbConfig>,
}

impl NetboxFetcher {
    /// One NetBox fetch; on success also refresh the PeeringDB cache for the
    /// current participant ASNs. A failure is recorded in the status and the
    /// previous data is kept.
    async fn refresh(&self, initial: bool) {
        let lg = &self.lg;
        match netbox::fetch_port_map(&self.url, &self.token, self.domain_suffix.as_deref()).await {
            Ok(result) => {
                let status = lg.apply_netbox(result, &lg.netbox_status.load());
                let what = if initial { "NetBox" } else { "NetBox refresh" };
                info!("{what}: {} participants, {} classified ports", status.participant_count, status.port_map_size);

                if let Some(pdb) = &self.peeringdb {
                    let asns: Vec<u32> = lg.netbox_participants.load().iter().map(|p| p.asn).collect();
                    let current = lg.peeringdb_cache.load();
                    let refreshed =
                        peeringdb::refresh_cache(&current, &asns, pdb.ttl_secs, Path::new(&pdb.cache_file)).await;
                    lg.peeringdb_cache.store(Arc::new(refreshed));
                }
            }
            Err(e) => {
                let what = if initial { "NetBox initial fetch" } else { "NetBox refresh" };
                warn!("{what} failed: {e}");
                let mut status = (**lg.netbox_status.load()).clone();
                status.last_error = Some(e.to_string());
                lg.netbox_status.store(Arc::new(status));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netbox::NetboxParticipant;

    const CONFIG: &str = r#"
service:
  name: "Test LG"
rpc:
  bind: "127.0.0.1:0"
vlans:
  public: ["998"]
"#;

    fn participant(asn: u32, ports: &[(&str, &str)]) -> NetboxParticipant {
        NetboxParticipant {
            asn,
            name: format!("Example {asn}"),
            participant_type: None,
            ixp_membership: None,
            ports: ports.iter().map(|(d, i)| (d.to_string(), i.to_string())).collect(),
            enriched_ports: Vec::new(),
            ip_addresses: Vec::new(),
        }
    }

    #[tokio::test]
    async fn from_config_defaults_and_apply_netbox() {
        let cfg: Config = serde_yaml::from_str(CONFIG).unwrap();
        let lg = LookingGlass::from_config(&cfg);
        assert_eq!(lg.service_name, "Test LG");
        assert_eq!(lg.admin_group(), crate::config::DEFAULT_ADMIN_GROUP);
        assert_eq!(lg.public_vlans, ["998"]);
        assert_eq!(lg.device_count(), 0);
        assert!(!lg.netbox_status.load().configured);
        assert!(lg.anomaly.is_none());

        let configured = NetboxStatus { configured: true, refresh_interval_secs: 300, url: Some("u".into()), ..Default::default() };
        let result = NetboxFetchResult {
            participants: vec![
                participant(64500, &[("sw1", "Ethernet1/1"), ("sw2", "Ethernet2/1")]),
                participant(64501, &[("sw1", "Ethernet3/1")]),
            ],
            core_ports: vec![("sw1".into(), "Ethernet49/1".into())],
            admin_ports: vec![],
            encapsulated_ports: vec![],
            ixp_data: Default::default(),
        };
        let status = lg.apply_netbox(result, &configured);
        assert_eq!(
            (status.participant_count, status.peering_port_count, status.core_port_count, status.port_map_size),
            (2, 3, 1, 4)
        );
        assert!(status.configured && status.last_success.is_some() && status.last_error.is_none());
        assert_eq!((status.refresh_interval_secs, status.url.as_deref()), (300, Some("u")));
        assert_eq!(lg.netbox_status.load().participant_count, 2);
        assert_eq!(lg.netbox_participants.load().len(), 2);
        assert!(lg.participants().get(64501).is_some());
    }

    #[test]
    fn shipped_server_configs_parse() {
        for path in ["config/lg-server.example.yml", "config/test-nokia.yml", "test/clab/lg-test.yml"] {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(path);
            Config::load(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        }
    }
}
