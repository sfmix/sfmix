use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use tokio::sync::mpsc;
use tracing::{debug, warn};

use crate::command::{Command, Resource, Verb};
use crate::config::{DeviceCacheConfig, DeviceConfig, Platform};
use crate::ratelimit::{DeviceRateLimitError, DeviceRateLimiter};
use crate::structured::{CommandOutput, DeviceOutput, DeviceResult, DeviceStateCache};

use super::arista_eos::AristaEosDriver;
use super::nokia_sros::NokiaSrosDriver;
use super::ssh::{self, ConnectionPool, NokiaShellPool};

/// Manages a pool of device configurations and dispatches commands.
///
/// Device-level rate limiting (concurrency + CPM) is enforced via
/// `DeviceRateLimiter`, which is passed to `execute()`. This keeps
/// the pool focused on dispatch and the rate limiter focused on limits.
///
/// Owns the shared [`ConnectionPool`] of reusable per-device SSH connections;
/// every driver built here is handed a clone so commands reuse one connection
/// per device instead of reconnecting per command.
pub struct DevicePool {
    devices: HashMap<String, DeviceConfig>,
    conn_pool: Arc<ConnectionPool>,
    /// Persistent SR-OS shell pool (one reused MD-CLI channel per device). `None`
    /// when `nokia_persistent_shell` is disabled, in which case SR-OS falls back
    /// to single-use raw connections.
    nokia_shell_pool: Option<Arc<NokiaShellPool>>,
}

/// A platform driver bound to one device.
enum Driver {
    Eos(AristaEosDriver),
    Sros(NokiaSrosDriver),
}

impl Driver {
    async fn execute(&self, command: &Command) -> Result<CommandOutput> {
        match self {
            Driver::Eos(d) => d.execute(command).await,
            Driver::Sros(d) => d.execute(command).await,
        }
    }
}

/// The resources the background poller caches, in poll order.
const POLLED: [Resource; 7] = [
    Resource::InterfacesStatus,
    Resource::LldpNeighbors,
    Resource::MacAddressTable,
    Resource::Optics,
    Resource::OpticsInventory,
    Resource::Arp,
    Resource::IPv6Neighbors,
];

impl DevicePool {
    pub fn new(devices: Vec<DeviceConfig>, cache: &DeviceCacheConfig) -> Self {
        let devices = devices.into_iter().map(|d| (d.name.clone(), d)).collect();
        let probe_interval = Duration::from_secs(cache.ssh_probe_interval_secs);
        let max_idle = (cache.ssh_max_idle_secs > 0).then(|| Duration::from_secs(cache.ssh_max_idle_secs));
        Self {
            devices,
            conn_pool: ssh::build_pool(probe_interval, max_idle),
            nokia_shell_pool: cache
                .nokia_persistent_shell
                .then(|| ssh::build_shell_pool(probe_interval, max_idle)),
        }
    }

    fn driver(&self, config: &DeviceConfig) -> Driver {
        match config.platform {
            Platform::AristaEos => Driver::Eos(AristaEosDriver::new(config.clone(), self.conn_pool.clone())),
            Platform::NokiaSros => Driver::Sros(NokiaSrosDriver::new(
                config.clone(),
                self.conn_pool.clone(),
                self.nokia_shell_pool.clone(),
            )),
        }
    }

    /// Execute a command, dispatching to one or all devices.
    ///
    /// Returns a receiver that yields raw (unfiltered) results as each device
    /// completes, so frontends can render incrementally instead of waiting
    /// for the slowest device. When `command.device` is `Some`, targets that
    /// device (a rate-limit rejection is an error); when `None`, fans out to
    /// every device concurrently, skipping the ones that are rate limited.
    pub async fn execute(&self, command: &Command, device_rl: &DeviceRateLimiter) -> Result<mpsc::Receiver<DeviceResult>> {
        if matches!(command.resource, Resource::Help | Resource::Participants) {
            return Err(anyhow!("command should be handled locally, not dispatched to device"));
        }

        // Acquire per-device permits (concurrency + CPM) up front.
        let mut dispatches = Vec::new();
        if let Some(ref name) = command.device {
            let config = self.devices.get(name).ok_or_else(|| anyhow!("unknown device: {name}"))?;
            let permit = device_rl.try_acquire(name).await.map_err(|e| anyhow!("{e}"))?;
            dispatches.push((config, permit));
        } else {
            if self.devices.is_empty() {
                return Err(anyhow!("no devices configured"));
            }
            for (name, config) in &self.devices {
                match device_rl.try_acquire(name).await {
                    Ok(permit) => dispatches.push((config, permit)),
                    Err(DeviceRateLimitError::UnknownDevice(_)) => {
                        warn!(device = name, "device not in rate limiter, skipping");
                    }
                    Err(e) => warn!(device = name, error = %e, "device rate limited, skipping in fan-out"),
                }
            }
            if dispatches.is_empty() {
                return Err(anyhow!("all devices are currently rate limited"));
            }
        }

        let (tx, rx) = mpsc::channel(dispatches.len());
        for (config, permit) in dispatches {
            let driver = self.driver(config);
            let (config, conn_pool) = (config.clone(), self.conn_pool.clone());
            let command = command.clone();
            let tx = tx.clone();
            tokio::spawn(async move {
                let _permit = permit;
                debug!(device = config.name, "dispatching command to device");
                let output = match command.verb {
                    // `@device` ping/traceroute: the device's own CLI, streamed.
                    Verb::Ping | Verb::Traceroute => stream_reachability(&conn_pool, &config, &command).await,
                    Verb::Show => driver.execute(&command).await.map(DeviceOutput::Data),
                };
                let device = config.name;
                let result = match output {
                    Ok(output) => DeviceResult { device, output, success: true },
                    Err(e) => {
                        warn!(device, error = %e, "device command failed");
                        DeviceResult { device, output: DeviceOutput::Data(CommandOutput::Error(e.to_string())), success: false }
                    }
                };
                let _ = tx.send(result).await;
            });
        }
        Ok(rx)
    }

    /// Resolve a user-supplied device name to its configured name: an exact
    /// match, or else the one device whose name extends it by whole labels
    /// (`switch02.sfo02` → `switch02.sfo02.sfmix.org`). Case-insensitive.
    pub fn resolve_device(&self, name: &str) -> Result<String> {
        let wanted = name.to_ascii_lowercase();
        if let Some(exact) = self.devices.keys().find(|d| d.eq_ignore_ascii_case(&wanted)) {
            return Ok(exact.clone());
        }
        let prefix = format!("{wanted}.");
        let mut matches: Vec<&String> =
            self.devices.keys().filter(|d| d.to_ascii_lowercase().starts_with(&prefix)).collect();
        match matches.len() {
            0 => Err(anyhow!("unknown device: {name}")),
            1 => Ok(matches[0].clone()),
            _ => {
                matches.sort();
                let names: Vec<&str> = matches.iter().map(|s| s.as_str()).collect();
                Err(anyhow!("ambiguous device {name}: matches {}", names.join(", ")))
            }
        }
    }

    /// Number of configured devices.
    pub fn device_count(&self) -> usize {
        self.devices.len()
    }

    /// List configured device names.
    pub fn device_names(&self) -> Vec<&str> {
        self.devices.keys().map(|s| s.as_str()).collect()
    }

    /// Poll all configured devices concurrently and return a fresh state snapshot.
    ///
    /// Bypasses the user-facing rate limiter — background polling runs independently.
    pub async fn poll_all_devices(&self) -> HashMap<String, DeviceStateCache> {
        let (tx, mut rx) = mpsc::channel::<(String, DeviceStateCache)>(self.devices.len().max(1));
        for (name, config) in &self.devices {
            let driver = self.driver(config);
            let (name, tx) = (name.clone(), tx.clone());
            tokio::spawn(async move {
                let entry = poll_single_device(&driver, &name).await;
                let _ = tx.send((name, entry)).await;
            });
        }
        drop(tx);

        let mut result = HashMap::new();
        while let Some((name, entry)) = rx.recv().await {
            result.insert(name, entry);
        }
        result
    }
}

/// Run `ping`/`traceroute <target>` on a device, streaming its output lines.
async fn stream_reachability(conn_pool: &ConnectionPool, config: &DeviceConfig, command: &Command) -> Result<DeviceOutput> {
    if command.resource != Resource::NetworkReachability {
        let platform = match config.platform {
            Platform::AristaEos => "Arista EOS",
            Platform::NokiaSros => "Nokia SR-OS",
        };
        return Err(anyhow!("unsupported command for {platform}"));
    }
    let target = command.target.as_deref().ok_or_else(|| anyhow!("destination required"))?;
    let verb = if command.verb == Verb::Ping { "ping" } else { "traceroute" };
    let rx = ssh::ssh_exec_stream(conn_pool, config, &format!("{verb} {target}")).await?;
    Ok(DeviceOutput::Stream(rx))
}

/// Poll every cacheable resource from a single device, one at a time.
async fn poll_single_device(driver: &Driver, device: &str) -> DeviceStateCache {
    let mut cache = DeviceStateCache::default();
    for resource in POLLED {
        match driver.execute(&Command::show(resource)).await {
            Ok(output) => cache.store(output, Instant::now()),
            Err(e) => {
                warn!(device, error = %e, ?resource, "poll failed");
                cache.last_error.get_or_insert_with(|| e.to_string());
            }
        }
    }
    cache
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool(names: &[&str]) -> DevicePool {
        let devices = names
            .iter()
            .map(|n| serde_yaml::from_str(&format!("{{name: \"{n}\", host: \"192.0.2.1\", platform: arista_eos, username: lg}}")).unwrap())
            .collect();
        DevicePool::new(devices, &DeviceCacheConfig::default())
    }

    #[tokio::test]
    async fn device_names_resolve_by_whole_label_prefix() {
        let p = pool(&["switch01.sfo02.sfmix.org", "switch02.sfo02.sfmix.org", "switch01.fmt01.sfmix.org", "cr1.sjc01.transit.sfmix.org"]);
        let r = |n: &str| p.resolve_device(n).map_err(|e| e.to_string());
        assert_eq!(r("switch02.sfo02.sfmix.org").unwrap(), "switch02.sfo02.sfmix.org");
        assert_eq!(r("switch02.sfo02").unwrap(), "switch02.sfo02.sfmix.org");
        assert_eq!(r("SWITCH02.SFO02").unwrap(), "switch02.sfo02.sfmix.org");
        assert_eq!(r("switch02").unwrap(), "switch02.sfo02.sfmix.org");
        assert_eq!(r("cr1.sjc01.transit").unwrap(), "cr1.sjc01.transit.sfmix.org");
        assert_eq!(r("switch01").unwrap_err(), "ambiguous device switch01: matches switch01.fmt01.sfmix.org, switch01.sfo02.sfmix.org");
        assert_eq!(r("switch0").unwrap_err(), "unknown device: switch0");
        assert_eq!(r("switch02.sfo").unwrap_err(), "unknown device: switch02.sfo");
    }
}
