use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use arc_swap::ArcSwap;
use thiserror::Error;

use crate::backend::pool::DevicePool;
use crate::command::{is_valid_interface_name, Command, Resource};
use crate::config::DeviceCacheConfig;
use crate::format::{self, ColorMode};
use crate::identity::Identity;
use crate::netbox::{NetboxIxpData, NetboxStatus};
use crate::participants::{ParticipantMap, PortClass, PortMap};
use crate::peeringdb::PeeringdbCache;
use crate::policy::{PolicyDecision, PolicyEngine};
use crate::ratelimit::{DeviceRateLimiter, RateLimiter};
use crate::structured::{self, CommandOutput, DeviceOutput, DeviceResult, DeviceStateCache, EvidenceMeta};
use crate::visibility::filter_visible;

/// A request to the looking glass service.
pub struct Request {
    pub command: Command,
    pub identity: Identity,
    pub rate_key: String,
}

/// Service-level errors returned from `execute()`.
#[derive(Debug, Error)]
pub enum Error {
    #[error("denied: {0}")]
    PolicyDenied(String),
    #[error("rate limited: {0}")]
    RateLimited(String),
    #[error("device error: {0}")]
    DeviceError(String),
    #[error("bad request: {0}")]
    BadRequest(String),
    /// A backend the command needs (Alice) failed or is not configured.
    #[error("{0}")]
    Unavailable(String),
}

/// The looking glass service core: every command runs through `execute()`'s
/// policy → rate-limit → device dispatch → output filter pipeline.
pub struct LookingGlass {
    pub service_name: String,
    pub policy: PolicyEngine,
    pub rate_limiter: RateLimiter,
    pub device_rate_limiter: DeviceRateLimiter,
    pub participants: ArcSwap<ParticipantMap>,
    pub port_map: ArcSwap<PortMap>,
    pub device_pool: DevicePool,
    pub public_vlans: Vec<String>,
    pub netbox_status: ArcSwap<NetboxStatus>,
    pub ixp_data: ArcSwap<NetboxIxpData>,
    /// Full NetBox participant data (with enriched ports + IPs) for REST API.
    pub netbox_participants: ArcSwap<Vec<crate::netbox::NetboxParticipant>>,
    /// Per-device background-polled state cache. Empty = cold start or disabled.
    pub device_state_cache: ArcSwap<HashMap<String, DeviceStateCache>>,
    pub device_cache_cfg: DeviceCacheConfig,
    /// PeeringDB network cache (website URLs, IRR, policy, etc.).
    pub peeringdb_cache: ArcSwap<PeeringdbCache>,
    /// Discovered ARP/NDP neighbors heard on the IX fabric (from lg-neighborhood-watch).
    pub discovered: ArcSwap<crate::discovered::DiscoveredCache>,
    /// Durable ND-anomaly event store (SQLite). `None` when anomaly recording is
    /// not configured (`discovered.anomaly_db` unset).
    pub anomaly: Option<Arc<crate::anomaly::AnomalyStore>>,
    /// Base URL of the lg-neighborhood-watch sensor, for streaming evidence pcaps.
    /// `None` when discovered-neighbor polling is not configured.
    pub anomaly_sensor_url: Option<String>,
    /// Alice, the source of routes and sessions. `None` disables the
    /// routing commands.
    pub alice: Option<crate::alice::AliceClient>,
    /// Limits routing commands apart from device commands.
    pub routing_rate_limiter: RateLimiter,
    /// Prometheus metrics (`/rpc/v1/metrics`, health error counters).
    /// `None` when no `metrics:` block is configured.
    pub metrics: Option<Arc<crate::metrics::MetricsService>>,
}

/// One synthetic result for a resource answered by lg-server itself.
fn local(output: CommandOutput) -> Vec<DeviceResult> {
    vec![DeviceResult { device: "local".to_string(), success: true, output: DeviceOutput::Data(output) }]
}

impl LookingGlass {
    /// Execute a command through the full pipeline.
    ///
    /// Returns a vec of per-device results. For local resources like
    /// Participants, returns a single synthetic result.
    pub async fn execute(&self, mut req: Request) -> Result<Vec<DeviceResult>, Error> {
        if let Some(output) = self.local_output(&req.command).await? {
            return Ok(local(output));
        }
        if req.command.resource.is_routing() {
            return Ok(local(self.routing_output(&req).await?));
        }

        if let Some(name) = req.command.device.take() {
            let resolved = self.device_pool.resolve_device(&name).map_err(|e| Error::BadRequest(e.to_string()))?;
            req.command.device = Some(resolved);
        }
        let command = &req.command;
        let identity = &req.identity;

        self.validate_target(command, identity)?;

        if let PolicyDecision::Deny { reason } = self.policy.evaluate(command, identity, &self.participants.load()) {
            return Err(Error::PolicyDenied(reason));
        }

        // Cache-served resources: once the background poller has populated the
        // cache, always serve from it. TTL is only used for staleness display in
        // `show device-cache`, not for live-fetch fallback — TTL < poll_interval
        // would otherwise create a window where every request misses the cache.
        if structured::is_cached(command.resource) {
            let cache = self.device_state_cache.load();
            if !cache.is_empty() {
                return Ok(self.serve_from_cache(&cache, command, identity));
            }
        }

        let _guard = self
            .rate_limiter
            .acquire(&req.rate_key)
            .await
            .map_err(|e| Error::RateLimited(e.to_string()))?;

        // Runs once on this host, not on devices.
        if command.runs_on_lg_host() {
            let target = command
                .target
                .as_deref()
                .ok_or_else(|| Error::BadRequest("destination required".to_string()))?;
            let permit = crate::backend::local::try_acquire_slot().ok_or_else(|| {
                Error::RateLimited("too many pings/traceroutes in progress, try again shortly".to_string())
            })?;
            let rx = crate::backend::local::stream(command.verb, target, permit)
                .map_err(|e| Error::DeviceError(e.to_string()))?;
            return Ok(vec![DeviceResult {
                device: crate::backend::local::LOCAL_DEVICE_NAME.to_string(),
                success: true,
                output: DeviceOutput::Stream(rx),
            }]);
        }

        let mut rx = self
            .device_pool
            .execute(command, &self.device_rate_limiter)
            .await
            .map_err(|e| Error::DeviceError(e.to_string()))?;

        let mut results = Vec::new();
        while let Some(mut r) = rx.recv().await {
            r.output = r.output.map(|o| self.post_process(o, &r.device, command, identity));
            results.push(r);
        }
        Ok(results)
    }

    /// Resources lg-server answers from its own state, rendered as text.
    /// `None` for everything that goes to the devices (or their cache).
    async fn local_output(&self, command: &Command) -> Result<Option<CommandOutput>, Error> {
        let plain = ColorMode::Plain;
        let text = match command.resource {
            Resource::NetboxCache => {
                return Ok(Some(CommandOutput::NetboxStatus(format::format_netbox_status(&self.netbox_status.load(), plain))));
            }
            Resource::DeviceCache => {
                let cache = self.device_state_cache.load();
                let text = format::format_device_cache_status(&cache, &self.device_cache_cfg, plain);
                return Ok(Some(CommandOutput::DeviceCacheStatus(text)));
            }
            Resource::Participants => format::format_participants(&self.participants.load(), plain),
            Resource::IxIpAssignments => {
                format::format_ix_ip_assignments(&self.netbox_participants.load(), command.filter_asn, plain)
            }
            Resource::PeeringVlans => format::format_peering_vlans(&self.ixp_data.load().vlans, plain),
            Resource::DiscoveredNeighbors => {
                format::format_discovered_neighbors(&self.discovered.load().neighbors, command.filter_asn, plain)
            }
            // `target` (when present) narrows to one IP; otherwise `filter_asn`
            // narrows to one participant. Mirrors the /rpc/v1/lan-events endpoint.
            Resource::NdEvents => match self.anomaly.as_ref() {
                None => "LAN event recording is not configured.\n".to_string(),
                Some(store) => match store.list_events(
                    &crate::anomaly::EventFilter {
                        asn: command.filter_asn,
                        ip: command.target.as_deref(),
                        limit: 200,
                        ..Default::default()
                    },
                    chrono::Utc::now(),
                ) {
                    Ok(events) => format::format_nd_events(&events, plain),
                    Err(e) => format!("Error querying LAN events: {e}\n"),
                },
            },
            Resource::NdEventDetail => {
                let id = command
                    .target
                    .as_deref()
                    .ok_or_else(|| Error::BadRequest("missing event id".to_string()))?;
                match self.anomaly.as_ref() {
                    None => "LAN event recording is not configured.\n".to_string(),
                    Some(store) => match store.get_event(id, chrono::Utc::now()) {
                        Ok(Some(event)) => {
                            // Resolve the captured-evidence metadata (if any) from the
                            // sensor so detail shows pcap size/frames/time without bytes.
                            let evidence = match event.evidence_id.as_deref() {
                                Some(eid) => self
                                    .fetch_evidence_metas()
                                    .await
                                    .ok()
                                    .and_then(|metas| metas.into_iter().find(|m| m.evidence_id == eid)),
                                None => None,
                            };
                            format::format_nd_event_detail(&event, evidence.as_ref(), plain)
                        }
                        Ok(None) => format!("No LAN event with id {id}.\n"),
                        Err(e) => format!("Error querying LAN event: {e}\n"),
                    },
                }
            }
            Resource::NdEvidence => match self.fetch_evidence_metas().await {
                Ok(metas) => format::format_nd_evidence(&metas, plain),
                Err(e) => format!("Evidence metadata unavailable: {e}\n"),
            },
            Resource::ParticipantDetail => {
                let asn = command
                    .target
                    .as_deref()
                    .and_then(crate::command::parse_asn)
                    .ok_or_else(|| Error::BadRequest("invalid ASN".to_string()))?;
                let pmap = self.participants.load();
                let p = pmap.get(asn).ok_or_else(|| Error::BadRequest(format!("AS{asn} is not a participant")))?;
                let netbox_participants = self.netbox_participants.load();
                let enriched = netbox_participants
                    .iter()
                    .find(|np| np.asn == asn)
                    .map(|np| np.enriched_ports.as_slice())
                    .unwrap_or(&[]);
                format::format_participant_detail(p, enriched, plain)
            }
            _ => return Ok(None),
        };
        Ok(Some(CommandOutput::Participants(text)))
    }

    /// Routing commands: policy, the routing rate limit, then Alice (and the
    /// device cache, for health). `@<name>` on `show route` names an Alice
    /// source, such as the collector.
    async fn routing_output(&self, req: &Request) -> Result<CommandOutput, Error> {
        use crate::routing::RoutingError;
        use lg_types::routing::RouteState;

        let command = &req.command;
        if let PolicyDecision::Deny { reason } = self.policy.evaluate(command, &req.identity, &self.participants.load()) {
            return Err(Error::PolicyDenied(reason));
        }
        if command.device.is_some() && !matches!(command.resource, Resource::RouteLookup | Resource::RouteLookupDetail) {
            return Err(Error::BadRequest("@<source> applies to 'show route' only".to_string()));
        }
        let _guard = self
            .routing_rate_limiter
            .acquire(&req.rate_key)
            .await
            .map_err(|e| Error::RateLimited(e.to_string()))?;
        if command.resource == Resource::Health {
            let asn = command.filter_asn.ok_or_else(|| Error::BadRequest("ASN required".to_string()))?;
            return Ok(CommandOutput::Health(self.health(asn, &req.identity, &req.rate_key).await?));
        }
        let alice = self.alice.as_ref().ok_or_else(|| Error::Unavailable("routing data is not configured".to_string()))?;
        let asn = || command.filter_asn.ok_or_else(|| RoutingError::BadRequest("ASN required".to_string()));
        let name = |asn: u32| self.participants.load().get(asn).map_or_else(String::new, |p| p.name.clone());
        let result = match command.resource {
            Resource::RouteLookup | Resource::RouteLookupDetail => {
                let query = command.target.as_deref().unwrap_or_default();
                let detail = command.resource == Resource::RouteLookupDetail;
                alice.route_lookup(query, command.device.as_deref(), detail).await.map(CommandOutput::RouteLookup)
            }
            Resource::BgpSessions => match asn() {
                Ok(asn) => alice.bgp_sessions(asn, &name(asn)).await.map(CommandOutput::BgpSessions),
                Err(e) => Err(e),
            },
            Resource::BgpSessionsDown => alice.bgp_sessions_down().await.map(CommandOutput::BgpSessions),
            Resource::BgpSessionsMismatch => {
                let candidates = self.parity_candidates();
                alice.bgp_sessions_mismatch(&candidates).await.map(CommandOutput::BgpSessions)
            }
            Resource::BgpRoutes | Resource::BgpRoutesFiltered => {
                let state =
                    if command.resource == Resource::BgpRoutes { RouteState::Imported } else { RouteState::Filtered };
                match asn() {
                    Ok(asn) => alice.bgp_routes(asn, state).await.map(CommandOutput::BgpRoutes),
                    Err(e) => Err(e),
                }
            }
            _ => unreachable!("not a routing resource"),
        };
        result.map_err(|e| match e {
            RoutingError::BadRequest(m) => Error::BadRequest(m),
            e @ RoutingError::Alice(_) => {
                tracing::warn!(error = %e, "Alice query failed");
                Error::Unavailable(e.to_string())
            }
        })
    }

    /// Participants expected to peer with the route servers, as the portal
    /// decides it (`_parity_applicable`): not an IXP or route server entry,
    /// not "never via route servers" on PeeringDB, and holding an active IP.
    fn parity_candidates(&self) -> Vec<crate::routing::ParityCandidate> {
        let pdb = self.peeringdb_cache.load();
        self.netbox_participants
            .load()
            .iter()
            .filter(|p| {
                let kind = p.participant_type.as_deref().unwrap_or_default().to_ascii_lowercase();
                kind != "ixp"
                    && kind != "routeserver"
                    && !pdb.networks.get(&p.asn).is_some_and(|n| n.info_never_via_route_servers)
                    && p.ip_addresses.iter().any(|ip| ip.status.eq_ignore_ascii_case("active"))
            })
            .map(|p| crate::routing::ParityCandidate { asn: p.asn, name: p.name.clone() })
            .collect()
    }

    /// Validate a command's target before it touches any device.
    fn validate_target(&self, command: &Command, identity: &Identity) -> Result<(), Error> {
        let Some(ref target) = command.target else { return Ok(()) };
        match command.resource {
            Resource::NetworkReachability if !is_valid_destination(target) => {
                Err(Error::BadRequest(format!("invalid destination: {target}")))
            }
            r if r.is_port_scoped() => {
                // A port-scoped target is an interface/port name that gets
                // interpolated directly into a device CLI command (e.g.
                // `show interfaces {t}` on EOS, `port {t} transceiver` on SR-OS). Enforce a
                // strict charset unconditionally — for every identity and
                // even when the port map is empty (cold start) — so neither
                // an admin nor a NetBox outage can open a CLI-injection path.
                if !is_valid_interface_name(target) {
                    return Err(Error::BadRequest(format!("invalid interface name: {target}")));
                }
                // Existence gate for the per-port detail views.
                if matches!(r, Resource::InterfaceDetail | Resource::OpticsDetail) {
                    let pmap = self.port_map.load();
                    if !pmap.is_empty() && !pmap.known_interface(target) && !identity.is_admin(self.admin_group()) {
                        return Err(Error::BadRequest(format!("unknown interface: {target}")));
                    }
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// Everything applied to one device's output on its way to the caller:
    /// per-caller visibility, the command's ASN/VLAN filters, and participant
    /// annotation of MAC entries.
    fn post_process(&self, output: CommandOutput, device: &str, command: &Command, identity: &Identity) -> CommandOutput {
        let pmap = self.port_map.load();
        let mut output = filter_visible(output, device, identity, &pmap, self.admin_group(), &self.public_vlans);
        if let Some(asn) = command.filter_asn {
            output = apply_asn_filter(output, device, asn, &pmap);
        }
        if let Some(ref vlan) = command.filter_vlan {
            output = apply_vlan_filter(output, vlan);
        }
        annotate_mac_participants(output, device, &pmap, &self.participants.load())
    }

    /// Number of configured devices.
    pub fn device_count(&self) -> usize {
        self.device_pool.device_count()
    }

    /// Load a snapshot of the current participant map.
    pub fn participants(&self) -> arc_swap::Guard<Arc<ParticipantMap>> {
        self.participants.load()
    }

    /// The admin group name from the policy engine.
    pub fn admin_group(&self) -> &str {
        self.policy.admin_group()
    }

    /// Fetch the captured-evidence pcap listing (metadata only) from the
    /// lg-neighborhood-watch sensor. Used to enrich ND-event detail and to back
    /// `show lan-events evidence`. Never returns pcap bytes.
    async fn fetch_evidence_metas(&self) -> Result<Vec<EvidenceMeta>, String> {
        let Some(url) = self.anomaly_sensor_url.as_ref() else {
            return Err("sensor not configured".to_string());
        };
        let endpoint = format!("{}/evidence", url.trim_end_matches('/'));
        match reqwest::Client::new()
            .get(&endpoint)
            .timeout(std::time::Duration::from_secs(5))
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                resp.json::<Vec<EvidenceMeta>>().await.map_err(|e| e.to_string())
            }
            Ok(resp) => Err(format!("sensor returned {}", resp.status())),
            Err(e) => Err(e.to_string()),
        }
    }

    /// Answer `command` from the background-polled cache, device by device
    /// (sorted by name), with the same post-processing as live results.
    fn serve_from_cache(
        &self,
        cache: &HashMap<String, DeviceStateCache>,
        command: &Command,
        identity: &Identity,
    ) -> Vec<DeviceResult> {
        let mut devices: Vec<(&String, &DeviceStateCache)> = cache
            .iter()
            .filter(|(name, _)| command.device.as_ref().is_none_or(|d| d == *name))
            .collect();
        devices.sort_unstable_by_key(|(name, _)| name.as_str());
        devices
            .into_iter()
            .filter_map(|(device, entry)| {
                let output = self.post_process(entry.output_for(command)?, device, command, identity);
                Some(DeviceResult { device: device.clone(), success: true, output: DeviceOutput::Data(output) })
            })
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Target validation
// ---------------------------------------------------------------------------

/// Check if a string is a valid IP address or DNS hostname (RFC 1123).
/// Rejects CLI metacharacters, pipes, semicolons, etc.
fn is_valid_destination(s: &str) -> bool {
    if s.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    // DNS hostname: labels separated by dots
    if s.is_empty() || s.len() > 253 {
        return false;
    }
    s.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    })
}

// ---------------------------------------------------------------------------
// Command filters
// ---------------------------------------------------------------------------

/// Filter interfaces/optics output to only ports belonging to the given ASN,
/// plus the members of that ASN's Port-Channels.
pub(crate) fn apply_asn_filter(output: CommandOutput, device: &str, asn: u32, pmap: &PortMap) -> CommandOutput {
    let matches_asn = |name: &str| -> bool {
        matches!(pmap.classify(device, name), Some(PortClass::Participant { asn: a }) if *a == asn)
    };
    // A Port-Channel name and its base without the .VLAN suffix, so members
    // naming "Port-Channel114" match a PortMap entry "Port-Channel114.998".
    let insert_lag = |set: &mut HashSet<String>, name: &str| {
        set.insert(name.to_string());
        if let Some(base) = pmap.lag_base(device, name) {
            set.insert(base.to_string());
        }
    };
    // This ASN's Port-Channels on this device according to the PortMap.
    let mapped_lags = || {
        let mut set = HashSet::new();
        for ((dev, name), class) in pmap.iter() {
            if dev == device && name.starts_with("Port-Channel") && *class == (PortClass::Participant { asn }) {
                insert_lag(&mut set, name);
            }
        }
        set
    };
    let keep = |lags: &HashSet<String>, name: &str, pc: Option<&String>| {
        matches_asn(name) || pc.is_some_and(|pc| lags.contains(pc))
    };

    match output {
        CommandOutput::InterfacesStatus(mut entries) => {
            // LAGs come from the entries themselves (Port-Channel rows).
            let mut lags = HashSet::new();
            for e in &entries {
                if e.name.starts_with("Port-Channel") && matches_asn(&e.name) {
                    insert_lag(&mut lags, &e.name);
                }
            }
            entries.retain(|e| keep(&lags, &e.name, e.port_channel.as_ref()));
            CommandOutput::InterfacesStatus(entries)
        }
        CommandOutput::Optics(mut entries) => {
            // LAGs from the members' port_channel field, plus the PortMap.
            let mut lags = mapped_lags();
            for pc in entries.iter().filter_map(|e| e.port_channel.as_deref()) {
                if matches_asn(pc) {
                    insert_lag(&mut lags, pc);
                }
            }
            entries.retain(|e| keep(&lags, &e.name, e.port_channel.as_ref()));
            CommandOutput::Optics(entries)
        }
        CommandOutput::OpticsDetail(mut entries) => {
            let lags = mapped_lags();
            entries.retain(|e| keep(&lags, &e.name, e.port_channel.as_ref()));
            CommandOutput::OpticsDetail(entries)
        }
        CommandOutput::OpticsInventory(mut entries) => {
            // Inventory has no port_channel field — filter by interface name only
            entries.retain(|e| matches_asn(&e.name));
            CommandOutput::OpticsInventory(entries)
        }
        other => other,
    }
}

/// Filter MAC table output to only entries matching the given VLAN.
fn apply_vlan_filter(output: CommandOutput, vlan: &str) -> CommandOutput {
    match output {
        CommandOutput::MacAddressTable(mut entries) => {
            entries.retain(|e| e.vlan == vlan);
            CommandOutput::MacAddressTable(entries)
        }
        other => other,
    }
}

/// Tag MAC entries learned on a participant-facing port with that participant
/// (ASN + name). Port ownership is public (`show participants <asn>`), and the
/// entries have already been visibility-filtered, so this only adds context.
pub(crate) fn annotate_mac_participants(
    output: CommandOutput,
    device: &str,
    pmap: &PortMap,
    participants: &ParticipantMap,
) -> CommandOutput {
    let CommandOutput::MacAddressTable(mut entries) = output else {
        return output;
    };
    for e in &mut entries {
        // Exact port first; then the parent LAG of a VLAN subinterface
        // ("Port-Channel101.998" → "Port-Channel101"), then the VLAN
        // subinterface of a bare LAG ("Port-Channel101" → ".998").
        let class = pmap
            .classify(device, &e.interface)
            .or_else(|| {
                let (base, _) = e.interface.split_once('.')?;
                pmap.classify(device, base)
            })
            .or_else(|| pmap.classify(device, &format!("{}.{}", e.interface, e.vlan)));
        if let Some(PortClass::Participant { asn }) = class {
            e.participant_asn = Some(*asn);
            e.participant_name = participants.get(*asn).map(|p| p.name.clone());
        }
    }
    CommandOutput::MacAddressTable(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netbox::NetboxParticipant;
    use crate::structured::*;

    const DEVICE: &str = "switch03.fmt01.sfmix.org";

    fn test_port_map() -> PortMap {
        let participants = vec![
            NetboxParticipant {
                asn: 64498,
                name: "Hurricane Elective".to_string(),
                participant_type: Some("Member".to_string()),
                ixp_membership: None,
                ports: vec![
                    (DEVICE.to_string(), "Port-Channel101".to_string()),
                ],
                enriched_ports: Vec::new(),
                ip_addresses: Vec::new(),
            },
            NetboxParticipant {
                asn: 64499,
                name: "Too Pea".to_string(),
                participant_type: Some("Member".to_string()),
                ixp_membership: None,
                ports: vec![
                    ("switch01.fmt01.sfmix.org".to_string(), "Port-Channel114.998".to_string()),
                ],
                enriched_ports: Vec::new(),
                ip_addresses: Vec::new(),
            },
            NetboxParticipant {
                asn: 64496,
                name: "Cloudfare Pantry".to_string(),
                participant_type: Some("Member".to_string()),
                ixp_membership: None,
                ports: vec![
                    (DEVICE.to_string(), "Ethernet5/1".to_string()),
                ],
                enriched_ports: Vec::new(),
                ip_addresses: Vec::new(),
            },
        ];
        let core_ports = vec![
            (DEVICE.to_string(), "Ethernet50/1".to_string()),
            (DEVICE.to_string(), "Ethernet51/1".to_string()),
        ];
        PortMap::build(&participants, &core_ports, &[])
    }

    fn interface_status(name: &str, description: &str, port_channel: Option<&str>) -> InterfaceStatus {
        InterfaceStatus {
            name: name.to_string(),
            description: description.to_string(),
            link_status: "connected".to_string(),
            protocol_status: "up".to_string(),
            speed: "100Gbps".to_string(),
            interface_type: "100GBASE-LR".to_string(),
            vlan: String::new(),
            auto_negotiate: false,
            member_interfaces: vec![],
            port_channel: port_channel.map(|s| s.to_string()),
        }
    }

    #[test]
    fn mac_entries_get_participant_of_their_port() {
        let pmap = test_port_map();
        let np = |asn: u32, name: &str| NetboxParticipant {
            asn,
            name: name.to_string(),
            participant_type: Some("Member".to_string()),
            ixp_membership: None,
            ports: Vec::new(),
            enriched_ports: Vec::new(),
            ip_addresses: Vec::new(),
        };
        let participants =
            ParticipantMap::build_from_netbox(&[np(64498, "Hurricane Elective"), np(64499, "Too Pea")]);
        let out = annotate_mac_participants(
            CommandOutput::MacAddressTable(vec![
                mac_entry("998", "aa:bb:cc:00:00:01", "Port-Channel101"),
                mac_entry("998", "aa:bb:cc:00:00:02", "Port-Channel101.998"),
                mac_entry("998", "aa:bb:cc:00:00:03", "Ethernet50/1"),
                mac_entry("998", "aa:bb:cc:00:00:04", "Ethernet5/1"),
            ]),
            DEVICE,
            &pmap,
            &participants,
        );
        let CommandOutput::MacAddressTable(v) = out else { panic!("wrong variant") };
        assert_eq!(v[0].participant_asn, Some(64498));
        assert_eq!(v[0].participant_name.as_deref(), Some("Hurricane Elective"));
        // VLAN subinterface falls back to its parent LAG
        assert_eq!(v[1].participant_asn, Some(64498));
        // Core port: no participant
        assert_eq!(v[2].participant_asn, None);
        // Participant port whose ASN is missing from the participant map: ASN only
        assert_eq!(v[3].participant_asn, Some(64496));
        assert_eq!(v[3].participant_name, None);

        // Bare LAG name resolves to the NetBox VLAN subinterface
        let out = annotate_mac_participants(
            CommandOutput::MacAddressTable(vec![mac_entry("998", "aa:bb:cc:00:00:05", "Port-Channel114")]),
            "switch01.fmt01.sfmix.org",
            &pmap,
            &participants,
        );
        let CommandOutput::MacAddressTable(v) = out else { panic!("wrong variant") };
        assert_eq!(v[0].participant_name.as_deref(), Some("Too Pea"));
    }

    fn mac_entry(vlan: &str, mac: &str, interface: &str) -> MacEntry {
        MacEntry {
            vlan: vlan.to_string(),
            mac_address: mac.to_string(),
            entry_type: "Dynamic".to_string(),
            interface: interface.to_string(),
            ..Default::default()
        }
    }

    fn optic(name: &str) -> InterfaceOptics {
        optic_with_pc(name, None)
    }

    fn optic_with_pc(name: &str, port_channel: Option<&str>) -> InterfaceOptics {
        InterfaceOptics {
            name: name.to_string(),
            description: String::new(),
            link_status: "connected".to_string(),
            media_type: "100GBASE-LR".to_string(),
            temperature_c: None,
            voltage_v: None,
            lanes: vec![],
            dom_supported: false,
            port_channel: port_channel.map(|s| s.to_string()),
        }
    }

    /// Encapsulated port: a participant's dot1q subif on another network's LAG.
    fn encapsulated_port_map() -> PortMap {
        let sub = (DEVICE.to_string(), "Port-Channel111.1426".to_string());
        let participants = vec![NetboxParticipant {
            asn: 64505,
            name: "Sand Francisco".to_string(),
            participant_type: Some("Member".to_string()),
            ixp_membership: None,
            ports: vec![sub.clone()],
            enriched_ports: Vec::new(),
            ip_addresses: Vec::new(),
        }];
        PortMap::build(&participants, &[], &[]).with_encapsulated(&[sub])
    }

    #[test]
    fn asn_filter_encapsulated_subif_excludes_parent_lag() {
        let pmap = encapsulated_port_map();
        let output = CommandOutput::InterfacesStatus(vec![
            interface_status("Ethernet11/1", "Transit: Monkeysmarts", Some("Port-Channel111")),
            interface_status("Port-Channel111", "Transit: Monkeysmarts", None),
            interface_status("Port-Channel111.1401", "Transit: Monkeysmarts", None),
            interface_status("Port-Channel111.1426", "Peer: Sand Francisco (AS64505)", None),
        ]);
        let CommandOutput::InterfacesStatus(v) = apply_asn_filter(output, DEVICE, 64505, &pmap) else {
            panic!("wrong variant")
        };
        let names: Vec<_> = v.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["Port-Channel111.1426"]);

        let optics = CommandOutput::Optics(vec![optic_with_pc("Ethernet11/1", Some("Port-Channel111"))]);
        let CommandOutput::Optics(v) = apply_asn_filter(optics, DEVICE, 64505, &pmap) else {
            panic!("wrong variant")
        };
        assert!(v.is_empty(), "parent LAG member optics must not leak to the subif owner");
    }

    #[test]
    fn asn_filter_dedicated_subif_keeps_parent_members() {
        let pmap = test_port_map();
        let output = CommandOutput::InterfacesStatus(vec![
            interface_status("Ethernet14", "Peer: Too Pea", Some("Port-Channel114")),
            interface_status("Port-Channel114.998", "Peer: Too Pea", None),
        ]);
        let CommandOutput::InterfacesStatus(v) =
            apply_asn_filter(output, "switch01.fmt01.sfmix.org", 64499, &pmap)
        else {
            panic!("wrong variant")
        };
        assert_eq!(v.len(), 2);
    }

    #[test]
    fn asn_filter_keeps_matching_port() {
        let pmap = test_port_map();
        let output = CommandOutput::InterfacesStatus(vec![
            interface_status("Ethernet5/1", "Peer: Cloudfare Pantry (AS64496)", None),
            interface_status("Ethernet50/1", "Core: transport", None),
            interface_status("Ethernet6/1", "Peer: Someone else", None),
        ]);
        let filtered = apply_asn_filter(output, DEVICE, 64496, &pmap);
        match filtered {
            CommandOutput::InterfacesStatus(v) => {
                assert_eq!(v.len(), 1);
                assert_eq!(v[0].name, "Ethernet5/1");
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn asn_filter_empty_when_no_match() {
        let pmap = test_port_map();
        let output = CommandOutput::InterfacesStatus(vec![
            interface_status("Ethernet50/1", "Core: transport", None),
        ]);
        let filtered = apply_asn_filter(output, DEVICE, 64496, &pmap);
        match filtered {
            CommandOutput::InterfacesStatus(v) => assert!(v.is_empty()),
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn asn_filter_includes_port_channel_and_members() {
        let pmap = test_port_map();
        let output = CommandOutput::InterfacesStatus(vec![
            interface_status("Ethernet1/1", "LAG: Hurricane Elective (AS64498)", Some("Port-Channel101")),
            interface_status("Ethernet2/1", "LAG: Hurricane Elective (AS64498)", Some("Port-Channel101")),
            interface_status("Port-Channel101", "Peer: Hurricane Elective (AS64498)", None),
            interface_status("Ethernet50/1", "Core: transport", None),
        ]);
        let filtered = apply_asn_filter(output, DEVICE, 64498, &pmap);
        match filtered {
            CommandOutput::InterfacesStatus(v) => {
                let names: Vec<&str> = v.iter().map(|e| e.name.as_str()).collect();
                assert_eq!(names, &["Ethernet1/1", "Ethernet2/1", "Port-Channel101"]);
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn asn_filter_includes_members_of_subinterface_port_channel() {
        let pmap = test_port_map();
        let device = "switch01.fmt01.sfmix.org";
        let output = CommandOutput::InterfacesStatus(vec![
            interface_status("Ethernet7", "LAG: Too Pea (AS64499)", Some("Port-Channel114")),
            interface_status("Ethernet8", "LAG: Too Pea (AS64499)", Some("Port-Channel114")),
            interface_status("Port-Channel114.998", "Peer: Too Pea (AS64499)", None),
            interface_status("Ethernet50/1", "Core: transport", None),
        ]);
        let filtered = apply_asn_filter(output, device, 64499, &pmap);
        match filtered {
            CommandOutput::InterfacesStatus(v) => {
                let names: Vec<&str> = v.iter().map(|e| e.name.as_str()).collect();
                assert_eq!(names, &["Ethernet7", "Ethernet8", "Port-Channel114.998"]);
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn asn_filter_subinterface_no_false_positives() {
        let pmap = test_port_map();
        let device = "switch01.fmt01.sfmix.org";
        let output = CommandOutput::InterfacesStatus(vec![
            interface_status("Ethernet7", "LAG: Too Pea", Some("Port-Channel114")),
            interface_status("Port-Channel114.998", "Peer: Too Pea (AS64499)", None),
            interface_status("Ethernet9", "LAG: Other", Some("Port-Channel200")),
            interface_status("Port-Channel200", "Other peer", None),
        ]);
        let filtered = apply_asn_filter(output, device, 64499, &pmap);
        match filtered {
            CommandOutput::InterfacesStatus(v) => {
                let names: Vec<&str> = v.iter().map(|e| e.name.as_str()).collect();
                assert_eq!(names, &["Ethernet7", "Port-Channel114.998"]);
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn asn_filter_optics() {
        let pmap = test_port_map();
        let output = CommandOutput::Optics(vec![
            optic("Ethernet5/1"),
            optic("Ethernet50/1"),
        ]);
        let filtered = apply_asn_filter(output, DEVICE, 64496, &pmap);
        match filtered {
            CommandOutput::Optics(v) => {
                assert_eq!(v.len(), 1);
                assert_eq!(v[0].name, "Ethernet5/1");
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn asn_filter_optics_includes_lag_members() {
        let pmap = test_port_map();
        let output = CommandOutput::Optics(vec![
            optic_with_pc("Ethernet1/1", Some("Port-Channel101")),
            optic_with_pc("Ethernet2/1", Some("Port-Channel101")),
            optic("Ethernet50/1"),
            optic("Ethernet6/1"),
        ]);
        let filtered = apply_asn_filter(output, DEVICE, 64498, &pmap);
        match filtered {
            CommandOutput::Optics(v) => {
                let names: Vec<&str> = v.iter().map(|e| e.name.as_str()).collect();
                assert_eq!(names, vec!["Ethernet1/1", "Ethernet2/1"]);
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn vlan_filter_keeps_matching() {
        let output = CommandOutput::MacAddressTable(vec![
            mac_entry("998", "aa:bb:cc:dd:ee:01", "Ethernet1"),
            mac_entry("999", "aa:bb:cc:dd:ee:02", "Ethernet2"),
            mac_entry("998", "aa:bb:cc:dd:ee:03", "Ethernet3"),
        ]);
        let filtered = apply_vlan_filter(output, "998");
        match filtered {
            CommandOutput::MacAddressTable(v) => {
                assert_eq!(v.len(), 2);
                assert!(v.iter().all(|e| e.vlan == "998"));
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn vlan_filter_empty_when_no_match() {
        let output = CommandOutput::MacAddressTable(vec![
            mac_entry("999", "aa:bb:cc:dd:ee:01", "Ethernet1"),
        ]);
        let filtered = apply_vlan_filter(output, "100");
        match filtered {
            CommandOutput::MacAddressTable(v) => assert!(v.is_empty()),
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn asn_filter_passes_through_mac_table() {
        let pmap = test_port_map();
        let output = CommandOutput::MacAddressTable(vec![
            mac_entry("998", "aa:bb:cc:dd:ee:01", "Ethernet1"),
        ]);
        let filtered = apply_asn_filter(output, DEVICE, 64496, &pmap);
        match filtered {
            CommandOutput::MacAddressTable(v) => assert_eq!(v.len(), 1),
            _ => panic!("wrong variant"),
        }
    }

    // ── Target validation tests ──────────────────────────────────────

    #[test]
    fn valid_ipv4() {
        assert!(is_valid_destination("192.0.2.1"));
        assert!(is_valid_destination("10.0.0.1"));
    }

    #[test]
    fn valid_ipv6() {
        assert!(is_valid_destination("2001:db8::1"));
        assert!(is_valid_destination("::1"));
    }

    #[test]
    fn valid_hostname() {
        assert!(is_valid_destination("example.com"));
        assert!(is_valid_destination("a-b.example.com"));
        assert!(is_valid_destination("host"));
    }

    #[test]
    fn rejects_cli_injection() {
        assert!(!is_valid_destination("8.8.8.8 | show run"));
        assert!(!is_valid_destination("8.8.8.8; show run"));
        assert!(!is_valid_destination("$(reboot)"));
        assert!(!is_valid_destination("foo`reboot`"));
        assert!(!is_valid_destination(""));
    }

    #[test]
    fn rejects_bad_hostname() {
        assert!(!is_valid_destination("-leading.com"));
        assert!(!is_valid_destination("trailing-.com"));
        assert!(!is_valid_destination(".leading-dot.com"));
        assert!(!is_valid_destination("double..dot.com"));
    }

    #[test]
    fn valid_interface_names() {
        assert!(is_valid_interface_name("Ethernet1"));
        assert!(is_valid_interface_name("Ethernet21/1"));
        assert!(is_valid_interface_name("Port-Channel114.998"));
        assert!(is_valid_interface_name("Management1"));
        assert!(is_valid_interface_name("1/1/c1/1")); // Nokia
        assert!(is_valid_interface_name("lag-1"));
    }

    #[test]
    fn rejects_interface_name_injection() {
        assert!(!is_valid_interface_name("Ethernet1 | bash"));
        assert!(!is_valid_interface_name("Ethernet1\nconfigure"));
        assert!(!is_valid_interface_name("Ethernet1; reload"));
        assert!(!is_valid_interface_name("$(reboot)"));
        assert!(!is_valid_interface_name("foo`reboot`"));
        assert!(!is_valid_interface_name("Ethernet\"1\"")); // Nokia quote break-out
        assert!(!is_valid_interface_name("*")); // wildcard is not a valid target
        assert!(!is_valid_interface_name(""));
    }

    #[test]
    fn known_interface_lookup() {
        let pmap = test_port_map();
        assert!(pmap.known_interface("Ethernet5/1"));
        assert!(pmap.known_interface("Ethernet50/1"));
        assert!(!pmap.known_interface("Ethernet99/1"));
        assert!(!pmap.known_interface("Ethernet5/1 | show run"));
    }

    #[test]
    fn vlan_filter_passes_through_interfaces() {
        let output = CommandOutput::InterfacesStatus(vec![
            interface_status("Ethernet1", "test", None),
        ]);
        let filtered = apply_vlan_filter(output, "998");
        match filtered {
            CommandOutput::InterfacesStatus(v) => assert_eq!(v.len(), 1),
            _ => panic!("wrong variant"),
        }
    }
}
