use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde::de::{self, DeserializeOwned, Deserializer};
use std::collections::HashMap;
use std::time::Instant;
use tracing::info;

/// Tracks the status of the NetBox cache for diagnostic display.
#[derive(Debug, Clone, Default, Serialize)]
pub struct NetboxStatus {
    /// Whether NetBox is configured as the participant source.
    pub configured: bool,
    /// Number of participants in the current cache.
    pub participant_count: usize,
    /// Number of peering ports in the current cache.
    pub peering_port_count: usize,
    /// Number of core ports in the current cache.
    pub core_port_count: usize,
    /// Total classified ports in the PortMap.
    pub port_map_size: usize,
    /// Seconds since the last successful fetch, or None if never fetched.
    #[serde(skip)]
    pub last_success: Option<Instant>,
    /// Error message from the last failed fetch, if any.
    pub last_error: Option<String>,
    /// Configured refresh interval in seconds (0 = disabled).
    pub refresh_interval_secs: u64,
    /// NetBox URL (for diagnostics).
    pub url: Option<String>,
}

impl NetboxStatus {
    /// Seconds since the last successful fetch.
    pub fn age_secs(&self) -> Option<u64> {
        self.last_success.map(|t| t.elapsed().as_secs())
    }
}

/// A participant entry fetched from NetBox, ready for `ParticipantMap::build_from_netbox()`.
#[derive(Debug, Clone, Serialize)]
pub struct NetboxParticipant {
    pub asn: u32,
    pub name: String,
    pub participant_type: Option<String>,
    /// IXP membership from the tenant's `ixp_participant` / `ixp_infrastructure`
    /// tag. `None` for tenants that only exist for other reasons (e.g. AS40271
    /// transit customers): they stay in the port map but are not IXP members, so
    /// the public exports (IX-F, participants table) leave them out.
    pub ixp_membership: Option<IxpMembership>,
    /// (device_name, interface_name) pairs — used by PortMap/ParticipantMap.
    #[serde(skip)]
    pub ports: Vec<(String, String)>,
    /// Enriched port details for REST API / IX-F export.
    pub enriched_ports: Vec<EnrichedPort>,
    /// IP addresses assigned to this participant.
    pub ip_addresses: Vec<ParticipantIp>,
}

impl NetboxParticipant {
    /// The peering ports this member's IPs are linked to (`participant_lag`),
    /// in first-seen order. Ownership doesn't matter: a hypervisor trunk
    /// carries SFMIX's and the route servers' IPs at once.
    pub fn ip_ports<'a>(&self, ixp: &'a NetboxIxpData) -> Vec<&'a EnrichedPort> {
        let mut ports: Vec<&EnrichedPort> = Vec::new();
        for id in self.ip_addresses.iter().filter_map(|ip| ip.participant_lag_id) {
            if let Some(port) = ixp.peering_ports.get(&id) {
                if !ports.iter().any(|p| p.interface_id == id) {
                    ports.push(port);
                }
            }
        }
        ports
    }

    /// This member's addresses linked (`participant_lag`) to `port`.
    pub fn ips_on<'a>(&'a self, port: &EnrichedPort) -> impl Iterator<Item = &'a ParticipantIp> {
        let id = port.interface_id;
        self.ip_addresses.iter().filter(move |ip| ip.participant_lag_id == Some(id))
    }
}

/// How a tenant belongs to the IXP, from its NetBox tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IxpMembership {
    /// Tagged `ixp_participant`.
    Participant,
    /// Tagged `ixp_infrastructure` (SFMIX itself, the route servers).
    Infrastructure,
}

/// Enriched peering port with speed and device info.
#[derive(Debug, Clone, Serialize)]
pub struct EnrichedPort {
    pub device: String,
    pub interface: String,
    /// NetBox device ID (used for IX-F switch_id).
    pub device_id: u64,
    /// Site code (NetBox slug) of the port's device, e.g. "sfo02".
    pub site: String,
    /// Interface ID in NetBox (used to match IP addresses via participant_lag).
    pub interface_id: u64,
    /// Speed in Mbps (converted from NetBox kbps), e.g. 10000 = 10G.
    pub speed: Option<u64>,
    /// Rate limit in bps from custom field, if set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rate_limit_bps: Option<u64>,
    pub enabled: bool,
    /// Physical LAG member interfaces (device, interface) for Port-Channel ports.
    pub member_interfaces: Vec<(String, String)>,
}

impl EnrichedPort {
    /// Port speed in bps: the rate limit when set, else the interface speed.
    pub fn effective_speed_bps(&self) -> Option<u64> {
        self.rate_limit_bps.or(self.speed.map(|mbps| mbps * 1_000_000))
    }
}

/// A participant's IP address from NetBox.
#[derive(Debug, Clone, Serialize)]
pub struct ParticipantIp {
    /// IP address without prefix length (e.g. "206.197.187.62").
    pub address: String,
    /// "IPv4" or "IPv6".
    pub family: String,
    /// MAC address from custom field, if set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac_address: Option<String>,
    pub status: String,
    /// The peering port interface ID this IP is linked to (via participant_lag).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub participant_lag_id: Option<u64>,
}

/// A peering switch for IX-F export.
#[derive(Debug, Clone, Serialize)]
pub struct IxpSwitch {
    pub id: u64,
    pub name: String,
    /// Site code (NetBox slug).
    pub site: String,
    pub colo: String,
    pub pdb_facility_id: Option<u64>,
    pub city: String,
    pub country: String,
    pub manufacturer: String,
    pub model: String,
}

/// A peering VLAN for IX-F export.
#[derive(Debug, Clone, Serialize)]
pub struct IxpVlan {
    pub id: u64,
    /// 802.1Q VLAN ID (dot1q tag), used to match learned MAC entries.
    pub vid: u32,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv4_prefix: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv4_mask_length: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv6_prefix: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv6_mask_length: Option<u32>,
}

/// An SFMIX peering site (NetBox Site with `sfmix_presence` = peering and a
/// `site_id`), served at `/api/v1/sites`.
///
/// Fields NetBox doesn't model yet (`metro` = site group, facility operator,
/// cross-connect portal) are `None` until filled in; see design doc 016.
#[derive(Debug, Clone, Serialize)]
pub struct IxpSite {
    /// Site code (NetBox slug), e.g. "nuq01".
    pub code: String,
    /// SFMIX numeric site ID (NetBox `site_id` custom field). Not the NetBox PK.
    pub site_id: u32,
    /// NetBox status: "active", "planned", ...
    pub status: String,
    /// Short display name (NetBox description), e.g. "1360 Kifer Road".
    pub name: String,
    /// Facility name (NetBox facility), e.g. "H5 Data Centers Silicon Valley".
    pub facility: String,
    /// First line of the NetBox physical address.
    pub street: String,
    /// City (NetBox region).
    pub city: String,
    /// Metro (NetBox site group), e.g. "Santa Clara/Sunnyvale".
    pub metro: Option<String>,
    /// Who participants order cross-connects from (always the facility owner).
    pub facility_operator: Option<String>,
    /// Where participants place cross-connect orders with the facility operator.
    pub mmr_portal_url: Option<String>,
    /// Buildings without SFMIX gear that reach this site with a standard
    /// cross-connect ordered from this site's facility operator (NetBox
    /// `cross_connect_from`, linking `sfmix_presence` = cross_connect sites).
    pub cross_connect_from: Vec<ReachSite>,
    pub peeringdb_facility: Option<u64>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
}

/// A building SFMIX is reachable from but has no gear in.
#[derive(Debug, Clone, Serialize)]
pub struct ReachSite {
    /// NetBox slug, e.g. "coresite-sv3".
    pub code: String,
    /// Short display name (NetBox description), e.g. "CoreSite SV3".
    pub name: String,
    pub facility: String,
    pub facility_operator: Option<String>,
    pub street: String,
    pub city: String,
    pub peeringdb_facility: Option<u64>,
}

/// NetBox `sfmix_presence` choice: SFMIX has peering gear here.
const PRESENCE_PEERING: &str = "peering";

/// IXP infrastructure data: sites, peering switches and peering VLANs.
#[derive(Debug, Clone, Default, Serialize)]
pub struct NetboxIxpData {
    pub switches: Vec<IxpSwitch>,
    pub vlans: Vec<IxpVlan>,
    /// Sites with a `site_id`, sorted by `site_id`.
    pub sites: Vec<IxpSite>,
    /// Every `peering_port` interface by NetBox interface id, owned or not.
    #[serde(skip)]
    pub peering_ports: HashMap<u64, EnrichedPort>,
}

impl NetboxIxpData {
    pub fn site(&self, code: &str) -> Option<&IxpSite> {
        self.sites.iter().find(|s| s.code == code)
    }
}

/// Result of a NetBox fetch: participants + core port list + IXP data.
pub struct NetboxFetchResult {
    pub participants: Vec<NetboxParticipant>,
    /// Core/infrastructure ports visible to everyone: (device_fqdn, interface_name)
    pub core_ports: Vec<(String, String)>,
    /// Admin-only ports visible only to IX Administrators: (device_fqdn, interface_name)
    pub admin_ports: Vec<(String, String)>,
    /// Encapsulated peering subinterfaces (a participant's dot1q subif on
    /// another network's port): (device_fqdn, interface_name). These own only
    /// the subif — never the parent or its physical members.
    pub encapsulated_ports: Vec<(String, String)>,
    /// IXP infrastructure data for IX-F export.
    pub ixp_data: NetboxIxpData,
}

/// POST one GraphQL query to NetBox and deserialize its `data`.
async fn graphql_query<T: DeserializeOwned>(
    client: &reqwest::Client,
    graphql_url: &str,
    token: &str,
    query: &str,
) -> Result<T> {
    let resp = client
        .post(graphql_url)
        .header("Authorization", format!("Token {}", token))
        .json(&serde_json::json!({ "query": query }))
        .send()
        .await
        .context("NetBox GraphQL request failed")?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        anyhow::bail!("NetBox GraphQL returned {status}: {body}");
    }

    let body: GraphQlResponse<T> = resp
        .json()
        .await
        .context("failed to parse NetBox GraphQL response")?;

    if let Some(errors) = body.errors {
        if !errors.is_empty() {
            let msgs: Vec<_> = errors.iter().map(|e| e.message.as_str()).collect();
            anyhow::bail!("NetBox GraphQL errors: {}", msgs.join("; "));
        }
    }

    body.data.context("NetBox GraphQL response has no data")
}

const SITES_QUERY: &str = r#"{
    site_list {
        id
        slug
        status
        description
        facility
        physical_address
        latitude
        longitude
        custom_fields
        region { name }
        group { name }
    }
}"#;

/// Fetch the SFMIX peering sites, sorted by `site_id`.
async fn fetch_sites(client: &reqwest::Client, graphql_url: &str, token: &str) -> Result<Vec<IxpSite>> {
    let data: SitesData = graphql_query(client, graphql_url, token, SITES_QUERY).await?;
    Ok(sites_from_entries(data.site_list))
}

fn first_line(address: &str) -> String {
    address.lines().next().unwrap_or_default().trim().to_string()
}

/// Peering sites (`sfmix_presence` = peering, with a `site_id`), each with the
/// sites it links in `cross_connect_from` resolved (an ID that isn't in
/// `site_list` is skipped).
fn sites_from_entries(entries: Vec<SiteEntry>) -> Vec<IxpSite> {
    let by_id: HashMap<u64, &SiteEntry> = entries.iter().map(|s| (s.id, s)).collect();
    let mut sites: Vec<IxpSite> = entries
        .iter()
        .filter(|s| s.custom_fields.sfmix_presence.as_deref() == Some(PRESENCE_PEERING))
        .filter_map(|s| {
            let site_id = s.custom_fields.site_id?;
            let cross_connect_from = s
                .custom_fields
                .cross_connect_from
                .iter()
                .filter_map(|id| by_id.get(id))
                .map(|r| ReachSite {
                    code: r.slug.clone(),
                    name: r.description.clone(),
                    facility: r.facility.clone().unwrap_or_default(),
                    facility_operator: non_empty(r.custom_fields.facility_operator.clone()),
                    street: first_line(&r.physical_address),
                    city: r.region.as_ref().map(|g| g.name.clone()).unwrap_or_default(),
                    peeringdb_facility: r.custom_fields.peeringdb_facility,
                })
                .collect();
            Some(IxpSite {
                code: s.slug.clone(),
                site_id,
                status: s.status.clone(),
                name: s.description.clone(),
                facility: s.facility.clone().unwrap_or_default(),
                street: first_line(&s.physical_address),
                city: s.region.as_ref().map(|r| r.name.clone()).unwrap_or_default(),
                metro: s.group.as_ref().map(|g| g.name.clone()),
                facility_operator: non_empty(s.custom_fields.facility_operator.clone()),
                mmr_portal_url: non_empty(s.custom_fields.mmr_portal_url.clone()),
                cross_connect_from,
                peeringdb_facility: s.custom_fields.peeringdb_facility,
                latitude: s.latitude.as_deref().and_then(|v| v.parse().ok()),
                longitude: s.longitude.as_deref().and_then(|v| v.parse().ok()),
            })
        })
        .collect();
    sites.sort_by_key(|s| s.site_id);
    sites
}

fn non_empty(v: Option<String>) -> Option<String> {
    v.filter(|s| !s.trim().is_empty())
}

const PORT_MAP_QUERY: &str = r#"{
    tenant_list {
        id
        name
        description
        custom_fields
        tags { slug }
    }
    peering_ports: interface_list(filters: { tags: { slug: { exact: "peering_port" } } }) {
        id
        name
        speed
        enabled
        device { id name site { slug } }
        custom_fields
        tags { slug }
        member_interfaces { id name device { id name } }
        parent { id name member_interfaces { id name device { id name } } }
    }
    core_ports: interface_list(filters: { tags: { slug: { exact: "core_port" } } }) {
        name
        device { name }
    }
    admin_ports: interface_list(filters: { tags: { slug: { exact: "admin_port" } } }) {
        name
        device { name }
    }
    transit_peers: interface_list(filters: { tags: { slug: { exact: "transit_peer" } } }) {
        id
        name
        speed
        enabled
        device { id name }
        custom_fields
    }
    ip_addresses: ip_address_list(filters: { tags: { slug: { in_list: ["ixp_participant", "ixp_infrastructure"] } } }) {
        address
        family { value label }
        status
        tenant { id }
        custom_fields
    }
    peering_switches: device_list(filters: { role: { slug: { exact: "peering_switch" } } }) {
        id
        name
        status
        site { slug }
        device_type { manufacturer { name } model }
    }
    peering_vlans: vlan_list(filters: { group: { slug: { exact: "exchange_fabric_vlans" } } }) {
        id
        vid
        name
        tags { slug }
    }
    prefix_list {
        prefix
        family { value }
        vlan { id }
    }
}"#;

/// One NetBox refresh: participant→port mapping, core/admin port lists, and
/// IXP infrastructure data (sites, switches, VLANs). Sites are a separate
/// GraphQL lookup run concurrently with the port-map query; both land in the
/// same result so every consumer sees one consistent snapshot.
pub async fn fetch_port_map(
    url: &str,
    token: &str,
    domain_suffix: Option<&str>,
) -> Result<NetboxFetchResult> {
    let graphql_url = format!("{}/graphql/", url.trim_end_matches('/'));
    let client = reqwest::Client::new();

    let (data, sites): (GraphQlData, Vec<IxpSite>) = tokio::try_join!(
        graphql_query(&client, &graphql_url, token, PORT_MAP_QUERY),
        fetch_sites(&client, &graphql_url, token),
    )?;

    // Build tenant_id → (asn, name, participant_type, ixp_membership) lookup
    let mut tenants_by_id: HashMap<String, (u32, String, Option<String>, Option<IxpMembership>)> = HashMap::new();
    for tenant in &data.tenant_list {
        if let Some(asn) = tenant.custom_fields.as_number {
            if asn > 0 {
                // Prefer description (e.g. "Example Networks") over name (e.g. "AS64496")
                let label = if tenant.description.is_empty() {
                    tenant.name.clone()
                } else {
                    tenant.description.clone()
                };
                tenants_by_id.insert(
                    tenant.id.clone(),
                    (asn, label, tenant.custom_fields.participant_type.clone(), tenant.ixp_membership()),
                );
            }
        }
    }

    // Group peering interfaces by ASN → (simple ports + enriched ports)
    let mut ports_by_asn: HashMap<u32, Vec<(String, String)>> = HashMap::new();
    let mut enriched_by_asn: HashMap<u32, Vec<EnrichedPort>> = HashMap::new();
    let mut encapsulated_ports: Vec<(String, String)> = Vec::new();

    // Process transit peer SAPs (participant custom field, no peering_port tag).
    // These go into ports_by_asn for PortMap classification but NOT enriched ports.
    for iface in &data.transit_peers {
        if let Some(tenant_id) = iface.custom_fields.participant {
            let tid = tenant_id.to_string();
            if let Some((asn, _, _, _)) = tenants_by_id.get(&tid) {
                let device_name = normalize_device_name(&iface.device.name, domain_suffix);
                ports_by_asn
                    .entry(*asn)
                    .or_default()
                    .push((device_name, iface.name.clone()));
            }
        }
    }

    // Every peering port by NetBox interface id, owned or not. Hypervisor
    // trunks carry several members' IPs (SFMIX, the route servers) and have no
    // single owner; members reach them through their IPs' participant_lag.
    let mut peering_ports: HashMap<u64, EnrichedPort> = HashMap::new();
    for iface in &data.peering_ports {
        let device_name = normalize_device_name(&iface.device.name, domain_suffix);

        // Resolve physical LAG members.
        // (1) own member_interfaces — for Port-Channels tagged directly as peering_port
        // (2) parent.member_interfaces — for subinterfaces (e.g. Port-Channel114.998)
        //     once discovery.py --sync-subinterface-parents has set the parent field
        // An encapsulated subif rides another network's port (e.g. a member
        // on a transit network's Po111.1426): the parent and its members are not the
        // participant's, so it owns the subif alone.
        let encapsulated = iface.has_tag("encapsulated_peering_port");
        let members: Vec<(String, String)> = if encapsulated {
            Vec::new()
        } else if !iface.member_interfaces.is_empty() {
            iface.member_interfaces.iter()
                .map(|m| (normalize_device_name(&m.device.name, domain_suffix), m.name.clone()))
                .collect()
        } else if let Some(ref parent) = iface.parent {
            parent.member_interfaces.iter()
                .map(|m| (normalize_device_name(&m.device.name, domain_suffix), m.name.clone()))
                .collect()
        } else {
            Vec::new()
        };

        let port = EnrichedPort {
            device: device_name.clone(),
            interface: iface.name.clone(),
            device_id: iface.device.id,
            site: iface.device.site.as_ref().map(|s| s.slug.clone()).unwrap_or_default(),
            interface_id: iface.id,
            speed: iface.speed.map(|s| s / 1000),
            rate_limit_bps: iface.custom_fields.rate_limit_bps,
            enabled: iface.enabled,
            member_interfaces: members,
        };

        let owner = iface
            .custom_fields
            .participant
            .and_then(|tid| tenants_by_id.get(&tid.to_string()));
        if let Some((asn, _, _, _)) = owner {
            if encapsulated {
                encapsulated_ports.push((device_name.clone(), iface.name.clone()));
            }
            let owned = ports_by_asn.entry(*asn).or_default();
            owned.push((device_name, iface.name.clone()));
            // Add each physical member to the port map so it is queryable
            owned.extend(port.member_interfaces.iter().cloned());
            enriched_by_asn.entry(*asn).or_default().push(port.clone());
        }
        peering_ports.insert(iface.id, port);
    }

    // Group IP addresses by tenant → ASN
    let mut ips_by_asn: HashMap<u32, Vec<ParticipantIp>> = HashMap::new();
    for ip in &data.ip_addresses {
        if let Some(ref tenant) = ip.tenant {
            if let Some((asn, _, _, _)) = tenants_by_id.get(&tenant.id) {
                // Strip prefix length from address (e.g. "206.197.187.62/32" → "206.197.187.62")
                let addr = ip.address.split('/').next().unwrap_or(&ip.address).to_string();
                let family = match ip.family.value {
                    4 => "IPv4".to_string(),
                    6 => "IPv6".to_string(),
                    v => format!("AF{v}"),
                };
                ips_by_asn.entry(*asn).or_default().push(ParticipantIp {
                    address: addr,
                    family,
                    mac_address: ip.custom_fields.participant_mac_address.clone(),
                    status: ip.status.clone(),
                    participant_lag_id: ip.custom_fields.participant_lag_id,
                });
            }
        }
    }

    // Assemble participants
    let mut participants: Vec<NetboxParticipant> = Vec::new();
    for (asn, name, ptype, membership) in tenants_by_id.values() {
        participants.push(NetboxParticipant {
            asn: *asn,
            name: name.clone(),
            participant_type: ptype.clone(),
            ixp_membership: *membership,
            ports: ports_by_asn.remove(asn).unwrap_or_default(),
            enriched_ports: enriched_by_asn.remove(asn).unwrap_or_default(),
            ip_addresses: ips_by_asn.remove(asn).unwrap_or_default(),
        });
    }

    // Collect core ports
    let core_ports: Vec<(String, String)> = data
        .core_ports
        .iter()
        .map(|e| (normalize_device_name(&e.device.name, domain_suffix), e.name.clone()))
        .collect();

    // Collect admin-only ports
    let admin_ports: Vec<(String, String)> = data
        .admin_ports
        .iter()
        .map(|e| (normalize_device_name(&e.device.name, domain_suffix), e.name.clone()))
        .collect();

    // Build IXP switch list
    // Status is filtered here, not in GraphQL: the enum filter syntax changed
    // incompatibly in NetBox 4.5 (`status: X` -> `status: { exact: X }`).
    let switches: Vec<IxpSwitch> = data.peering_switches.iter().filter(|d| d.status == "active").map(|d| {
        let site = sites.iter().find(|s| s.code == d.site.slug);
        if site.is_none() {
            tracing::warn!("peering switch {} is at site {} which has no site_id", d.name, d.site.slug);
        }
        IxpSwitch {
            id: d.id,
            name: d.name.clone(),
            site: d.site.slug.clone(),
            colo: site.map(|s| s.facility.clone()).unwrap_or_default(),
            pdb_facility_id: site.and_then(|s| s.peeringdb_facility),
            city: site.map(|s| s.city.clone()).unwrap_or_default(),
            country: "US".to_string(),
            manufacturer: d.device_type.manufacturer.name.clone(),
            model: d.device_type.model.clone(),
        }
    }).collect();

    // Build IXP VLAN list (only peering_lan tagged VLANs)
    let peering_vlan_ids: Vec<u64> = data.peering_vlans.iter()
        .filter(|v| v.is_peering_lan())
        .map(|v| v.id)
        .collect();

    let vlans: Vec<IxpVlan> = data.peering_vlans.iter()
        .filter(|v| peering_vlan_ids.contains(&v.id))
        .map(|v| {
            // Find prefixes for this VLAN
            let mut ipv4_prefix = None;
            let mut ipv4_mask = None;
            let mut ipv6_prefix = None;
            let mut ipv6_mask = None;
            for pfx in &data.prefix_list {
                if pfx.vlan.as_ref().map(|pv| pv.id) == Some(v.id) {
                    if let Some((network, mask_len)) = parse_prefix(&pfx.prefix) {
                        match pfx.family.value {
                            4 => { ipv4_prefix = Some(network); ipv4_mask = Some(mask_len); }
                            6 => { ipv6_prefix = Some(network); ipv6_mask = Some(mask_len); }
                            _ => {}
                        }
                    }
                }
            }
            IxpVlan {
                id: v.id,
                vid: v.vid,
                name: v.name.clone(),
                ipv4_prefix,
                ipv4_mask_length: ipv4_mask,
                ipv6_prefix,
                ipv6_mask_length: ipv6_mask,
            }
        })
        .collect();

    let ixp_data = NetboxIxpData { switches, vlans, sites, peering_ports };

    info!(
        "NetBox: {} participants ({} peering ports), {} core ports, {} admin ports, {} sites, {} switches, {} vlans, {} IPs",
        participants.len(),
        participants.iter().map(|p| p.ports.len()).sum::<usize>(),
        core_ports.len(),
        admin_ports.len(),
        ixp_data.sites.len(),
        ixp_data.switches.len(),
        ixp_data.vlans.len(),
        participants.iter().map(|p| p.ip_addresses.len()).sum::<usize>(),
    );
    Ok(NetboxFetchResult { participants, core_ports, admin_ports, encapsulated_ports, ixp_data })
}

/// Parse a CIDR prefix string into (network_address, mask_length).
fn parse_prefix(prefix: &str) -> Option<(String, u32)> {
    let mut parts = prefix.splitn(2, '/');
    let network = parts.next()?;
    let mask: u32 = parts.next()?.parse().ok()?;
    Some((network.to_string(), mask))
}

/// Normalize a NetBox device name to FQDN.
///
/// NetBox stores short names like `switch01.fmt01` or `cr1.sjc01.transit`.
/// If a `domain_suffix` is provided and the name doesn't already end with it,
/// append the suffix. Otherwise the name passes through unchanged.
fn normalize_device_name(name: &str, domain_suffix: Option<&str>) -> String {
    if let Some(suffix) = domain_suffix {
        if !name.ends_with(suffix) {
            return format!("{name}.{suffix}");
        }
    }
    name.to_string()
}

// ── GraphQL response types ──────────────────────────────────────────

#[derive(Deserialize)]
struct GraphQlResponse<T> {
    data: Option<T>,
    errors: Option<Vec<GraphQlError>>,
}

#[derive(Deserialize)]
struct SitesData {
    site_list: Vec<SiteEntry>,
}

#[derive(Deserialize)]
struct GraphQlError {
    message: String,
}

#[derive(Deserialize)]
struct GraphQlData {
    tenant_list: Vec<TenantEntry>,
    peering_ports: Vec<InterfaceEntry>,
    core_ports: Vec<CorePortEntry>,
    admin_ports: Vec<CorePortEntry>,
    transit_peers: Vec<InterfaceEntry>,
    ip_addresses: Vec<IpAddressEntry>,
    peering_switches: Vec<DeviceEntry>,
    peering_vlans: Vec<VlanEntry>,
    prefix_list: Vec<PrefixEntry>,
}

#[derive(Deserialize)]
struct CorePortEntry {
    name: String,
    device: CorePortDevice,
}

#[derive(Deserialize)]
struct CorePortDevice {
    name: String,
}

#[derive(Deserialize)]
struct TenantEntry {
    id: String,
    name: String,
    #[serde(default)]
    description: String,
    custom_fields: TenantCustomFields,
    #[serde(default)]
    tags: Vec<TagEntry>,
}

impl TenantEntry {
    fn ixp_membership(&self) -> Option<IxpMembership> {
        if self.tags.iter().any(|t| t.slug == "ixp_participant") {
            Some(IxpMembership::Participant)
        } else if self.tags.iter().any(|t| t.slug == "ixp_infrastructure") {
            Some(IxpMembership::Infrastructure)
        } else {
            None
        }
    }
}

#[derive(Deserialize)]
struct TenantCustomFields {
    as_number: Option<u32>,
    #[serde(default, deserialize_with = "deserialize_choice_value")]
    participant_type: Option<String>,
}

#[derive(Deserialize)]
struct MemberInterfaceEntry {
    #[allow(dead_code)]
    #[serde(deserialize_with = "deserialize_string_id")]
    id: u64,
    name: String,
    device: InterfaceDevice,
}

#[derive(Deserialize)]
struct ParentInterfaceEntry {
    #[allow(dead_code)]
    #[serde(deserialize_with = "deserialize_string_id")]
    id: u64,
    #[allow(dead_code)]
    name: String,
    #[serde(default)]
    member_interfaces: Vec<MemberInterfaceEntry>,
}

#[derive(Deserialize)]
struct InterfaceEntry {
    #[serde(deserialize_with = "deserialize_string_id")]
    id: u64,
    name: String,
    speed: Option<u64>,
    enabled: bool,
    device: InterfaceDevice,
    custom_fields: InterfaceCustomFields,
    #[serde(default)]
    member_interfaces: Vec<MemberInterfaceEntry>,
    #[serde(default)]
    parent: Option<ParentInterfaceEntry>,
    #[serde(default)]
    tags: Vec<TagEntry>,
}

impl InterfaceEntry {
    fn has_tag(&self, slug: &str) -> bool {
        self.tags.iter().any(|t| t.slug == slug)
    }
}

#[derive(Deserialize)]
struct InterfaceDevice {
    #[serde(deserialize_with = "deserialize_string_id")]
    id: u64,
    name: String,
    /// Only selected for peering ports.
    #[serde(default)]
    site: Option<SiteRef>,
}

#[derive(Deserialize)]
struct SiteRef {
    slug: String,
}

#[derive(Deserialize)]
struct InterfaceCustomFields {
    /// Tenant ID of the participant that owns this port (plain integer or null).
    #[serde(default, deserialize_with = "deserialize_optional_u64")]
    participant: Option<u64>,
    /// Rate limit in bps, if configured.
    #[serde(default, deserialize_with = "deserialize_optional_u64")]
    rate_limit_bps: Option<u64>,
}

// ── IP address types ────────────────────────────────────────────────

#[derive(Deserialize)]
struct FamilyType {
    value: u8,
    #[allow(dead_code)]
    label: Option<String>,
}

#[derive(Deserialize)]
struct IpAddressEntry {
    address: String,
    family: FamilyType,
    status: String,
    tenant: Option<IpTenantRef>,
    custom_fields: IpCustomFields,
}

#[derive(Deserialize)]
struct IpTenantRef {
    id: String,
}

#[derive(Deserialize)]
struct IpCustomFields {
    participant_mac_address: Option<String>,
    /// The interface ID this IP is linked to (via participant_lag custom field).
    /// May be a nested object with an "id" field, or a plain integer, or null.
    #[serde(default, deserialize_with = "deserialize_nested_id", alias = "participant_lag")]
    participant_lag_id: Option<u64>,
}

// ── Device / site / VLAN / prefix types ─────────────────────────────

#[derive(Deserialize)]
struct DeviceEntry {
    #[serde(deserialize_with = "deserialize_string_id")]
    id: u64,
    name: String,
    status: String,
    site: SiteRef,
    device_type: DeviceTypeEntry,
}

#[derive(Deserialize)]
struct SiteEntry {
    #[serde(deserialize_with = "deserialize_string_id")]
    id: u64,
    slug: String,
    status: String,
    #[serde(default)]
    description: String,
    facility: Option<String>,
    #[serde(default)]
    physical_address: String,
    /// NetBox GraphQL returns decimals as strings ("37.372036").
    latitude: Option<String>,
    longitude: Option<String>,
    custom_fields: SiteCustomFields,
    region: Option<NamedRef>,
    group: Option<NamedRef>,
}

#[derive(Deserialize)]
struct SiteCustomFields {
    #[serde(default, deserialize_with = "deserialize_optional_u64")]
    peeringdb_facility: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_optional_u32")]
    site_id: Option<u32>,
    #[serde(default)]
    facility_operator: Option<String>,
    #[serde(default)]
    mmr_portal_url: Option<String>,
    #[serde(default, deserialize_with = "deserialize_choice_value")]
    sfmix_presence: Option<String>,
    /// Multi-object custom field: NetBox Site PKs.
    #[serde(default, deserialize_with = "deserialize_id_list")]
    cross_connect_from: Vec<u64>,
}

#[derive(Deserialize)]
struct NamedRef {
    name: String,
}

#[derive(Deserialize)]
struct DeviceTypeEntry {
    manufacturer: ManufacturerEntry,
    model: String,
}

#[derive(Deserialize)]
struct ManufacturerEntry {
    name: String,
}

#[derive(Deserialize)]
struct VlanEntry {
    #[serde(deserialize_with = "deserialize_string_id")]
    id: u64,
    vid: u32,
    name: String,
    tags: Vec<TagEntry>,
}

impl VlanEntry {
    /// True if this VLAN carries the NetBox `peering_lan` tag (the IXP
    /// peering LAN, as opposed to other exchange-fabric service VLANs).
    fn is_peering_lan(&self) -> bool {
        self.tags.iter().any(|t| t.slug == "peering_lan")
    }
}

#[derive(Deserialize)]
struct TagEntry {
    slug: String,
}

#[derive(Deserialize)]
struct PrefixEntry {
    prefix: String,
    family: FamilyType,
    vlan: Option<PrefixVlanRef>,
}

#[derive(Deserialize)]
struct PrefixVlanRef {
    #[serde(deserialize_with = "deserialize_string_id")]
    id: u64,
}

// ── Custom deserializers ────────────────────────────────────────────

/// A JSON number or string-encoded number as u64; `None` for any other JSON
/// type. `invalid` is the error for a number that is not a u64.
fn json_u64<E: de::Error>(v: &serde_json::Value, invalid: &str) -> Option<Result<u64, E>> {
    use serde_json::Value;
    match v {
        Value::Number(n) => Some(n.as_u64().ok_or_else(|| E::custom(invalid))),
        Value::String(s) => Some(s.parse::<u64>().map_err(E::custom)),
        _ => None,
    }
}

/// Deserialize a NetBox GraphQL ID field (always a string like "123") into u64.
fn deserialize_string_id<'de, D>(deserializer: D) -> std::result::Result<u64, D::Error>
where
    D: Deserializer<'de>,
{
    let v = serde_json::Value::deserialize(deserializer)?;
    json_u64(&v, "invalid number").unwrap_or_else(|| Err(de::Error::custom("expected string or number for ID")))
}

/// Deserialize a JSON value that may be a number, string-encoded number, or null.
fn deserialize_optional_u64<'de, D>(deserializer: D) -> std::result::Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    match Option::<serde_json::Value>::deserialize(deserializer)? {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(v) => json_u64(&v, "invalid number")
            .map(|r| r.map(Some))
            .unwrap_or_else(|| Err(de::Error::custom("expected number or null"))),
    }
}

/// Like `deserialize_optional_u64`, narrowed to u32.
fn deserialize_optional_u32<'de, D>(deserializer: D) -> std::result::Result<Option<u32>, D::Error>
where
    D: Deserializer<'de>,
{
    match deserialize_optional_u64(deserializer)? {
        None => Ok(None),
        Some(v) => u32::try_from(v).map(Some).map_err(de::Error::custom),
    }
}

/// Deserialize a select custom field: a plain string (NetBox < 4.7) or a
/// `{"value": ..., "label": ...}` object (NetBox >= 4.7).
fn deserialize_choice_value<'de, D>(deserializer: D) -> std::result::Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    use serde_json::Value;
    let v = Option::<Value>::deserialize(deserializer)?;
    match v {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(Value::Object(map)) => match map.get("value") {
            Some(Value::String(s)) => Ok(Some(s.clone())),
            Some(Value::Null) | None => Ok(None),
            _ => Err(de::Error::custom("expected string choice value")),
        },
        _ => Err(de::Error::custom("expected string, choice object, or null")),
    }
}

/// Deserialize a multi-object custom field: null, or a list whose items are
/// plain integers, string-encoded integers, or nested objects `{"id": 123}`.
fn deserialize_id_list<'de, D>(deserializer: D) -> std::result::Result<Vec<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    use serde_json::Value;
    let items = Option::<Vec<Value>>::deserialize(deserializer)?.unwrap_or_default();
    items
        .iter()
        .map(|v| {
            let id = match v {
                Value::Object(map) => map.get("id").unwrap_or(&Value::Null),
                _ => v,
            };
            json_u64(id, "invalid id")
                .unwrap_or_else(|| Err(de::Error::custom("expected id, string id, or {\"id\": ...}")))
        })
        .collect()
}

/// Deserialize a NetBox custom field that may be a nested object `{"id": 123}`,
/// a plain integer, or null. A nested id that is not a number reads as unset.
fn deserialize_nested_id<'de, D>(deserializer: D) -> std::result::Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    use serde_json::Value;
    match Option::<Value>::deserialize(deserializer)? {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(map)) => match map.get("id") {
            Some(id @ Value::Number(_)) => json_u64(id, "invalid nested id").transpose(),
            _ => Ok(None),
        },
        Some(v) => json_u64(&v, "invalid number")
            .map(|r| r.map(Some))
            .unwrap_or_else(|| Err(de::Error::custom("expected object with id, number, or null"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every numeric-ID deserializer against the JSON shapes NetBox may send.
    /// `Err` holds the error message.
    #[test]
    fn numeric_id_deserializers() {
        use serde_json::{json, Value};
        fn run<T>(f: fn(Value) -> Result<T, serde_json::Error>, v: Value) -> Result<T, String> {
            f(v).map_err(|e| e.to_string())
        }
        const BAD_DIGIT: &str = "invalid digit found in string";

        let id = |v| run(deserialize_string_id, v);
        assert_eq!(id(json!("123")), Ok(123));
        assert_eq!(id(json!(123)), Ok(123));
        assert_eq!(id(json!("x")), Err(BAD_DIGIT.into()));
        assert_eq!(id(json!(-1)), Err("invalid number".into()));
        assert_eq!(id(json!(1.5)), Err("invalid number".into()));
        assert_eq!(id(json!(null)), Err("expected string or number for ID".into()));
        assert_eq!(id(json!({"id": 1})), Err("expected string or number for ID".into()));

        let opt = |v| run(deserialize_optional_u64, v);
        assert_eq!(opt(json!(null)), Ok(None));
        assert_eq!(opt(json!(7)), Ok(Some(7)));
        assert_eq!(opt(json!("7")), Ok(Some(7)));
        assert_eq!(opt(json!("")), Err("cannot parse integer from empty string".into()));
        assert_eq!(opt(json!(-7)), Err("invalid number".into()));
        assert_eq!(opt(json!({"id": 7})), Err("expected number or null".into()));
        assert_eq!(opt(json!(true)), Err("expected number or null".into()));

        let opt32 = |v| run(deserialize_optional_u32, v);
        assert_eq!(opt32(json!(null)), Ok(None));
        assert_eq!(opt32(json!("4294967295")), Ok(Some(u32::MAX)));
        assert_eq!(opt32(json!(4294967296u64)), Err("out of range integral type conversion attempted".into()));
        assert_eq!(opt32(json!([1])), Err("expected number or null".into()));

        let list = |v| run(deserialize_id_list, v);
        assert_eq!(list(json!(null)), Ok(vec![]));
        assert_eq!(list(json!([])), Ok(vec![]));
        assert_eq!(list(json!([3, "4", {"id": 5}, {"id": "6"}])), Ok(vec![3, 4, 5, 6]));
        assert_eq!(list(json!([{"name": "x"}])), Err(r#"expected id, string id, or {"id": ...}"#.into()));
        assert_eq!(list(json!([null])), Err(r#"expected id, string id, or {"id": ...}"#.into()));
        assert_eq!(list(json!([{"id": -1}])), Err("invalid id".into()));
        assert_eq!(list(json!(["x"])), Err(BAD_DIGIT.into()));

        let nested = |v| run(deserialize_nested_id, v);
        assert_eq!(nested(json!(null)), Ok(None));
        assert_eq!(nested(json!(9)), Ok(Some(9)));
        assert_eq!(nested(json!("9")), Ok(Some(9)));
        assert_eq!(nested(json!({"id": 9})), Ok(Some(9)));
        // A string or missing nested id reads as unset, not an error.
        assert_eq!(nested(json!({"id": "9"})), Ok(None));
        assert_eq!(nested(json!({})), Ok(None));
        assert_eq!(nested(json!({"id": -9})), Err("invalid nested id".into()));
        assert_eq!(nested(json!(-9)), Err("invalid number".into()));
        assert_eq!(nested(json!("x")), Err(BAD_DIGIT.into()));
        assert_eq!(nested(json!([9])), Err("expected object with id, number, or null".into()));
    }

    #[test]
    fn participant_type_accepts_string_and_choice_object() {
        let old: TenantCustomFields =
            serde_json::from_str(r#"{"as_number": 42, "participant_type": "Member"}"#).unwrap();
        let new: TenantCustomFields = serde_json::from_str(
            r#"{"as_number": 42, "participant_type": {"value": "Member", "label": "Member"}}"#,
        )
        .unwrap();
        let unset: TenantCustomFields = serde_json::from_str(r#"{"as_number": 42}"#).unwrap();
        assert_eq!(old.participant_type.as_deref(), Some("Member"));
        assert_eq!(new.participant_type.as_deref(), Some("Member"));
        assert_eq!(unset.participant_type, None);
    }

    #[test]
    fn sites_parsed_filtered_and_sorted() {
        // Mirrors the SITES_QUERY selection (synthetic data).
        let json = r#"{"site_list": [
            {"id": "2", "slug": "tst02", "status": "planned", "description": "2 Example Way",
             "facility": "Example DC Two", "physical_address": "2 Example Way\r\nExampleville, CA 90000",
             "latitude": "37.500000", "longitude": "-122.100000",
             "custom_fields": {"site_id": 2, "peeringdb_facility": 64512, "mmr_portal_url": "",
                               "sfmix_presence": {"value": "peering", "label": "Peering"}},
             "region": {"name": "Exampleville"}, "group": {"name": "Example Metro"}},
            {"id": "1", "slug": "tst01", "status": "active", "description": "1 Example Way",
             "facility": "Example DC One", "physical_address": "1 Example Way\r\nExampleville, CA 90000",
             "latitude": null, "longitude": null,
             "custom_fields": {"site_id": 1, "facility_operator": "Example Co", "sfmix_presence": "peering",
                               "cross_connect_from": [3, {"id": "4"}, 99]},
             "region": null, "group": null},
            {"id": "3", "slug": "example-ex3", "status": "active", "description": "Example EX3",
             "facility": "Example Co - EX3", "physical_address": "3 Example Way\r\nExampleville, CA 90000",
             "latitude": null, "longitude": null,
             "custom_fields": {"facility_operator": "Example Co", "peeringdb_facility": 64513,
                               "sfmix_presence": "cross_connect", "cross_connect_from": null},
             "region": {"name": "Exampleville"}, "group": null},
            {"id": "4", "slug": "other-ex4", "status": "active", "description": "Other EX4",
             "facility": null, "physical_address": "", "latitude": null, "longitude": null,
             "custom_fields": {"sfmix_presence": "cross_connect"}, "region": null, "group": null},
            {"id": "5", "slug": "unassigned", "status": "planned", "description": "", "facility": null,
             "physical_address": "", "latitude": null, "longitude": null,
             "custom_fields": {"site_id": null}, "region": null, "group": null},
            {"id": "6", "slug": "tst09", "status": "active", "description": "", "facility": null,
             "physical_address": "", "latitude": null, "longitude": null,
             "custom_fields": {"site_id": 9}, "region": null, "group": null}
        ]}"#;
        let data: SitesData = serde_json::from_str(json).unwrap();
        let sites = sites_from_entries(data.site_list);
        let codes: Vec<&str> = sites.iter().map(|s| s.code.as_str()).collect();
        assert_eq!(codes, vec!["tst01", "tst02"], "only peering sites, by site_id");
        assert_eq!(sites[0].street, "1 Example Way");
        assert_eq!(sites[0].facility_operator.as_deref(), Some("Example Co"));
        assert_eq!(sites[0].latitude, None);
        assert_eq!(sites[1].metro.as_deref(), Some("Example Metro"));
        assert_eq!(sites[1].city, "Exampleville");
        assert_eq!(sites[1].latitude, Some(37.5));
        assert_eq!(sites[1].peeringdb_facility, Some(64512));
        assert_eq!(sites[1].mmr_portal_url, None, "blank custom field reads as unset");
        let reach: Vec<&str> = sites[0].cross_connect_from.iter().map(|r| r.code.as_str()).collect();
        assert_eq!(reach, vec!["example-ex3", "other-ex4"], "links resolved in order, unknown id skipped");
        let ex3 = &sites[0].cross_connect_from[0];
        assert_eq!(ex3.name, "Example EX3");
        assert_eq!(ex3.street, "3 Example Way");
        assert_eq!(ex3.city, "Exampleville");
        assert_eq!(ex3.peeringdb_facility, Some(64513));
        assert!(sites[1].cross_connect_from.is_empty());
    }

    #[test]
    fn tenant_ixp_membership_from_tags() {
        let t: TenantEntry = serde_json::from_str(
            r#"{"id": "1", "name": "AS64512", "custom_fields": {"as_number": 64512},
                "tags": [{"slug": "ixp_participant"}]}"#,
        )
        .unwrap();
        assert_eq!(t.ixp_membership(), Some(IxpMembership::Participant));
        let t: TenantEntry = serde_json::from_str(
            r#"{"id": "2", "name": "AS64513", "custom_fields": {"as_number": 64513}, "tags": []}"#,
        )
        .unwrap();
        assert_eq!(t.ixp_membership(), None);
    }

    #[test]
    fn peering_lan_vids_parsed_and_filtered() {
        // Mirrors the `peering_vlans` GraphQL selection: dot1q `vid` is a
        // number, and only `peering_lan`-tagged VLANs are the peering LAN.
        let json = r#"[
            {"id": "10", "vid": 998, "name": "Peering LAN", "tags": [{"slug": "peering_lan"}]},
            {"id": "11", "vid": 100, "name": "Service VLAN", "tags": [{"slug": "management"}]},
            {"id": "12", "vid": 200, "name": "Untagged", "tags": []}
        ]"#;
        let vlans: Vec<VlanEntry> = serde_json::from_str(json).unwrap();

        let peering_vids: Vec<u32> = vlans
            .iter()
            .filter(|v| v.is_peering_lan())
            .map(|v| v.vid)
            .collect();

        assert_eq!(peering_vids, vec![998]);
    }
}
