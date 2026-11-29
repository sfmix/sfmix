use std::sync::Arc;

use anyhow::Result;
use serde::Deserialize;
use serde_json::Value;

use crate::command::{Command, Resource, Verb};
use crate::config::DeviceConfig;
use crate::structured::*;

use super::ssh::{nokia_shell_exec, ssh_exec, ConnectionPool, NokiaShellPool};

/// Nokia SR-OS MD-CLI device driver.
///
/// Connects to SR-OS devices via SSH and uses `info json /state <path>` to get
/// structured JSON output, which is parsed into platform-independent types.
///
/// SR-OS refuses a second SSH channel on an existing connection, so two pooling
/// strategies are wired here:
/// - `shell_pool` (preferred, `nokia_persistent_shell = true`): one long-lived
///   MD-CLI shell channel per device, reused for every command — this is what
///   cuts the per-command connect/auth log churn.
/// - `pool` (fallback / streaming): single-use raw connections. Always used for
///   streaming ping/traceroute, and for collect commands when the shell pool is
///   disabled.
pub struct NokiaSrosDriver {
    config: DeviceConfig,
    pool: Arc<ConnectionPool>,
    shell_pool: Option<Arc<NokiaShellPool>>,
}

impl NokiaSrosDriver {
    pub(crate) fn new(
        config: DeviceConfig,
        pool: Arc<ConnectionPool>,
        shell_pool: Option<Arc<NokiaShellPool>>,
    ) -> Self {
        Self { config, pool, shell_pool }
    }

    /// Run an SR-OS CLI command, preferring the persistent shell pool when
    /// enabled and falling back to a single-use connection otherwise.
    async fn exec_cli(&self, cli: &str) -> Result<String> {
        match &self.shell_pool {
            Some(sp) => nokia_shell_exec(sp, &self.config, cli).await,
            None => ssh_exec(&self.pool, &self.config, cli).await,
        }
    }

    /// Execute `info json /state <path>` and parse the JSON response.
    /// The `| no-more` pipe disables pagination.
    #[allow(dead_code)]
    async fn exec_json<T: for<'de> Deserialize<'de>>(&self, state_path: &str) -> Result<T> {
        let cli_command = format!("info json /state {state_path} | no-more");
        let raw = self.exec_cli(&cli_command).await?;
        let clean = extract_sros_json(&raw);
        serde_json::from_str(&clean)
            .map_err(|e| anyhow::anyhow!("failed to parse SR-OS JSON for '/state {state_path}': {e}"))
    }

    /// Execute `info json /state <path>` and return raw Value for
    /// commands where the schema varies or is deeply nested.
    /// Note: Uses PTY mode for Nokia SR-OS compatibility.
    /// The `| no-more` pipe disables pagination.
    async fn exec_json_value(&self, state_path: &str) -> Result<Value> {
        let cli_command = format!("info json /state {state_path} | no-more");
        let raw = self.exec_cli(&cli_command).await?;
        let clean = extract_sros_json(&raw);
        serde_json::from_str(&clean)
            .map_err(|e| anyhow::anyhow!("failed to parse SR-OS JSON for '/state {state_path}': {e}"))
    }

    async fn fetch_optics(&self, target: Option<&str>) -> Result<Vec<InterfaceOptics>> {
        // Use the transceiver subtree: connector ports (1/1/c1) have DOM data,
        // lane ports (1/1/c1/1) returned by bare `port *` have no transceiver info.
        let path = match target {
            Some(t) => format!("port {t} transceiver"),
            None => "port * transceiver".to_string(),
        };
        let val = self.exec_json_value(&path).await?;

        Ok(parse_optics(&val))
    }

    /// Fetch transceiver hardware inventory (model/serial number).
    ///
    /// Uses `info json /state port * transceiver` which returns connector-level
    /// ports (1/1/c1) with transceiver data. `port *` alone returns lane-level
    /// ports (1/1/c1/1) which have no transceiver subtree.
    async fn fetch_optics_inventory(&self) -> Result<Vec<OpticsInventoryEntry>> {
        let val = self.exec_json_value("port * transceiver").await?;
        Ok(parse_optics_inventory(&val))
    }
}

fn parse_interfaces_status(val: &Value) -> Vec<InterfaceStatus> {
    let mut result = Vec::new();

    // SR-OS JSON from "info json /state router interface *" has structure:
    // { "nokia-state:interface": [ { "interface-name": "...", ... }, ... ] }
    // Note: JSON pointer can't handle colons, so use direct key access
    let interface_list = if let Some(arr) = val.get("nokia-state:interface").and_then(|v| v.as_array()) {
        arr.clone()
    } else if let Some(arr) = val.get("interface").and_then(|v| v.as_array()) {
        arr.clone()
    } else {
        // Try top-level array
        val.as_array().cloned().unwrap_or_default()
    };

    for interface_entry in &interface_list {
        let name = json_str(interface_entry, "interface-name");
        let oper_state = json_str(interface_entry, "oper-state");
        let protocol = json_str(interface_entry, "protocol");
        let mtu = interface_entry.get("oper-ip-mtu")
            .and_then(|v| v.as_u64())
            .map(|m| m.to_string())
            .unwrap_or_default();

        result.push(InterfaceStatus {
            name,
            description: String::new(), // description is config-only in SR-OS
            link_status: oper_state,
            protocol_status: protocol,
            speed: mtu, // Using MTU as "speed" field for router interfaces
            interface_type: String::from("router-interface"),
            vlan: String::new(),
            auto_negotiate: false,
            member_interfaces: vec![],
            port_channel: None,
        });
    }
    result.sort_by(|a, b| a.name.cmp(&b.name));
    result
}

/// Parse physical port status from `info json /state port *` output.
fn parse_ports_status(val: &Value) -> Vec<InterfaceStatus> {
    let port_list = if let Some(arr) = val.get("nokia-state:port").and_then(|v| v.as_array()) {
        arr.clone()
    } else if let Some(arr) = val.pointer("/port").and_then(|v| v.as_array()) {
        arr.clone()
    } else if let Some(obj) = val.pointer("/port").and_then(|v| v.as_object()) {
        vec![Value::Object(obj.clone())]
    } else {
        Vec::new()
    };

    let mut result = Vec::new();
    for port in &port_list {
        let name = json_str(port, "port-id");
        if name.is_empty() {
            continue;
        }
        let description = json_str(port, "description");
        let link_status = json_str(port, "oper-state");
        let protocol_status = json_str(port, "admin-state");
        let speed = port.pointer("/ethernet/oper-speed")
            .and_then(|v| v.as_str().map(str::to_string).or_else(|| v.as_u64().map(|n| n.to_string())))
            .unwrap_or_default();
        let port_channel = port.get("lag-id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        result.push(InterfaceStatus {
            name,
            description,
            link_status,
            protocol_status,
            speed,
            interface_type: "physical-port".to_string(),
            vlan: String::new(),
            auto_negotiate: false,
            member_interfaces: vec![],
            port_channel,
        });
    }
    result.sort_by(|a, b| a.name.cmp(&b.name));
    result
}

/// Parse VPRN service interface status from `info json /state service vprn * interface *`.
fn parse_vprn_interfaces_status(val: &Value) -> Vec<InterfaceStatus> {
    let vprn_list = if let Some(arr) = val.get("nokia-state:vprn").and_then(|v| v.as_array()) {
        arr.clone()
    } else if let Some(arr) = val.pointer("/vprn").and_then(|v| v.as_array()) {
        arr.clone()
    } else {
        Vec::new()
    };

    let mut result = Vec::new();
    for vprn in &vprn_list {
        let service_name = json_str(vprn, "service-name");
        let interface_type = if service_name.is_empty() {
            "vprn-interface".to_string()
        } else {
            format!("vprn:{service_name}")
        };

        let interface_list = vprn.get("interface")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();

        for iface in &interface_list {
            let name = json_str(iface, "interface-name");
            if name.is_empty() {
                continue;
            }
            let mtu = iface.get("oper-ip-mtu")
                .and_then(|v| v.as_u64())
                .map(|m| m.to_string())
                .unwrap_or_default();
            result.push(InterfaceStatus {
                name,
                description: String::new(),
                link_status: json_str(iface, "oper-state"),
                protocol_status: json_str(iface, "protocol"),
                speed: mtu,
                interface_type: interface_type.clone(),
                vlan: String::new(),
                auto_negotiate: false,
                member_interfaces: vec![],
                port_channel: None,
            });
        }
    }
    result.sort_by(|a, b| a.name.cmp(&b.name));
    result
}

fn parse_interface_detail(val: &Value) -> Result<InterfaceDetail> {
    let port = val.pointer("/port")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .or(val.pointer("/port").filter(|v| v.is_object()))
        .ok_or_else(|| anyhow::anyhow!("no port in response"))?;

    let counters = port.pointer("/statistics/ethernet")
        .or(port.pointer("/statistics"));

    Ok(InterfaceDetail {
        name: json_str(port, "port-id"),
        description: json_str(port, "description"),
        link_status: json_str(port, "oper-state"),
        protocol_status: json_str(port, "admin-state"),
        hardware_type: port.pointer("/ethernet/oper-speed")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        mac_address: json_str(port, "hardware-mac-address"),
        mtu: port.get("oper-mtu")
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u32,
        speed: json_str(port, "oper-speed"),
        bandwidth: json_str(port, "oper-speed"),
        counters: InterfaceCounters {
            in_octets: json_u64(counters, "in-octets"),
            in_unicast_packets: json_u64(counters, "in-unicast-packets"),
            in_multicast_packets: json_u64(counters, "in-multicast-packets"),
            in_broadcast_packets: json_u64(counters, "in-broadcast-packets"),
            in_discards: json_u64(counters, "in-discards"),
            in_errors: json_u64(counters, "in-errors"),
            out_octets: json_u64(counters, "out-octets"),
            out_unicast_packets: json_u64(counters, "out-unicast-packets"),
            out_multicast_packets: json_u64(counters, "out-multicast-packets"),
            out_broadcast_packets: json_u64(counters, "out-broadcast-packets"),
            out_discards: json_u64(counters, "out-discards"),
            out_errors: json_u64(counters, "out-errors"),
        },
        member_interfaces: vec![],
    })
}

// Staged for Nokia MAC address-table support (not yet dispatched to).
#[allow(dead_code)]
fn parse_mac_table(val: &Value) -> Vec<MacEntry> {
    let entries = val.pointer("/fdb/mac")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();

    let mut result: Vec<MacEntry> = entries.iter().map(|e| MacEntry {
        vlan: json_str(e, "service-id"),
        mac_address: json_str(e, "address"),
        entry_type: json_str(e, "type"),
        interface: json_str(e, "sap"),
        ..Default::default()
    }).collect();
    result.sort_by(|a, b| a.mac_address.cmp(&b.mac_address));
    result
}

fn parse_lldp_neighbors(val: &Value) -> Vec<LldpNeighbor> {
    let neighbors = val.pointer("/system/lldp/remote-system")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();

    let mut result: Vec<LldpNeighbor> = neighbors.iter().map(|n| LldpNeighbor {
        local_interface: json_str(n, "local-port"),
        neighbor_device: json_str(n, "system-name"),
        neighbor_port: json_str(n, "remote-port-description"),
        ttl: n.get("remaining-life-time")
            .and_then(|v| v.as_u64())
            .map(|t| t.to_string())
            .unwrap_or_default(),
    }).collect();
    result.sort_by(|a, b| a.local_interface.cmp(&b.local_interface));
    result
}

/// Parse ARP or IPv6 neighbor entries from VPRN neighbor-discovery JSON.
///
/// `ipv6`: if true, parse `ipv6.neighbor-discovery.neighbor[]`; otherwise
///         parse `ipv4.neighbor-discovery.neighbor[]`.
fn parse_vprn_arp(val: &Value, ipv6: bool) -> Vec<ArpEntry> {
    let vprn_list = if let Some(arr) = val.get("nokia-state:vprn").and_then(|v| v.as_array()) {
        arr.clone()
    } else if let Some(arr) = val.pointer("/vprn").and_then(|v| v.as_array()) {
        arr.clone()
    } else {
        Vec::new()
    };

    let mut result = Vec::new();
    for vprn in &vprn_list {
        let service_name = json_str(vprn, "service-name");
        let interface_list = vprn.get("interface")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();

        for iface in &interface_list {
            let interface_name = json_str(iface, "interface-name");
            if interface_name.is_empty() {
                continue;
            }

            let neighbor_arr = if ipv6 {
                iface.pointer("/ipv6/neighbor-discovery/neighbor")
            } else {
                iface.pointer("/ipv4/neighbor-discovery/neighbor")
            };

            let neighbors = neighbor_arr
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();

            for neighbor in &neighbors {
                let ip_address = if ipv6 {
                    json_str(neighbor, "ipv6-address")
                } else {
                    json_str(neighbor, "ipv4-address")
                };
                if ip_address.is_empty() {
                    continue;
                }
                let mac_address = json_str(neighbor, "mac-address");
                let entry_type = json_str(neighbor, "type");
                let age_secs = neighbor.get("timer")
                    .and_then(|v| v.as_u64());

                result.push(ArpEntry {
                    ip_address,
                    mac_address,
                    interface: interface_name.clone(),
                    vrf: if service_name.is_empty() { None } else { Some(service_name.clone()) },
                    entry_type,
                    age_secs,
                });
            }
        }
    }
    result.sort_by(|a, b| a.ip_address.cmp(&b.ip_address));
    result
}

/// Per-port DOM from `info json /state port <ports> transceiver`.
fn parse_optics(val: &Value) -> Vec<InterfaceOptics> {
    let port_list = if let Some(arr) = val.get("nokia-state:port").and_then(|v| v.as_array()) {
        arr.clone()
    } else if let Some(arr) = val.pointer("/port").and_then(|v| v.as_array()) {
        arr.clone()
    } else if let Some(obj) = val.pointer("/port").and_then(|v| v.as_object()) {
        vec![Value::Object(obj.clone())]
    } else {
        Vec::new()
    };

    let mut result = Vec::new();
    for port in &port_list {
        let name = json_str(port, "port-id");
        let description = json_str(port, "description");
        let link_status = json_str(port, "oper-state");

        let transceiver = port.pointer("/transceiver");

        // Skip ports with no equipped transceiver
        let equipped = transceiver
            .and_then(|t| t.get("equipped"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if !equipped {
            continue;
        }

        let media_type = transceiver
            .and_then(|x| x.get("type"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();

        let temperature = transceiver
            .and_then(|x| x.get("temperature"))
            .and_then(|v| v.as_f64());
        let voltage = transceiver
            .and_then(|x| x.get("supply-voltage"))
            .and_then(|v| v.as_f64());

        // Parse per-lane data from transceiver/channel or digital-diagnostic-monitoring
        let diagnostic_monitoring = transceiver.and_then(|x| x.get("digital-diagnostic-monitoring"));
        let lanes_arr = diagnostic_monitoring
            .and_then(|d| d.get("lane"))
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();

        let lanes: Vec<OpticalLane> = if lanes_arr.is_empty() {
            // Single-lane: check top-level diagnostic monitoring
            let tx_power = diagnostic_monitoring.and_then(|d| d.get("tx-output-power")).and_then(|v| v.as_f64());
            let rx_power = diagnostic_monitoring.and_then(|d| d.get("rx-optical-power")).and_then(|v| v.as_f64());
            let tx_bias = diagnostic_monitoring.and_then(|d| d.get("tx-bias-current")).and_then(|v| v.as_f64());
            if tx_power.is_some() || rx_power.is_some() || tx_bias.is_some() {
                vec![OpticalLane {
                    lane: 1,
                    tx_power_dbm: tx_power,
                    rx_power_dbm: rx_power,
                    tx_bias_ma: tx_bias,
                }]
            } else {
                vec![]
            }
        } else {
            lanes_arr.iter().enumerate().map(|(i, l)| {
                OpticalLane {
                    lane: l.get("lane-id")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(i as u64 + 1) as u8,
                    tx_power_dbm: l.get("tx-output-power").and_then(|v| v.as_f64()),
                    rx_power_dbm: l.get("rx-optical-power").and_then(|v| v.as_f64()),
                    tx_bias_ma: l.get("tx-bias-current").and_then(|v| v.as_f64()),
                }
            }).collect()
        };

        let dom_supported = !lanes.is_empty()
            && lanes.iter().any(|l| {
                l.tx_power_dbm.is_some()
                    || l.rx_power_dbm.is_some()
                    || l.tx_bias_ma.is_some()
            });

        result.push(InterfaceOptics {
            name,
            description,
            link_status,
            media_type,
            temperature_c: temperature,
            voltage_v: voltage,
            lanes,
            dom_supported,
            port_channel: None, // Nokia SR-OS LAG membership not yet implemented
        });
    }

    result.sort_by(|a, b| a.name.cmp(&b.name));
    result
}

/// Transceiver vendor/model/serial from `info json /state port * transceiver`.
fn parse_optics_inventory(val: &Value) -> Vec<OpticsInventoryEntry> {
    // JSON wrapper may be "nokia-state:port" or "port" depending on context
    let port_list = if let Some(arr) = val.get("nokia-state:port").and_then(|v| v.as_array()) {
        arr.clone()
    } else if let Some(arr) = val.pointer("/port").and_then(|v| v.as_array()) {
        arr.clone()
    } else if let Some(obj) = val.pointer("/port").and_then(|v| v.as_object()) {
        vec![Value::Object(obj.clone())]
    } else {
        Vec::new()
    };

    let mut result = Vec::new();
    for port in &port_list {
        let name = json_str(port, "port-id");
        let transceiver = port.get("transceiver");

        // Skip unequipped ports
        let equipped = transceiver
            .and_then(|t| t.get("equipped"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if !equipped {
            continue;
        }

        let model = transceiver
            .and_then(|t| t.get("vendor-part-number"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());

        let serial_number = transceiver
            .and_then(|t| t.get("vendor-serial-number"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());

        let media_type = transceiver
            .and_then(|t| t.get("optical-compliance-extension"))
            .and_then(|v| v.as_u64())
            .map(sff8024_media_type)
            .filter(|s| !s.is_empty())
            .unwrap_or("")
            .to_string();

        let vendor = transceiver
            .and_then(|t| t.get("vendor-name"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());

        result.push(OpticsInventoryEntry {
            name,
            media_type,
            vendor,
            model,
            serial_number,
        });
    }

    result.sort_by(|a, b| a.name.cmp(&b.name));
    result
}


impl NokiaSrosDriver {
    /// Run a command and parse its output.
    pub async fn execute(&self, command: &Command) -> Result<CommandOutput> {
        let output = match (&command.verb, &command.resource) {
            (Verb::Show, Resource::InterfacesStatus) => {
                // Base router L3 interfaces
                let val = self.exec_json_value("router interface *").await?;
                let mut interfaces = parse_interfaces_status(&val);

                // Physical ports (best-effort; absence is non-fatal)
                match self.exec_json_value("port *").await {
                    Ok(port_val) => interfaces.extend(parse_ports_status(&port_val)),
                    Err(e) => tracing::warn!(device = self.config.name, error = %e, "interfaces: port * failed"),
                }

                // VPRN service interfaces — wildcard enumerates all VPRNs dynamically
                match self.exec_json_value("service vprn * interface * oper-state").await {
                    Ok(vprn_val) => {
                        let vprn_ifaces = parse_vprn_interfaces_status(&vprn_val);
                        tracing::debug!(device = self.config.name, count = vprn_ifaces.len(), "Nokia VPRN interfaces");
                        interfaces.extend(vprn_ifaces);
                    }
                    Err(e) => tracing::warn!(device = self.config.name, error = %e, "interfaces: vprn query failed"),
                }

                interfaces.sort_by(|a, b| a.name.cmp(&b.name));
                CommandOutput::InterfacesStatus(interfaces)
            }
            (Verb::Show, Resource::InterfaceDetail) => {
                let target = command
                    .target
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("interface name required"))?;
                let val = self.exec_json_value(&format!("router interface \"{target}\"")).await?;
                CommandOutput::InterfaceDetail(parse_interface_detail(&val)?)
            }
            (Verb::Show, Resource::MacAddressTable) => {
                // Nokia SR-OS transit routers don't have a meaningful L2 FDB.
                // The `service fdb-mac *` YANG path is not valid on these devices.
                CommandOutput::MacAddressTable(vec![])
            }
            (Verb::Show, Resource::LldpNeighbors) => {
                // LLDP is per-port - wildcard required for list
                let val = self.exec_json_value("port *").await?;
                CommandOutput::LldpNeighbors(parse_lldp_neighbors(&val))
            }
            (Verb::Show, Resource::OpticsInventory) => {
                let inventory = self.fetch_optics_inventory().await?;
                CommandOutput::OpticsInventory(inventory)
            }
            (Verb::Show, Resource::Optics) => {
                let optics = self.fetch_optics(None).await?;
                CommandOutput::Optics(optics)
            }
            (Verb::Show, Resource::OpticsDetail) => {
                let target = command
                    .target
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("port name required"))?;
                let optics = self.fetch_optics(Some(target)).await?;
                CommandOutput::OpticsDetail(optics)
            }
            (Verb::Show, Resource::Arp) => {
                let val = self.exec_json_value("service vprn * interface * ipv4 neighbor-discovery").await?;
                CommandOutput::Arp(parse_vprn_arp(&val, false))
            }
            (Verb::Show, Resource::IPv6Neighbors) => {
                let val = self.exec_json_value("service vprn * interface * ipv6 neighbor-discovery").await?;
                CommandOutput::IPv6Neighbors(parse_vprn_arp(&val, true))
            }
            _ => anyhow::bail!("unsupported command for Nokia SR-OS"),
        };

        Ok(output)
    }
}

// ── SR-OS JSON helpers ──────────────────────────────────────────────

/// Strip ANSI escape codes from a string.
fn strip_ansi(s: &str) -> String {
    // Match ANSI escape sequences: ESC [ ... (letter or ~)
    let mut result = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            // Skip ESC and following sequence
            if chars.peek() == Some(&'[') {
                chars.next(); // consume '['
                // Skip until we hit a letter or ~
                while let Some(&next) = chars.peek() {
                    chars.next();
                    if next.is_ascii_alphabetic() || next == '~' {
                        break;
                    }
                }
            }
        } else if c == '\r' {
            // Skip carriage returns
        } else {
            result.push(c);
        }
    }
    result
}

/// Extract JSON from SR-OS SSH output.
/// SR-OS MD-CLI `info json` may include leading/trailing text around the JSON.
/// With PTY mode, output includes ANSI escape codes, prompts, and command echo.
fn extract_sros_json(raw: &str) -> String {
    // First strip ANSI escape codes
    let clean = strip_ansi(raw);
    let trimmed = clean.trim();
    
    // Nokia SR-OS JSON output starts with `{` for objects or `[` for arrays,
    // but the prompt `[/]` also contains `[`. We need to find the actual JSON.
    // JSON from `info json` typically starts with `{\n    "nokia-state:` or similar.
    // Look for `{` followed by a newline and whitespace (JSON object start)
    // or `[\n` followed by content (JSON array start, but not `[/]` prompt)
    
    // First try to find a JSON object start
    if let Some(obj_start) = trimmed.find("{\n") {
        // Find the matching closing brace
        if let Some(obj_end) = trimmed.rfind('}') {
            if obj_start <= obj_end {
                return trimmed[obj_start..=obj_end].to_string();
            }
        }
    }
    
    // Try to find a JSON array that's not the [/] prompt
    // Look for `[\n    {` pattern which indicates a real JSON array
    if let Some(arr_start) = trimmed.find("[\n") {
        // Make sure it's not just `[/]` prompt
        let after_bracket = &trimmed[arr_start..];
        if after_bracket.starts_with("[\n    ") || after_bracket.starts_with("[\n{") {
            if let Some(arr_end) = trimmed.rfind(']') {
                if arr_start <= arr_end {
                    return trimmed[arr_start..=arr_end].to_string();
                }
            }
        }
    }
    
    // Fallback: look for `{` or `[` but skip `[/]` patterns
    let mut search_start = 0;
    loop {
        let start = trimmed[search_start..].find(['{', '[']);
        match start {
            Some(s) => {
                let abs_pos = search_start + s;
                let ch = trimmed.chars().nth(abs_pos).unwrap();
                // Skip `[/]` and `[context]` prompts
                if ch == '[' {
                    if let Some(close) = trimmed[abs_pos..].find(']') {
                        let bracket_content = &trimmed[abs_pos + 1..abs_pos + close];
                        // If it looks like a prompt (short, contains / or letters only), skip it
                        if bracket_content.len() < 20 && !bracket_content.contains('"') {
                            search_start = abs_pos + close + 1;
                            continue;
                        }
                    }
                }
                // Found a real JSON start
                let end = trimmed.rfind(['}', ']']);
                if let Some(e) = end {
                    if abs_pos <= e {
                        return trimmed[abs_pos..=e].to_string();
                    }
                }
                break;
            }
            None => break,
        }
    }
    
    tracing::warn!("No JSON found in SR-OS output, raw length: {}", raw.len());
    trimmed.to_string()
}

/// Extract a string value from a JSON object by key.
fn json_str(val: &Value, key: &str) -> String {
    val.get(key)
        .and_then(|v| match v {
            Value::String(s) => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            _ => v.as_str().map(|s| s.to_string()),
        })
        .unwrap_or_default()
}

/// Extract a u64 value from an optional JSON object by key.
fn json_u64(val: Option<&Value>, key: &str) -> u64 {
    val.and_then(|v| v.get(key))
        .and_then(|v| v.as_u64())
        .unwrap_or(0)
}

/// Decode an SFF-8024 Table 4-4 optical compliance extension code to a human-readable media type.
fn sff8024_media_type(code: u64) -> &'static str {
    match code {
        1  => "100G AOC",
        2  => "100GBASE-SR4",
        3  => "100GBASE-LR4",
        4  => "100GBASE-ER4 Lite",
        11 => "100GBASE-CWDM4",
        25 => "400GBASE-SR4",
        26 => "400GBASE-SR8",
        _  => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn status_line(i: &InterfaceStatus) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}|{:?}",
            i.name, i.description, i.link_status, i.protocol_status, i.speed, i.interface_type, i.port_channel
        )
    }

    #[test]
    fn extract_json_from_pty_session() {
        let raw = concat!(
            "\x1b[1m[/]\x1b[0m\r\n",
            "A:lg@cr1.example# info json /state port * | no-more\r\n",
            "{\r\n",
            "    \"nokia-state:port\": [\r\n",
            "        {\r\n",
            "            \"port-id\": \"1/1/c1\"\r\n",
            "        }\r\n",
            "    ]\r\n",
            "}\r\n",
            "\r\n",
            "\x1b[1m[/]\x1b[0m\r\n",
            "A:lg@cr1.example# ",
        );
        let clean = extract_sros_json(raw);
        assert!(clean.starts_with("{\n") && clean.ends_with('}'), "{clean:?}");
        let v: Value = serde_json::from_str(&clean).unwrap();
        assert_eq!(v["nokia-state:port"][0]["port-id"], "1/1/c1");
    }

    #[test]
    fn extract_json_fallback_skips_prompt_brackets() {
        // Compact JSON (no "{\n"): the fallback scan must skip the `[/]` and
        // `[ex:/configure]` context prompts and start at the real object.
        let raw = "[/]\nA:lg@cr1# info\n[ex:/configure]\n{\"a\": [1, 2]}";
        assert_eq!(extract_sros_json(raw), "{\"a\": [1, 2]}");
        // Real JSON array start.
        let raw = "[/]\nA:lg@cr1# info\n[\n    {\"a\": 1}\n]";
        assert_eq!(extract_sros_json(raw), "[\n    {\"a\": 1}\n]");
        // No JSON: trimmed input comes back unchanged.
        assert_eq!(extract_sros_json("  \x1b[1mno json here\r\n"), "no json here");
    }

    #[test]
    fn router_interfaces_all_wrappers() {
        let entry = json!({"interface-name": "to-core", "oper-state": "up", "protocol": "isis", "oper-ip-mtu": 9000});
        let system = json!({"interface-name": "system", "oper-state": "up", "protocol": ""});
        for val in [
            json!({"nokia-state:interface": [entry.clone(), system.clone()]}),
            json!({"interface": [entry.clone(), system.clone()]}),
            json!([entry.clone(), system.clone()]),
        ] {
            let lines: Vec<String> = parse_interfaces_status(&val).iter().map(status_line).collect();
            assert_eq!(
                lines,
                [
                    "system||up|||router-interface|None",
                    "to-core||up|isis|9000|router-interface|None",
                ]
            );
        }
        assert!(parse_interfaces_status(&json!({"other": []})).is_empty());
    }

    #[test]
    fn ports_status_wrappers_and_fields() {
        let ports = json!([
            {"port-id": "1/1/c2/1", "description": "Peer: Example (AS64496)", "oper-state": "up",
             "admin-state": "enable", "ethernet": {"oper-speed": 100000}, "lag-id": "lag-10"},
            {"port-id": "1/1/c1/1", "oper-state": "down", "admin-state": "disable",
             "ethernet": {"oper-speed": "10G"}, "lag-id": ""},
            {"description": "no port-id"}
        ]);
        let expect = [
            "1/1/c1/1||down|disable|10G|physical-port|None",
            "1/1/c2/1|Peer: Example (AS64496)|up|enable|100000|physical-port|Some(\"lag-10\")",
        ];
        for val in [json!({"nokia-state:port": ports.clone()}), json!({"port": ports.clone()})] {
            let lines: Vec<String> = parse_ports_status(&val).iter().map(status_line).collect();
            assert_eq!(lines, expect);
        }
        let single = json!({"port": {"port-id": "1/1/c3/1", "oper-state": "up", "admin-state": "enable"}});
        let lines: Vec<String> = parse_ports_status(&single).iter().map(status_line).collect();
        assert_eq!(lines, ["1/1/c3/1||up|enable||physical-port|None"]);
        // A single object is only accepted under "port", not "nokia-state:port".
        let single_ns = json!({"nokia-state:port": {"port-id": "1/1/c3/1"}});
        assert!(parse_ports_status(&single_ns).is_empty());
    }

    fn vprn_fixture(family: &str) -> Value {
        let addr = format!("{family}-address");
        let (a1, a2) = if family == "ipv4" { ("192.0.2.20", "192.0.2.10") } else { ("2001:db8::20", "2001:db8::10") };
        json!({"nokia-state:vprn": [
            {"service-name": "PAID", "interface": [
                {"interface-name": "cust-a", "oper-state": "up", "protocol": "bgp", "oper-ip-mtu": 1500,
                 family: {"neighbor-discovery": {"neighbor": [
                    {addr.clone(): a1, "mac-address": "02:00:00:00:00:20", "type": "dynamic", "timer": 300},
                    {"mac-address": "02:00:00:00:00:99"}
                 ]}}},
                {"oper-state": "up"}
            ]},
            {"interface": [
                {"interface-name": "cust-b", "oper-state": "down",
                 family: {"neighbor-discovery": {"neighbor": [
                    {addr.clone(): a2, "mac-address": "02:00:00:00:00:10", "type": "static"}
                 ]}}}
            ]}
        ]})
    }

    #[test]
    fn vprn_interfaces_status() {
        let lines: Vec<String> = parse_vprn_interfaces_status(&vprn_fixture("ipv4"))
            .iter()
            .map(status_line)
            .collect();
        assert_eq!(
            lines,
            ["cust-a||up|bgp|1500|vprn:PAID|None", "cust-b||down|||vprn-interface|None"]
        );
        let plain = json!({"vprn": [{"service-name": "FREE", "interface": [{"interface-name": "x"}]}]});
        assert_eq!(parse_vprn_interfaces_status(&plain)[0].interface_type, "vprn:FREE");
    }

    #[test]
    fn vprn_arp_and_nd() {
        let line = |e: &ArpEntry| {
            format!("{}|{}|{}|{:?}|{}|{:?}", e.ip_address, e.mac_address, e.interface, e.vrf, e.entry_type, e.age_secs)
        };
        let v4: Vec<String> = parse_vprn_arp(&vprn_fixture("ipv4"), false).iter().map(line).collect();
        assert_eq!(
            v4,
            [
                "192.0.2.10|02:00:00:00:00:10|cust-b|None|static|None",
                "192.0.2.20|02:00:00:00:00:20|cust-a|Some(\"PAID\")|dynamic|Some(300)",
            ]
        );
        let v6: Vec<String> = parse_vprn_arp(&vprn_fixture("ipv6"), true).iter().map(line).collect();
        assert_eq!(
            v6,
            [
                "2001:db8::10|02:00:00:00:00:10|cust-b|None|static|None",
                "2001:db8::20|02:00:00:00:00:20|cust-a|Some(\"PAID\")|dynamic|Some(300)",
            ]
        );
        // Asking for the other family finds nothing.
        assert!(parse_vprn_arp(&vprn_fixture("ipv4"), true).is_empty());
    }

    fn transceiver_fixture() -> Value {
        json!({"nokia-state:port": [
            {"port-id": "1/1/c2", "description": "Peer: Example (AS64496)", "oper-state": "up",
             "transceiver": {"equipped": true, "type": "qsfp28", "temperature": 31.5, "supply-voltage": 3.29,
                "vendor-name": " EXAMPLE OPTICS ", "vendor-part-number": "EX-100G-LR4", "vendor-serial-number": "SN0002 ",
                "optical-compliance-extension": 3,
                "digital-diagnostic-monitoring": {"lane": [
                    {"lane-id": 2, "tx-output-power": 1.2, "rx-optical-power": -2.2, "tx-bias-current": 40.2},
                    {"tx-output-power": 1.1}
                ]}}},
            {"port-id": "1/1/c1", "oper-state": "down",
             "transceiver": {"equipped": true, "type": "sfp", "optical-compliance-extension": 99,
                "vendor-name": "", "digital-diagnostic-monitoring": {
                    "tx-output-power": -1.5, "rx-optical-power": -3.5}}},
            {"port-id": "1/1/c3", "transceiver": {"equipped": true, "temperature": 20.0}},
            {"port-id": "1/1/c4", "transceiver": {"equipped": false, "temperature": 20.0}},
            {"port-id": "1/1/c5"}
        ]})
    }

    #[test]
    fn optics_from_transceiver_subtree() {
        let out = parse_optics(&transceiver_fixture());
        let lines: Vec<String> = out
            .iter()
            .map(|o| {
                let lanes: Vec<String> = o
                    .lanes
                    .iter()
                    .map(|l| format!("{}:{:?}/{:?}/{:?}", l.lane, l.tx_power_dbm, l.rx_power_dbm, l.tx_bias_ma))
                    .collect();
                format!(
                    "{}|{}|{}|{}|{:?}|{:?}|[{}]|{}",
                    o.name, o.description, o.link_status, o.media_type, o.temperature_c, o.voltage_v,
                    lanes.join(" "), o.dom_supported
                )
            })
            .collect();
        assert_eq!(
            lines,
            [
                "1/1/c1||down|sfp|None|None|[1:Some(-1.5)/Some(-3.5)/None]|true",
                "1/1/c2|Peer: Example (AS64496)|up|qsfp28|Some(31.5)|Some(3.29)|[2:Some(1.2)/Some(-2.2)/Some(40.2) 2:Some(1.1)/None/None]|true",
                "1/1/c3||||Some(20.0)|None|[]|false",
            ]
        );
        // Single-object wrapper.
        let single = json!({"port": {"port-id": "1/1/c9", "transceiver": {"equipped": true}}});
        assert_eq!(parse_optics(&single)[0].name, "1/1/c9");
    }

    #[test]
    fn optics_inventory_from_transceiver_subtree() {
        let lines: Vec<String> = parse_optics_inventory(&transceiver_fixture())
            .iter()
            .map(|e| format!("{}|{}|{:?}|{:?}|{:?}", e.name, e.media_type, e.vendor, e.model, e.serial_number))
            .collect();
        assert_eq!(
            lines,
            [
                "1/1/c1||None|None|None",
                "1/1/c2|100GBASE-LR4|Some(\"EXAMPLE OPTICS\")|Some(\"EX-100G-LR4\")|Some(\"SN0002\")",
                "1/1/c3||None|None|None",
            ]
        );
    }

    #[test]
    fn interface_detail_and_lldp() {
        let val = json!({"port": [{"port-id": "1/1/c2/1", "description": "d", "oper-state": "up",
            "admin-state": "enable", "hardware-mac-address": "02:00:00:00:00:01", "oper-mtu": 9212,
            "ethernet": {"oper-speed": "100G"},
            "statistics": {"in-octets": 5, "ethernet": {"in-octets": 7, "out-errors": 2}}}]});
        let d = parse_interface_detail(&val).unwrap();
        assert_eq!(d.name, "1/1/c2/1");
        assert_eq!(d.hardware_type, "100G");
        assert_eq!(d.mtu, 9212);
        assert_eq!(d.counters.in_octets, 7);
        assert_eq!(d.counters.out_errors, 2);
        assert!(parse_interface_detail(&json!({})).is_err());

        let lldp = json!({"system": {"lldp": {"remote-system": [
            {"local-port": "1/1/c2/1", "system-name": "peer.example.net", "remote-port-description": "et-0/0/1",
             "remaining-life-time": 100},
            {"local-port": "1/1/c1/1"}
        ]}}});
        let n = parse_lldp_neighbors(&lldp);
        assert_eq!(n[0].local_interface, "1/1/c1/1");
        assert_eq!(n[0].ttl, "");
        assert_eq!(n[1].neighbor_device, "peer.example.net");
        assert_eq!(n[1].ttl, "100");
    }
}
