use std::sync::Arc;

use anyhow::Result;
use serde_json::Value;

use crate::command::{Command, Resource, Verb};
use crate::config::DeviceConfig;
use crate::structured::*;

use super::ssh::{nokia_shell_exec, ssh_exec, strip_ansi, ConnectionPool, NokiaShellPool};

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

    /// Execute `info json /state <path>` and return the parsed JSON.
    /// The `| no-more` pipe disables pagination.
    async fn exec_json_value(&self, state_path: &str) -> Result<Value> {
        let cli_command = format!("info json /state {state_path} | no-more");
        let raw = self.exec_cli(&cli_command).await?;
        parse_sros_json(&raw).map_err(|e| anyhow::anyhow!("failed to parse SR-OS JSON for '/state {state_path}': {e}"))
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
                let val = self.exec_json_value(&format!("port \"{target}\"")).await?;
                CommandOutput::InterfaceDetail(parse_interface_detail(target, &val))
            }
            (Verb::Show, Resource::MacAddressTable) => {
                // Nokia SR-OS transit routers don't have a meaningful L2 FDB.
                // The `service fdb-mac *` YANG path is not valid on these devices.
                CommandOutput::MacAddressTable(vec![])
            }
            (Verb::Show, Resource::LldpNeighbors) => {
                let val = self.exec_json_value("port * ethernet lldp").await?;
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

fn parse_interfaces_status(val: &Value) -> Vec<InterfaceStatus> {
    let mut result = Vec::new();

    // SR-OS JSON from "info json /state router interface *" has structure:
    // { "nokia-state:interface": [ { "interface-name": "...", ... }, ... ] }
    // Fall back to a bare top-level array.
    let interface_list = state_list(val, "interface")
        .or_else(|| val.as_array().map(Vec::as_slice))
        .unwrap_or_default();

    for interface_entry in interface_list {
        let name = json_str(interface_entry, "interface-name");
        let oper_state = json_str(interface_entry, "oper-state");
        let protocol = json_str(interface_entry, "protocol");

        result.push(InterfaceStatus {
            name,
            description: String::new(), // description is config-only in SR-OS
            link_status: oper_state,
            protocol_status: protocol,
            speed: String::new(), // L3 interfaces have no line rate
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
    let port_list = port_list(val);

    let mut result = Vec::new();
    for port in port_list {
        let name = json_str(port, "port-id");
        if name.is_empty() {
            continue;
        }
        let description = json_str(port, "description");
        let link_status = json_str(port, "oper-state");
        let protocol_status = json_str(port, "admin-state");
        let speed = port.pointer("/ethernet/oper-speed")
            .and_then(|v| v.as_str().map(str::to_string).or_else(|| v.as_u64().map(format_mbps)))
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
    let vprn_list = state_list(val, "vprn").unwrap_or_default();

    let mut result = Vec::new();
    for vprn in vprn_list {
        let service_name = json_str(vprn, "service-name");
        let interface_type = if service_name.is_empty() {
            "vprn-interface".to_string()
        } else {
            format!("vprn:{service_name}")
        };

        let interface_list = json_array(vprn.get("interface"));

        for iface in interface_list {
            let name = json_str(iface, "interface-name");
            if name.is_empty() {
                continue;
            }
            result.push(InterfaceStatus {
                name,
                description: String::new(),
                link_status: json_str(iface, "oper-state"),
                protocol_status: json_str(iface, "protocol"),
                speed: String::new(), // L3 interfaces have no line rate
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

/// Parse `info json /state port "<id>"`. A single list entry comes back as its
/// leaves at the top level, each prefixed `nokia-state:`. Description, admin
/// state and MTU are configuration, not state, so they stay empty.
fn parse_interface_detail(name: &str, val: &Value) -> InterfaceDetail {
    let field = |key: &str| val.get(format!("nokia-state:{key}"));
    let text = |key: &str| field(key).and_then(Value::as_str).unwrap_or_default().to_string();
    let counters = field("statistics");
    let speed = field("ethernet")
        .and_then(|e| e.get("oper-speed"))
        .and_then(Value::as_u64)
        .map(format_mbps)
        .unwrap_or_default();
    InterfaceDetail {
        name: name.to_string(),
        description: String::new(),
        link_status: text("oper-state"),
        protocol_status: text("port-state"),
        hardware_type: text("type"),
        mac_address: text("hardware-mac-address"),
        mtu: 0,
        speed: speed.clone(),
        bandwidth: speed,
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
    }
}

/// LLDP neighbors from `info json /state port * ethernet lldp`: each port's
/// `dest-mac[]` (nearest-bridge etc.) holds its `remote-system[]` entries.
/// SR-OS reports neighbor age, not remaining TTL, so `ttl` stays empty.
fn parse_lldp_neighbors(val: &Value) -> Vec<LldpNeighbor> {
    let mut result = Vec::new();
    for port in port_list(val) {
        let local = json_str(port, "port-id");
        let dest_macs = json_array(port.pointer("/ethernet/lldp/dest-mac"));
        for remote in dest_macs.iter().flat_map(|d| json_array(d.get("remote-system"))) {
            result.push(LldpNeighbor {
                local_interface: local.clone(),
                neighbor_device: json_trimmed(remote, "system-name")
                    .or_else(|| json_trimmed(remote, "chassis-id"))
                    .unwrap_or_default(),
                neighbor_port: json_str(remote, "remote-port-id"),
                ttl: String::new(),
            });
        }
    }
    result.sort_by(|a, b| a.local_interface.cmp(&b.local_interface));
    result
}

/// Parse ARP or IPv6 neighbor entries from VPRN neighbor-discovery JSON.
///
/// `ipv6`: if true, parse `ipv6.neighbor-discovery.neighbor[]`; otherwise
///         parse `ipv4.neighbor-discovery.neighbor[]`.
fn parse_vprn_arp(val: &Value, ipv6: bool) -> Vec<ArpEntry> {
    let vprn_list = state_list(val, "vprn").unwrap_or_default();

    let mut result = Vec::new();
    for vprn in vprn_list {
        let service_name = json_str(vprn, "service-name");
        let interface_list = json_array(vprn.get("interface"));

        for iface in interface_list {
            let interface_name = json_str(iface, "interface-name");
            if interface_name.is_empty() {
                continue;
            }

            let neighbors = json_array(if ipv6 {
                iface.pointer("/ipv6/neighbor-discovery/neighbor")
            } else {
                iface.pointer("/ipv4/neighbor-discovery/neighbor")
            });

            for neighbor in neighbors {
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
    let port_list = port_list(val);

    let mut result = Vec::new();
    for port in port_list {
        let name = json_str(port, "port-id");
        let description = json_str(port, "description");
        let link_status = json_str(port, "oper-state");

        let Some(transceiver) = equipped_transceiver(port) else {
            continue;
        };

        let media_type = transceiver.get("type").and_then(Value::as_str).unwrap_or("").to_string();

        let temperature = json_f64(Some(transceiver), "temperature");
        let voltage = json_f64(Some(transceiver), "supply-voltage");

        // Parse per-lane data from transceiver/channel or digital-diagnostic-monitoring
        let diagnostic_monitoring = transceiver.get("digital-diagnostic-monitoring");
        let lanes_arr = json_array(diagnostic_monitoring.and_then(|d| d.get("lane")));

        let lanes: Vec<OpticalLane> = if lanes_arr.is_empty() {
            // Single-lane: check top-level diagnostic monitoring
            let tx_power = json_f64(diagnostic_monitoring, "tx-output-power");
            let rx_power = json_f64(diagnostic_monitoring, "rx-optical-power");
            let tx_bias = json_f64(diagnostic_monitoring, "tx-bias-current");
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
                    tx_power_dbm: json_f64(Some(l), "tx-output-power"),
                    rx_power_dbm: json_f64(Some(l), "rx-optical-power"),
                    tx_bias_ma: json_f64(Some(l), "tx-bias-current"),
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
    let port_list = port_list(val);

    let mut result = Vec::new();
    for port in port_list {
        let name = json_str(port, "port-id");
        let Some(transceiver) = equipped_transceiver(port) else {
            continue;
        };

        let model = json_trimmed(transceiver, "vendor-part-number");
        let serial_number = json_trimmed(transceiver, "vendor-serial-number");

        let media_type = transceiver
            .get("optical-compliance-extension")
            .and_then(Value::as_u64)
            .map(sff8024_media_type)
            .filter(|s| !s.is_empty())
            .unwrap_or("")
            .to_string();

        let vendor = json_trimmed(transceiver, "vendor-name");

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

// ── SR-OS JSON helpers ──────────────────────────────────────────────

/// Extract JSON from SR-OS SSH output.
/// The JSON document in a PTY transcript of `info json`: the first line that
/// opens a JSON object at column 0 (nested objects are indented, so a
/// truncated document stays an error), parsed up to its matching close. The
/// command echo, context prompts like `[/]`, ANSI escapes and the trailing
/// prompt are skipped.
fn parse_sros_json(raw: &str) -> Result<Value> {
    let clean = strip_ansi(raw);
    let mut offset = 0;
    let mut last_err = None;
    for line in clean.split_inclusive('\n') {
        if line.starts_with('{') {
            match serde_json::Deserializer::from_str(&clean[offset..]).into_iter::<Value>().next() {
                Some(Ok(v)) => return Ok(v),
                Some(Err(e)) => last_err = Some(e),
                None => {}
            }
        }
        offset += line.len();
    }
    match last_err {
        Some(e) => Err(e.into()),
        None => anyhow::bail!("no JSON in output ({} bytes)", raw.len()),
    }
}

/// The list under `nokia-state:<key>` or `<key>` (the wrapper depends on context).
fn state_list<'a>(val: &'a Value, key: &str) -> Option<&'a [Value]> {
    val.get(format!("nokia-state:{key}"))
        .and_then(Value::as_array)
        .or_else(|| val.get(key).and_then(Value::as_array))
        .map(Vec::as_slice)
}

/// Ports from `info json /state port ...`: a state list, or a single object
/// under `port`.
fn port_list(val: &Value) -> Vec<&Value> {
    match state_list(val, "port") {
        Some(ports) => ports.iter().collect(),
        None => val.get("port").filter(|v| v.is_object()).into_iter().collect(),
    }
}

/// The port's transceiver subtree, if one is equipped.
fn equipped_transceiver(port: &Value) -> Option<&Value> {
    port.get("transceiver")
        .filter(|t| t.get("equipped").and_then(Value::as_bool).unwrap_or(false))
}

/// The array at `val`, or empty.
fn json_array(val: Option<&Value>) -> &[Value] {
    val.and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default()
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

/// An f64 field of an optional JSON object.
fn json_f64(val: Option<&Value>, key: &str) -> Option<f64> {
    val.and_then(|v| v.get(key)).and_then(Value::as_f64)
}

/// A trimmed, non-empty string field.
fn json_trimmed(val: &Value, key: &str) -> Option<String> {
    val.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Extract a u64 value from an optional JSON object by key.
/// SR-OS renders 64-bit counters as JSON strings, so numeric strings count.
fn json_u64(val: Option<&Value>, key: &str) -> u64 {
    val.and_then(|v| v.get(key))
        .and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse().ok()))
        .unwrap_or(0)
}

/// A port speed in Mb/s as a label: 100000 → "100Gbps", 100 → "100Mbps",
/// 0 (link down, no negotiated rate) → "".
fn format_mbps(mbps: u64) -> String {
    if mbps == 0 {
        String::new()
    } else if mbps >= 1000 && mbps.is_multiple_of(1000) {
        format!("{}Gbps", mbps / 1000)
    } else {
        format!("{mbps}Mbps")
    }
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
    fn json_from_pty_session() {
        let raw = concat!(
            "\x1b[1m[/]\x1b[0m\r\n",
            "A:lg@cr1.example# info json /state port * | no-more\r\n",
            "{\r\n",
            "    \"nokia-state:port\": [\r\n",
            "        {\r\n",
            "            \"port-id\": \"1\\/1\\/c1\"\r\n",
            "        }\r\n",
            "    ]\r\n",
            "}\r\n",
            "\r\n",
            "\x1b[1m[/]\x1b[0m\r\n",
            "A:lg@cr1.example# ",
        );
        let v = parse_sros_json(raw).unwrap();
        assert_eq!(v["nokia-state:port"][0]["port-id"], "1/1/c1");
    }

    #[test]
    fn json_extraction_ignores_prompts_and_trailing_noise() {
        // Context prompts before, a prompt glued after, non-ASCII noise first.
        let raw = "é [/]\nA:lg@cr1# info\n[ex:/configure]\n  {\"nested\": 1}\n{\"a\": [1, 2]}[/]\nA:lg@cr1# ";
        assert_eq!(parse_sros_json(raw).unwrap(), json!({"a": [1, 2]}));
        assert!(parse_sros_json("  \x1b[1mno json here\r\n").is_err());
    }

    #[test]
    fn truncated_json_is_an_error() {
        let raw = "A:lg@cr1# info json /state port *\n{\n  \"nokia-state:port\": [\n    {\"port-id\": \"1/1/c1\"},\n";
        let err = parse_sros_json(raw).unwrap_err().to_string();
        assert!(err.contains("EOF"), "{err}");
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
                    "to-core||up|isis||router-interface|None",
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
            "1/1/c2/1|Peer: Example (AS64496)|up|enable|100Gbps|physical-port|Some(\"lag-10\")",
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
            ["cust-a||up|bgp||vprn:PAID|None", "cust-b||down|||vprn-interface|None"]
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
    fn interface_detail_from_single_port_state() {
        // Shape of `info json /state port "1/1/c1/1"`: the entry's leaves at the
        // top level, prefixed, with 64-bit counters as strings.
        let val = json!({
            "nokia-state:oper-state": "up",
            "nokia-state:port-state": "up",
            "nokia-state:type": "100-gig-ethernet",
            "nokia-state:hardware-mac-address": "02:00:00:00:00:01",
            "nokia-state:statistics": {"in-octets": "7", "in-errors": "0", "out-errors": "2",
                "in-unicast-packets": "1234567890123"},
            "nokia-state:ethernet": {"oper-speed": 100000, "statistics": {"in-octets": "999"}}
        });
        let d = parse_interface_detail("1/1/c1/1", &val);
        assert_eq!(d.name, "1/1/c1/1");
        assert_eq!((d.link_status.as_str(), d.protocol_status.as_str()), ("up", "up"));
        assert_eq!(d.hardware_type, "100-gig-ethernet");
        assert_eq!(d.mac_address, "02:00:00:00:00:01");
        assert_eq!(d.speed, "100Gbps");
        assert_eq!(d.counters.in_octets, 7);
        assert_eq!(d.counters.in_unicast_packets, 1_234_567_890_123);
        assert_eq!(d.counters.out_errors, 2);
    }

    #[test]
    fn speed_labels() {
        assert_eq!(format_mbps(400_000), "400Gbps");
        assert_eq!(format_mbps(1000), "1Gbps");
        assert_eq!(format_mbps(100), "100Mbps");
        assert_eq!(format_mbps(0), "", "a down port has no speed");
    }

    #[test]
    fn lldp_from_port_ethernet_lldp_state() {
        // Shape of `info json /state port * ethernet lldp`.
        let val = json!({"nokia-state:port": [
            {"port-id": "1/1/c2/1", "ethernet": {"lldp": {"dest-mac": [
                {"mac-type": "nearest-bridge", "remote-system": [
                    {"remote-index": 3, "age": "100", "chassis-id": "02:00:00:00:00:02",
                     "remote-port-id": "Ethernet31/1", "system-name": "switch09.example.net"}]},
                {"mac-type": "nearest-non-tpmr"}]}}},
            {"port-id": "1/1/c1/1", "ethernet": {"lldp": {"dest-mac": [
                {"mac-type": "nearest-bridge", "remote-system": [
                    {"chassis-id": "02:00:00:00:00:03", "remote-port-id": "xe-0/0/1", "system-name": ""}]}]}}},
            {"port-id": "1/1/c3/1", "ethernet": {"lldp": {"dest-mac": [{"mac-type": "nearest-bridge"}]}}}
        ]});
        let n = parse_lldp_neighbors(&val);
        assert_eq!(n.len(), 2);
        assert_eq!((n[0].local_interface.as_str(), n[0].neighbor_device.as_str(), n[0].neighbor_port.as_str()),
            ("1/1/c1/1", "02:00:00:00:00:03", "xe-0/0/1"));
        assert_eq!((n[1].local_interface.as_str(), n[1].neighbor_device.as_str(), n[1].neighbor_port.as_str()),
            ("1/1/c2/1", "switch09.example.net", "Ethernet31/1"));
        assert_eq!(n[1].ttl, "");
    }
}
