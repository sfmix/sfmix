//! `show health <asn>`: one check of a participant's connection, to tell a
//! port problem from a BGP problem (design doc 004, R7). Ports, optics,
//! error counters and MACs come from the device cache and Prometheus and are
//! shown only to the network's own users and admins; LAN events, sessions
//! and filtered routes are public.

use std::collections::BTreeMap;

use lg_types::metrics::{Family, MetricsBody, MetricsQuery, MetricsRequest};
use lg_types::routing::{CheckStatus, HealthCheck, HealthReport, ParityStatus, RouteState, SourceStatus};

use crate::identity::Identity;
use crate::routing::RoutingError;
use crate::service::{annotate_mac_participants, apply_asn_filter, Error, LookingGlass};
use crate::structured::{CommandOutput, InterfaceOptics, InterfaceStatus, MacEntry};

fn check(area: &str, status: CheckStatus, summary: impl Into<String>, details: Vec<String>) -> HealthCheck {
    HealthCheck { area: area.to_string(), status, summary: summary.into(), details }
}

fn is_link_up(status: &str) -> bool {
    matches!(status.to_ascii_lowercase().as_str(), "connected" | "up")
}

fn short(device: &str) -> &str {
    device.strip_suffix(".sfmix.org").unwrap_or(device)
}

/// The network's ports, optics and MACs from the device cache, by device.
struct PortData {
    interfaces: Vec<(String, InterfaceStatus)>,
    optics: Vec<(String, InterfaceOptics)>,
    macs: Vec<(String, MacEntry)>,
}

impl LookingGlass {
    fn port_data(&self, asn: u32) -> Option<PortData> {
        let cache = self.device_state_cache.load();
        if cache.is_empty() {
            return None;
        }
        let pmap = self.port_map.load();
        let participants = self.participants.load();
        let mut devices: Vec<_> = cache.iter().collect();
        devices.sort_unstable_by_key(|(d, _)| d.as_str());
        let mut data = PortData { interfaces: vec![], optics: vec![], macs: vec![] };
        for (device, entry) in devices {
            if let CommandOutput::InterfacesStatus(v) =
                apply_asn_filter(CommandOutput::InterfacesStatus(entry.interfaces.clone()), device, asn, &pmap)
            {
                data.interfaces.extend(v.into_iter().map(|i| (device.clone(), i)));
            }
            if let CommandOutput::Optics(v) =
                apply_asn_filter(CommandOutput::Optics(entry.optics.clone()), device, asn, &pmap)
            {
                data.optics.extend(v.into_iter().map(|o| (device.clone(), o)));
            }
            let macs = CommandOutput::MacAddressTable(
                entry.mac_table.iter().filter(|m| self.public_vlans.contains(&m.vlan)).cloned().collect(),
            );
            if let CommandOutput::MacAddressTable(v) = annotate_mac_participants(macs, device, &pmap, &participants) {
                data.macs.extend(v.into_iter().filter(|m| m.participant_asn == Some(asn)).map(|m| (device.clone(), m)));
            }
        }
        Some(data)
    }

    /// The health report of participant `asn` for `identity`.
    pub async fn health(&self, asn: u32, identity: &Identity, rate_key: &str) -> Result<HealthReport, Error> {
        let name = self
            .participants
            .load()
            .get(asn)
            .map(|p| p.name.clone())
            .ok_or_else(|| Error::BadRequest(format!("AS{asn} is not a participant")))?;
        let mut checks = Vec::new();
        let mut sources: Vec<SourceStatus> = Vec::new();

        if identity.may_access_asn(asn, self.admin_group()) {
            match self.port_data(asn) {
                Some(data) => {
                    checks.push(ports_check(&data));
                    checks.push(optics_check(&data));
                    checks.push(macs_check(&data));
                }
                None => checks.push(check("ports", CheckStatus::Info, "No port data yet (device cache is warming).", vec![])),
            }
            checks.push(self.errors_check(asn, identity, rate_key).await);
        } else {
            checks.push(check(
                "ports",
                CheckStatus::Hidden,
                format!("Port, optics, error and MAC checks are shown to AS{asn}'s own users and admins (use 'login')."),
                vec![],
            ));
        }

        checks.push(self.lan_check(asn));

        match self.alice.as_ref() {
            None => checks.push(check("sessions", CheckStatus::Info, "Routing data is not configured.", vec![])),
            Some(alice) => {
                let (sessions, routes) =
                    tokio::join!(alice.bgp_sessions(asn, &name), alice.bgp_routes(asn, RouteState::Filtered));
                match sessions {
                    Ok(s) => {
                        sources.extend(s.sources.iter().cloned());
                        checks.push(sessions_check(&s));
                    }
                    Err(e) => checks.push(unavailable("sessions", &e)),
                }
                match routes {
                    Ok(r) => {
                        for st in r.sources.iter() {
                            if !sources.iter().any(|s| s.id == st.id) {
                                sources.push(st.clone());
                            }
                        }
                        checks.push(filtered_check(&r));
                    }
                    Err(e) => checks.push(unavailable("routes", &e)),
                }
            }
        }

        checks.sort_by_key(|c| c.status);
        Ok(HealthReport { asn, name, checks, sources })
    }

    async fn errors_check(&self, asn: u32, identity: &Identity, rate_key: &str) -> HealthCheck {
        let Some(metrics) = self.metrics.as_ref() else {
            return check("errors", CheckStatus::Info, "Error counters are not configured.", vec![]);
        };
        let req = MetricsRequest {
            query: MetricsQuery::Port {
                device: None,
                interface: None,
                asn: Some(asn),
                families: vec![Family::Errors],
                window: Default::default(),
            },
            identity: identity.clone(),
            rate_key: rate_key.to_string(),
        };
        let report = match metrics.run(self, req).await {
            Ok(r) => r,
            Err(e) => return check("errors", CheckStatus::Info, format!("Error counters unavailable: {e}"), vec![]),
        };
        let MetricsBody::Ports { ports } = report.body else {
            return check("errors", CheckStatus::Info, "Error counters unavailable.", vec![]);
        };
        let mut details = Vec::new();
        for p in &ports {
            for s in &p.series {
                if let Some(n) = s.stats.last.filter(|n| *n > 0.0) {
                    details.push(format!("{} {}: {} {n:.0}", short(&p.device), s.interface, s.metric));
                }
            }
        }
        if details.is_empty() {
            check("errors", CheckStatus::Ok, "No interface errors or discards in the last 15 minutes.", vec![])
        } else {
            check("errors", CheckStatus::Warn, "Interface errors or discards in the last 15 minutes.", details)
        }
    }

    fn lan_check(&self, asn: u32) -> HealthCheck {
        let Some(store) = self.anomaly.as_ref() else {
            return check("lan", CheckStatus::Info, "LAN event recording is not configured.", vec![]);
        };
        let filter = crate::anomaly::EventFilter { asn: Some(asn), active_only: true, limit: 20, ..Default::default() };
        match store.list_events(&filter, chrono::Utc::now()) {
            Ok(events) if events.is_empty() => check("lan", CheckStatus::Ok, "No active LAN events.", vec![]),
            Ok(events) => {
                let details = events
                    .iter()
                    .map(|e| {
                        let subject = if e.ip.is_empty() { e.new_mac.clone() } else { format!("{} {}", e.ip, e.new_mac) };
                        format!("{} {subject} since {} ('show lan-events detail {}')", e.kind, e.opened_at, e.id)
                    })
                    .collect();
                check("lan", CheckStatus::Warn, format!("{} active LAN event(s).", events.len()), details)
            }
            Err(e) => check("lan", CheckStatus::Info, format!("LAN events unavailable: {e}"), vec![]),
        }
    }
}

fn unavailable(area: &str, e: &RoutingError) -> HealthCheck {
    check(area, CheckStatus::Info, e.to_string(), vec![])
}

fn ports_check(data: &PortData) -> HealthCheck {
    if data.interfaces.is_empty() {
        return check("ports", CheckStatus::Info, "No ports found in the device cache.", vec![]);
    }
    let mut status = CheckStatus::Ok;
    let mut details = Vec::new();
    let mut down = 0;
    for (device, i) in &data.interfaces {
        let up = is_link_up(&i.link_status);
        if !up {
            down += 1;
            // A down LAG member degrades the port; a down port is an outage.
            status = status.min(if i.port_channel.is_some() { CheckStatus::Warn } else { CheckStatus::Crit });
        }
        let member = i.port_channel.as_deref().map(|pc| format!(" (member of {pc})")).unwrap_or_default();
        details.push(format!("{} {}: {} {}{member}", short(device), i.name, i.link_status, i.speed));
    }
    let summary = if down == 0 {
        format!("All {} port(s) up.", data.interfaces.len())
    } else {
        format!("{down} of {} port(s) down.", data.interfaces.len())
    };
    check("ports", status, summary, details)
}

fn optics_check(data: &PortData) -> HealthCheck {
    let mut status = CheckStatus::Ok;
    let mut details = Vec::new();
    let mut measured = 0;
    for (device, o) in &data.optics {
        if !o.dom_supported || o.lanes.is_empty() {
            continue;
        }
        measured += 1;
        let (min_bad, min_warn, max_warn, max_bad) = crate::format::optic_rx_spec(&o.media_type);
        for lane in &o.lanes {
            let Some(rx) = lane.rx_power_dbm else { continue };
            let lane_status = if rx < min_bad || rx > max_bad {
                CheckStatus::Crit
            } else if rx < min_warn || rx > max_warn {
                CheckStatus::Warn
            } else {
                continue;
            };
            status = status.min(lane_status);
            details.push(format!(
                "{} {} lane {}: Rx {rx:.1} dBm ({} expects {min_warn:.1} to {max_warn:.1})",
                short(device),
                o.name,
                lane.lane,
                o.media_type
            ));
        }
    }
    let summary = match (measured, status) {
        (0, _) => return check("optics", CheckStatus::Info, "No transceiver readings.", vec![]),
        (_, CheckStatus::Ok) => format!("Light levels in range on {measured} transceiver(s)."),
        _ => "Light levels out of range.".to_string(),
    };
    check("optics", status, summary, details)
}

fn macs_check(data: &PortData) -> HealthCheck {
    let mut by_port: BTreeMap<(String, String), Vec<&str>> = BTreeMap::new();
    for (device, m) in &data.macs {
        by_port.entry((short(device).to_string(), m.interface.clone())).or_default().push(&m.mac_address);
    }
    let details: Vec<String> =
        by_port.iter().map(|((d, i), macs)| format!("{d} {i}: {}", macs.join(", "))).collect();
    let any_up = data.interfaces.iter().any(|(_, i)| is_link_up(&i.link_status));
    let total: usize = by_port.values().map(Vec::len).sum();
    match (total, any_up) {
        (0, true) => check("macs", CheckStatus::Warn, "No MAC learned on the peering LAN.", details),
        (0, false) => check("macs", CheckStatus::Info, "No MAC learned.", details),
        (n, _) => check("macs", CheckStatus::Ok, format!("{n} MAC(s) learned on the peering LAN."), details),
    }
}

fn sessions_check(s: &lg_types::routing::BgpSessions) -> HealthCheck {
    let Some(p) = s.parity.first() else {
        return check("sessions", CheckStatus::Info, "No route server data.", vec![]);
    };
    let (status, summary) = match p.parity.status {
        ParityStatus::Ok => (CheckStatus::Ok, "Route server sessions up and in agreement.".to_string()),
        ParityStatus::PrefixMismatch => (CheckStatus::Warn, "Route servers receive different route counts.".to_string()),
        ParityStatus::RedundancyBroken => (CheckStatus::Crit, "Sessions differ between route servers.".to_string()),
        ParityStatus::NotPeered => (CheckStatus::Warn, "Not peered with any route server.".to_string()),
    };
    let mut details = p.parity.issues.clone();
    details.extend(s.sessions.iter().map(|x| {
        format!("{} {} {}: {} received, {} filtered", x.source, x.address, x.state, x.received, x.filtered)
    }));
    check("sessions", status, summary, details)
}

fn filtered_check(r: &lg_types::routing::BgpRoutes) -> HealthCheck {
    let total: usize = r.by_source.iter().map(|s| s.total).sum();
    if total == 0 {
        return check("routes", CheckStatus::Ok, "No filtered routes.", vec![]);
    }
    let details = r
        .by_source
        .iter()
        .filter(|s| s.total > 0)
        .map(|s| {
            let mut reasons: BTreeMap<&str, usize> = BTreeMap::new();
            for route in &s.routes {
                for reason in &route.reject_reasons {
                    *reasons.entry(reason.as_str()).or_default() += 1;
                }
            }
            let reasons: Vec<String> = reasons.iter().map(|(r, n)| format!("{r} ({n})")).collect();
            format!("{}: {} filtered — {}", s.source, s.total, reasons.join(", "))
        })
        .collect();
    check(
        "routes",
        CheckStatus::Warn,
        format!("Routes filtered by the route servers ('show bgp routes AS{} filtered').", r.asn),
        details,
    )
}
