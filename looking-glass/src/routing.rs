//! Routing answers built from Alice (design doc 004, "Routing Backend"):
//! route lookups, a network's routes, BGP sessions and route server parity.
//! Nothing is cached here; Alice's store is the one cache.

use std::net::IpAddr;

use thiserror::Error;

use lg_types::routing::{
    BgpRoutes, BgpSession, BgpSessions, NetworkParity, Parity, ParityStatus, Route, RouteLookup, RouteState,
    SessionView, SourceRoutes, SourceStatus,
};

use crate::alice::{self, AliceClient, AliceError, AliceSource, StoreStatus};

#[derive(Debug, Error)]
pub enum RoutingError {
    #[error("routing data is unavailable: {0}")]
    Alice(#[from] AliceError),
    #[error("{0}")]
    BadRequest(String),
}

type Res<T> = Result<T, RoutingError>;

/// The received-count tolerance of the portal's parity check: a difference
/// counts only when it is more than `MIN_DELTA` and more than `PCT` of the
/// larger count.
const PARITY_MIN_DELTA: u64 = 2;
const PARITY_PCT: f64 = 0.10;

/// A network that is expected to peer with the route servers, for the
/// `mismatch` view.
pub struct ParityCandidate {
    pub asn: u32,
    pub name: String,
}

/// Parse `query` as an address or a prefix in CIDR notation.
pub fn parse_route_query(query: &str) -> Option<String> {
    let (addr, len) = match query.split_once('/') {
        Some((a, l)) => (a, Some(l)),
        None => (query, None),
    };
    let ip: IpAddr = addr.parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    match len {
        None => Some(ip.to_string()),
        Some(l) => {
            let l: u8 = l.parse().ok()?;
            (l <= max).then(|| format!("{ip}/{l}"))
        }
    }
}

fn prefix_len(network: &str) -> u8 {
    network.split_once('/').and_then(|(_, l)| l.parse().ok()).unwrap_or(0)
}

fn is_v6(address: &str) -> bool {
    address.contains(':')
}

fn af_label(v6: bool) -> &'static str {
    if v6 {
        "IPv6"
    } else {
        "IPv4"
    }
}

impl AliceClient {
    /// The route servers, or every source when none are configured.
    fn default_sources(&self, all: &[AliceSource]) -> Vec<String> {
        if self.route_servers.is_empty() {
            all.iter().map(|s| s.id.clone()).collect()
        } else {
            self.route_servers.clone()
        }
    }

    /// Resolve a source the caller named (the collector, say).
    fn named_source(&self, name: &str, all: &[AliceSource]) -> Res<String> {
        all.iter().find(|s| s.id == name).map(|s| s.id.clone()).ok_or_else(|| {
            let ids: Vec<&str> = all.iter().map(|s| s.id.as_str()).collect();
            RoutingError::BadRequest(format!("unknown source {name}; sources: {}", ids.join(", ")))
        })
    }

    /// `show route <prefix>`: the routes on the route servers (or on
    /// `source`) whose network contains `query`, most specific first.
    pub async fn route_lookup(&self, query: &str, source: Option<&str>, detail: bool) -> Res<RouteLookup> {
        let q = parse_route_query(query)
            .ok_or_else(|| RoutingError::BadRequest(format!("not an IP address or prefix: {query}")))?;
        let (all, names) = tokio::try_join!(self.sources(), self.names())?;
        let ids = match source {
            Some(name) => vec![self.named_source(name, &all)?],
            None => self.default_sources(&all),
        };
        let a = self.covering(&q, &ids, &names).await?;
        let total = a.imported_total + a.filtered_total;
        let mut routes: Vec<Route> = a.imported.into_iter().chain(a.filtered).collect();
        let order = |id: &str| ids.iter().position(|s| s == id).unwrap_or(usize::MAX);
        routes.sort_by(|x, y| {
            prefix_len(&y.network)
                .cmp(&prefix_len(&x.network))
                .then_with(|| x.network.cmp(&y.network))
                .then_with(|| order(&x.source).cmp(&order(&y.source)))
                .then_with(|| (x.state == RouteState::Filtered).cmp(&(y.state == RouteState::Filtered)))
                .then_with(|| x.neighbor_asn.cmp(&y.neighbor_asn))
                .then_with(|| x.neighbor_address.cmp(&y.neighbor_address))
        });
        Ok(RouteLookup {
            query: q,
            community_names: if detail { alice::community_names(&routes, &names) } else { Default::default() },
            routes,
            total,
            detail,
            sources: a.status.statuses(&ids, &all),
        })
    }

    /// `show bgp routes <asn> [filtered]`: the network's routes on each
    /// route server.
    pub async fn bgp_routes(&self, asn: u32, state: RouteState) -> Res<BgpRoutes> {
        let (all, names) = tokio::try_join!(self.sources(), self.names())?;
        let ids = self.default_sources(&all);
        let answers = futures::future::try_join_all(ids.iter().map(|id| self.routes_of(asn, id, &names))).await?;
        let mut status = StoreStatus::default();
        let mut by_source = Vec::new();
        for (id, a) in ids.iter().zip(answers) {
            let (total, routes) = match state {
                RouteState::Imported => (a.imported_total, a.imported),
                RouteState::Filtered => (a.filtered_total, a.filtered),
            };
            by_source.push(SourceRoutes { source: id.clone(), total, routes });
            status.sources.extend(a.status.sources);
        }
        let community_names = alice::community_names(by_source.iter().flat_map(|s| &s.routes), &names);
        Ok(BgpRoutes { asn, state, by_source, sources: status.statuses(&ids, &all), community_names })
    }

    /// `show bgp sessions <asn>`: the network's sessions on every source,
    /// and their parity across the route servers.
    pub async fn bgp_sessions(&self, asn: u32, name: &str) -> Res<BgpSessions> {
        let all = self.sources().await?;
        let a = self.sessions_of(asn, &all).await?;
        let rs = self.default_sources(&all);
        let mut ids = rs.clone();
        for s in &a.sessions {
            if !ids.contains(&s.source) {
                ids.push(s.source.clone());
            }
        }
        let mut sessions = a.sessions;
        sort_sessions(&mut sessions, &ids);
        let parity = NetworkParity { asn, name: name.to_string(), parity: parity(&sessions, &rs, &all) };
        Ok(BgpSessions {
            view: SessionView::Asn,
            asn: Some(asn),
            sessions,
            parity: vec![parity],
            sources: a.status.statuses(&ids, &all),
        })
    }

    /// Every session of the route servers whose data Alice has loaded, with
    /// the route servers' freshness.
    async fn route_server_sessions(&self) -> Res<(Vec<BgpSession>, Vec<String>, Vec<SourceStatus>, Vec<AliceSource>)> {
        let (all, status) = tokio::try_join!(self.sources(), self.neighbors_status())?;
        let rs = self.default_sources(&all);
        let loaded: Vec<&String> = rs.iter().filter(|id| status.is_loaded(id)).collect();
        let per_source = futures::future::try_join_all(loaded.iter().map(|id| self.sessions_at(id, &all))).await?;
        let mut sessions: Vec<BgpSession> = per_source.into_iter().flatten().collect();
        sort_sessions(&mut sessions, &rs);
        let sources = status.statuses(&rs, &all);
        Ok((sessions, rs, sources, all))
    }

    /// `show bgp sessions down`: route server sessions that are not up.
    pub async fn bgp_sessions_down(&self) -> Res<BgpSessions> {
        let (sessions, _, sources, _) = self.route_server_sessions().await?;
        let sessions = sessions.into_iter().filter(|s| !s.up).collect();
        Ok(BgpSessions { view: SessionView::Down, asn: None, sessions, parity: Vec::new(), sources })
    }

    /// `show bgp sessions mismatch`: the `candidates` whose sessions differ
    /// between route servers (broken redundancy first).
    pub async fn bgp_sessions_mismatch(&self, candidates: &[ParityCandidate]) -> Res<BgpSessions> {
        let (sessions, rs, sources, all) = self.route_server_sessions().await?;
        // A route server whose data is not loaded would read as "no session".
        if sources.iter().any(|s| !s.ok) {
            return Ok(BgpSessions { view: SessionView::Mismatch, asn: None, sessions: vec![], parity: vec![], sources });
        }
        let mut parity: Vec<NetworkParity> = candidates
            .iter()
            .filter_map(|c| {
                let own: Vec<BgpSession> = sessions.iter().filter(|s| s.asn == c.asn).cloned().collect();
                let p = self::parity(&own, &rs, &all);
                matches!(p.status, ParityStatus::RedundancyBroken | ParityStatus::PrefixMismatch)
                    .then(|| NetworkParity { asn: c.asn, name: c.name.clone(), parity: p })
            })
            .collect();
        parity.sort_by_key(|p| (p.parity.status, p.asn));
        let asns: Vec<u32> = parity.iter().map(|p| p.asn).collect();
        let sessions = sessions.into_iter().filter(|s| asns.contains(&s.asn)).collect();
        Ok(BgpSessions { view: SessionView::Mismatch, asn: None, sessions, parity, sources })
    }
}

/// Route servers first (in `ids` order), then by network, IPv4 first.
fn sort_sessions(sessions: &mut [BgpSession], ids: &[String]) {
    let order = |id: &str| ids.iter().position(|s| s == id).unwrap_or(usize::MAX);
    sessions.sort_by(|a, b| {
        order(&a.source)
            .cmp(&order(&b.source))
            .then_with(|| a.asn.cmp(&b.asn))
            .then_with(|| is_v6(&a.address).cmp(&is_v6(&b.address)))
            .then_with(|| a.address.cmp(&b.address))
    });
}

/// Compare one network's sessions across the route servers `rs`, as the
/// portal does (`_compute_rs_parity`). Sessions on other sources are
/// ignored. Only the address families the network peers in are compared.
pub fn parity(sessions: &[BgpSession], rs: &[String], all: &[AliceSource]) -> Parity {
    let name = |id: &str| all.iter().find(|s| s.id == id).map_or_else(|| id.to_string(), |s| s.name.clone());
    let on_rs: Vec<&BgpSession> = sessions.iter().filter(|s| rs.contains(&s.source)).collect();
    let mut afs: Vec<bool> = on_rs.iter().map(|s| is_v6(&s.address)).collect();
    afs.sort_unstable();
    afs.dedup();
    if afs.is_empty() {
        return Parity { status: ParityStatus::NotPeered, issues: vec!["Not peered with any route server.".into()] };
    }
    let find = |id: &str, v6: bool| on_rs.iter().find(|s| s.source == id && is_v6(&s.address) == v6).copied();

    // Up on one route server, missing or down on another. An address family
    // down everywhere is an outage, not lost redundancy.
    let mut issues = Vec::new();
    for &v6 in &afs {
        if !rs.iter().any(|id| find(id, v6).is_some_and(|s| s.up)) {
            continue;
        }
        for id in rs {
            match find(id, v6) {
                Some(s) if s.up => {}
                Some(s) => issues.push(format!("{} session with {} is {}.", af_label(v6), name(id), s.state)),
                None => issues.push(format!("No {} session with {}.", af_label(v6), name(id))),
            }
        }
    }
    if !issues.is_empty() {
        return Parity { status: ParityStatus::RedundancyBroken, issues };
    }

    // Received, not accepted: OpenBGPD reports no accepted count.
    for &v6 in &afs {
        let counts: Vec<u64> = rs.iter().filter_map(|id| find(id, v6)).map(|s| s.received).collect();
        if let (Some(&lo), Some(&hi)) = (counts.iter().min(), counts.iter().max()) {
            let delta = hi - lo;
            if counts.len() >= 2 && delta > PARITY_MIN_DELTA && delta as f64 > PARITY_PCT * hi as f64 {
                issues.push(format!("{} received-prefix counts differ across route servers ({lo} vs {hi}).", af_label(v6)));
            }
        }
    }
    let status = if issues.is_empty() { ParityStatus::Ok } else { ParityStatus::PrefixMismatch };
    Parity { status, issues }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all() -> Vec<AliceSource> {
        serde_json::from_value(serde_json::json!([
            {"id": "rs-a", "name": "Route Server A", "type": "bird"},
            {"id": "rs-b", "name": "Route Server B", "type": "openbgpd"},
            {"id": "collector", "name": "Collector", "type": "openbgpd"},
        ]))
        .unwrap()
    }

    fn rs() -> Vec<String> {
        vec!["rs-a".into(), "rs-b".into()]
    }

    fn s(source: &str, address: &str, up: bool, received: u64) -> BgpSession {
        BgpSession {
            source: source.into(),
            address: address.into(),
            asn: 64501,
            description: "Example Peer".into(),
            state: if up { "up".into() } else { "Active".into() },
            up,
            received,
            accepted: received,
            filtered: 0,
            uptime_secs: 0,
            last_error: String::new(),
        }
    }

    #[test]
    fn parity_ok_when_both_route_servers_agree() {
        let p = parity(&[s("rs-a", "192.0.2.1", true, 100), s("rs-b", "192.0.2.1", true, 98)], &rs(), &all());
        assert_eq!(p.status, ParityStatus::Ok, "{:?}", p.issues);
    }

    #[test]
    fn parity_flags_a_session_up_on_one_only() {
        let p = parity(&[s("rs-a", "192.0.2.1", true, 100), s("rs-b", "192.0.2.1", false, 0)], &rs(), &all());
        assert_eq!(p.status, ParityStatus::RedundancyBroken);
        assert_eq!(p.issues, ["IPv4 session with Route Server B is Active."]);
        let p = parity(&[s("rs-a", "2001:db8::1", true, 10)], &rs(), &all());
        assert_eq!(p.issues, ["No IPv6 session with Route Server B."]);
    }

    #[test]
    fn parity_ignores_a_family_down_everywhere_and_other_sources() {
        let sessions = [
            s("rs-a", "192.0.2.1", true, 100),
            s("rs-b", "192.0.2.1", true, 100),
            s("rs-a", "2001:db8::1", false, 0),
            s("rs-b", "2001:db8::1", false, 0),
            s("collector", "192.0.2.1", false, 0),
        ];
        assert_eq!(parity(&sessions, &rs(), &all()).status, ParityStatus::Ok);
    }

    #[test]
    fn parity_flags_received_counts_beyond_the_tolerance() {
        let p = parity(&[s("rs-a", "192.0.2.1", true, 100), s("rs-b", "192.0.2.1", true, 80)], &rs(), &all());
        assert_eq!(p.status, ParityStatus::PrefixMismatch);
        assert_eq!(p.issues, ["IPv4 received-prefix counts differ across route servers (80 vs 100)."]);
        // 3 of 10: more than 2 and more than 10 %.
        let p = parity(&[s("rs-a", "192.0.2.1", true, 10), s("rs-b", "192.0.2.1", true, 7)], &rs(), &all());
        assert_eq!(p.status, ParityStatus::PrefixMismatch);
        // 2 is within the tolerance.
        let p = parity(&[s("rs-a", "192.0.2.1", true, 4), s("rs-b", "192.0.2.1", true, 2)], &rs(), &all());
        assert_eq!(p.status, ParityStatus::Ok);
    }

    #[test]
    fn parity_not_peered_without_route_server_sessions() {
        let p = parity(&[s("collector", "192.0.2.1", true, 5)], &rs(), &all());
        assert_eq!(p.status, ParityStatus::NotPeered);
    }

    #[test]
    fn route_queries_are_addresses_or_prefixes() {
        assert_eq!(parse_route_query("192.0.2.77").as_deref(), Some("192.0.2.77"));
        assert_eq!(parse_route_query("192.0.2.0/24").as_deref(), Some("192.0.2.0/24"));
        assert_eq!(parse_route_query("2001:db8::/32").as_deref(), Some("2001:db8::/32"));
        for bad in ["", "192.0.2", "192.0.2.0/33", "2001:db8::/129", "AS64500", "192.0.2.0/24&asns=1"] {
            assert_eq!(parse_route_query(bad), None, "{bad}");
        }
    }
}
