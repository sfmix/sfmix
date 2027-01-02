//! Routing answers: routes, BGP sessions and health checks, built by
//! lg-server from Alice's store (design doc 004, "Routing Backend").
//!
//! Communities stay numeric here ("0:64497", "64500:1000:1"). Their names
//! travel next to them in `community_names`, so machine consumers keep the
//! numbers and the text renderer can show words.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Freshness of one Alice source, from the store status of the answer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SourceStatus {
    /// Alice source id, e.g. "rs-linux".
    pub id: String,
    /// Display name from Alice's config.
    pub name: String,
    /// Last completed refresh of the store. `None` when Alice has no status
    /// for the source.
    pub last_refresh: Option<DateTime<Utc>>,
    /// Alice's state: READY, BUSY (refreshing) or ERROR.
    pub state: String,
    /// False when the source is missing from Alice, never loaded, failed its
    /// last refresh, or stored an incomplete dump.
    pub ok: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteState {
    Imported,
    Filtered,
}

/// One route as a route server or collector holds it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Route {
    pub network: String,
    /// Alice source id.
    pub source: String,
    pub state: RouteState,
    pub neighbor_asn: u32,
    pub neighbor_address: String,
    pub neighbor_description: String,
    pub as_path: Vec<u32>,
    pub next_hop: String,
    pub origin: String,
    pub local_pref: u32,
    pub med: u32,
    /// Standard communities, "a:b".
    pub communities: Vec<String>,
    /// Large communities, "a:b:c".
    pub large_communities: Vec<String>,
    /// Extended communities, "type:a:b".
    pub ext_communities: Vec<String>,
    /// RPKI origin validation as tagged by the route server: "valid",
    /// "invalid", "unknown" or "not checked". `None` when untagged.
    pub rpki: Option<String>,
    /// Why a filtered route was rejected, in words.
    pub reject_reasons: Vec<String>,
}

/// `show route <prefix>`: the routes covering an address or prefix.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RouteLookup {
    pub query: String,
    /// Most specific network first.
    pub routes: Vec<Route>,
    /// Routes matched in Alice; more than `routes.len()` when Alice's page
    /// was full.
    pub total: usize,
    /// Print communities and the other per-route attributes.
    pub detail: bool,
    /// The sources that were searched.
    pub sources: Vec<SourceStatus>,
    /// Names of the communities that appear in `routes`.
    pub community_names: BTreeMap<String, String>,
}

/// One BGP session of a route server or collector.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BgpSession {
    /// Alice source id.
    pub source: String,
    pub address: String,
    pub asn: u32,
    pub description: String,
    /// As the platform reports it ("up", "established", "active", ...).
    pub state: String,
    pub up: bool,
    pub received: u64,
    /// Imported routes. OpenBGPD reports none through Alice, so on OpenBGPD
    /// this is received minus filtered.
    pub accepted: u64,
    pub filtered: u64,
    pub uptime_secs: u64,
    pub last_error: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParityStatus {
    /// Up on one route server, missing or down on another.
    RedundancyBroken,
    /// No session on any route server.
    NotPeered,
    /// Up everywhere, received counts disagree.
    PrefixMismatch,
    Ok,
}

/// How one network's sessions compare across the route servers.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Parity {
    pub status: ParityStatus,
    pub issues: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionView {
    /// Every session of one network, on every source.
    Asn,
    /// Route server sessions that are not up.
    Down,
    /// Networks whose sessions differ between route servers.
    Mismatch,
}

/// Parity of one network, with its name.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NetworkParity {
    pub asn: u32,
    pub name: String,
    pub parity: Parity,
}

/// `show bgp sessions ...`
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BgpSessions {
    pub view: SessionView,
    /// The network of the `asn` view.
    pub asn: Option<u32>,
    pub sessions: Vec<BgpSession>,
    /// `asn` view: that network's parity (when it peers with the route
    /// servers). `mismatch` view: every network that differs.
    pub parity: Vec<NetworkParity>,
    pub sources: Vec<SourceStatus>,
}

/// The routes of one network on one source.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SourceRoutes {
    pub source: String,
    /// All matching routes in Alice; `routes` holds the first page.
    pub total: usize,
    pub routes: Vec<Route>,
}

/// `show bgp routes <asn> [filtered]`
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BgpRoutes {
    pub asn: u32,
    pub state: RouteState,
    pub by_source: Vec<SourceRoutes>,
    pub sources: Vec<SourceStatus>,
    pub community_names: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Crit,
    Warn,
    Ok,
    /// Nothing to judge, e.g. no data.
    Info,
    /// Only the network's own users and admins may see this part.
    Hidden,
}

/// One part of a health check.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HealthCheck {
    /// "ports", "optics", "macs", "lan", "sessions", "routes".
    pub area: String,
    pub status: CheckStatus,
    pub summary: String,
    pub details: Vec<String>,
}

/// `show health <asn>`: problems first.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HealthReport {
    pub asn: u32,
    pub name: String,
    pub checks: Vec<HealthCheck>,
    pub sources: Vec<SourceStatus>,
}
