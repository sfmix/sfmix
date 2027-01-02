//! Alice-LG client: lg-server's only source of routing data (design doc 004,
//! "Routing Backend").
//!
//! Only endpoints Alice answers from its in-memory store are ever requested
//! (`ALLOWED`), so no looking glass query makes Alice ask a route server.
//! Platform differences (BIRD vs OpenBGPD) end here.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use thiserror::Error;
use tokio::sync::Semaphore;

use lg_types::routing::{BgpSession, Route, RouteState, SourceStatus};

use crate::config::AliceConfig;

/// Paths lg-server may request. The per-neighbor `/routes/*` endpoints
/// query a route server live and must never be added.
const ALLOWED: &[&str] = &[
    "/api/v1/lookup/prefix",
    "/api/v1/lookup/neighbors",
    "/api/v1/routeservers",
    "/api/v1/config",
];

/// Whether `path` is one Alice answers from its store: an `ALLOWED` path, or
/// `/api/v1/routeservers/<id>/neighbors`.
pub fn is_allowed(path: &str) -> bool {
    if ALLOWED.contains(&path) {
        return true;
    }
    matches!(
        path.strip_prefix("/api/v1/routeservers/").map(|rest| rest.split('/').collect::<Vec<_>>()).as_deref(),
        Some([id, "neighbors"]) if is_source_id(id)
    )
}

/// Alice source ids are config keys: a letter or digit, then letters,
/// digits, `-`, `_` or `.`.
pub fn is_source_id(s: &str) -> bool {
    s.len() <= 64
        && s.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

#[derive(Debug, Error)]
pub enum AliceError {
    #[error("Alice is unreachable: {0}")]
    Http(reqwest::Error),
    #[error("Alice did not answer in time")]
    Timeout,
    #[error("Alice answered {0}")]
    Status(reqwest::StatusCode),
    #[error("not an Alice store endpoint: {0}")]
    NotAllowed(String),
}

impl From<reqwest::Error> for AliceError {
    fn from(e: reqwest::Error) -> Self {
        if e.is_timeout() { Self::Timeout } else { Self::Http(e) }
    }
}

/// One source as Alice's config lists it.
#[derive(Debug, Clone, Deserialize)]
pub struct AliceSource {
    pub id: String,
    pub name: String,
    #[serde(rename = "type", default)]
    pub kind: String,
}

/// A store's status per source id, as every store answer carries it.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct StoreStatus {
    #[serde(default)]
    pub sources: HashMap<String, SourceState>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SourceState {
    pub last_refresh: Option<DateTime<Utc>>,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub initialized: bool,
    #[serde(default)]
    pub incomplete: bool,
}

impl StoreStatus {
    /// Freshness of `ids`, in that order, named from `sources`.
    pub fn statuses(&self, ids: &[String], sources: &[AliceSource]) -> Vec<SourceStatus> {
        ids.iter()
            .map(|id| {
                let name = sources.iter().find(|s| &s.id == id).map_or_else(|| id.clone(), |s| s.name.clone());
                match self.sources.get(id) {
                    Some(s) => SourceStatus {
                        id: id.clone(),
                        name,
                        last_refresh: s.last_refresh,
                        state: s.state.clone(),
                        ok: s.initialized && !s.incomplete && s.state != "ERROR",
                    },
                    None => SourceStatus { id: id.clone(), name, last_refresh: None, state: "MISSING".into(), ok: false },
                }
            })
            .collect()
    }

    /// Whether the store holds `id`'s data. Alice answers for a source it
    /// has not loaded by asking the route server, so such a source is skipped.
    pub fn is_loaded(&self, id: &str) -> bool {
        self.sources.get(id).is_some_and(|s| s.initialized)
    }
}

// ── Alice response shapes ───────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct Meta {
    #[serde(default)]
    store_status: StoreStatusMeta,
}

#[derive(Debug, Default, Deserialize)]
struct StoreStatusMeta {
    #[serde(default)]
    routes: Option<StoreStatus>,
    #[serde(default)]
    neighbors: Option<StoreStatus>,
}

#[derive(Debug, Deserialize)]
struct LookupResponse {
    api: Meta,
    imported: RoutesPage,
    filtered: RoutesPage,
}

#[derive(Debug, Deserialize)]
struct RoutesPage {
    #[serde(default)]
    routes: Vec<AliceRoute>,
    pagination: Pagination,
}

#[derive(Debug, Deserialize)]
struct Pagination {
    total_results: usize,
}

#[derive(Debug, Deserialize)]
struct AliceRoute {
    network: String,
    #[serde(default)]
    gateway: Option<String>,
    #[serde(default)]
    bgp: Option<AliceBgp>,
    state: String,
    neighbor: AliceNeighbor,
    routeserver: AliceRouteServerRef,
}

#[derive(Debug, Deserialize)]
struct AliceRouteServerRef {
    id: String,
}

#[derive(Debug, Default, Deserialize)]
struct AliceBgp {
    #[serde(default)]
    origin: Option<String>,
    #[serde(default)]
    as_path: Option<Vec<u32>>,
    #[serde(default)]
    next_hop: Option<String>,
    #[serde(default)]
    communities: Option<Vec<Vec<u32>>>,
    #[serde(default)]
    large_communities: Option<Vec<Vec<u32>>>,
    #[serde(default)]
    ext_communities: Option<Vec<Vec<serde_json::Value>>>,
    #[serde(default)]
    local_pref: Option<u32>,
    #[serde(default)]
    med: Option<u32>,
}

#[derive(Debug, Deserialize)]
struct AliceNeighbor {
    #[serde(default)]
    address: String,
    #[serde(default)]
    asn: u32,
    #[serde(default)]
    state: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    routes_received: u64,
    #[serde(default)]
    routes_filtered: u64,
    #[serde(default)]
    routes_accepted: u64,
    /// Go `time.Duration`: nanoseconds.
    #[serde(default)]
    uptime: u64,
    #[serde(default)]
    last_error: String,
    #[serde(default)]
    routeserver_id: String,
}

#[derive(Debug, Deserialize)]
struct NeighborsResponse {
    api: Meta,
    #[serde(default)]
    neighbors: Vec<AliceNeighbor>,
}

#[derive(Debug, Deserialize)]
struct RouteServersResponse {
    routeservers: Vec<AliceSource>,
}

/// The parts of Alice's `/config` the looking glass reads.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AliceConfigNames {
    #[serde(default)]
    pub bgp_communities: serde_json::Value,
    #[serde(default)]
    pub reject_reasons: serde_json::Value,
    #[serde(default)]
    pub rpki: Rpki,
}

/// The communities a route server tags each RPKI state with.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Rpki {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub valid: Vec<Vec<String>>,
    #[serde(default)]
    pub invalid: Vec<Vec<String>>,
    #[serde(default)]
    pub unknown: Vec<Vec<String>>,
    #[serde(default)]
    pub not_checked: Vec<Vec<String>>,
}

impl AliceConfigNames {
    /// The meaning of a community ("0:64497", "64500:1000:1"), from the
    /// `bgp_communities` tree: each part is a key, `*` matches any part, and
    /// `$n` in the text is replaced by part n.
    pub fn community_name(&self, community: &str) -> Option<String> {
        name_in_tree(&self.bgp_communities, community)
    }

    /// Why a route carrying `community` was rejected, if it is a reject code.
    pub fn reject_reason(&self, community: &str) -> Option<String> {
        name_in_tree(&self.reject_reasons, community)
    }

    /// RPKI state from a route's large communities.
    pub fn rpki_state(&self, large: &[String]) -> Option<String> {
        if !self.rpki.enabled {
            return None;
        }
        let states: [(&[Vec<String>], &str); 4] = [
            (&self.rpki.valid, "valid"),
            (&self.rpki.invalid, "invalid"),
            (&self.rpki.unknown, "unknown"),
            (&self.rpki.not_checked, "not checked"),
        ];
        large.iter().find_map(|c| {
            states
                .iter()
                .find(|(tags, _)| tags.iter().any(|t| t.join(":") == *c))
                .map(|(_, name)| name.to_string())
        })
    }
}

fn name_in_tree(tree: &serde_json::Value, community: &str) -> Option<String> {
    let parts: Vec<&str> = community.split(':').collect();
    let mut node = tree;
    for part in &parts {
        node = node.get(*part).or_else(|| node.get("*"))?;
    }
    let mut text = node.as_str()?.to_string();
    // Highest index first, so "$1" does not eat the start of "$10".
    for (i, part) in parts.iter().enumerate().rev() {
        text = text.replace(&format!("${i}"), part);
    }
    Some(text)
}

// ── Answers ─────────────────────────────────────────────────────────

/// Routes from a prefix lookup, with the routes store's status.
pub struct RoutesAnswer {
    pub imported: Vec<Route>,
    pub imported_total: usize,
    pub filtered: Vec<Route>,
    pub filtered_total: usize,
    pub status: StoreStatus,
}

/// Sessions with the neighbors store's status.
pub struct SessionsAnswer {
    pub sessions: Vec<BgpSession>,
    pub status: StoreStatus,
}

/// Alice HTTP client. At most `max_concurrent` requests run at once.
pub struct AliceClient {
    base: String,
    http: reqwest::Client,
    slots: Arc<Semaphore>,
    /// Alice source ids of the route servers. Other sources (collectors)
    /// are only searched when asked for by name.
    pub route_servers: Vec<String>,
}

impl AliceClient {
    pub fn new(cfg: &AliceConfig, max_concurrent: u32) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(cfg.timeout_secs))
            .user_agent("looking-glass")
            .build()
            .expect("reqwest client builds");
        Self {
            base: cfg.url.trim_end_matches('/').to_string(),
            http,
            slots: Arc::new(Semaphore::new(max_concurrent.max(1) as usize)),
            route_servers: cfg.route_servers.clone(),
        }
    }

    async fn get<T: DeserializeOwned>(&self, path: &str, query: &[(&str, String)]) -> Result<T, AliceError> {
        if !is_allowed(path) {
            return Err(AliceError::NotAllowed(path.to_string()));
        }
        let _slot = self.slots.acquire().await.expect("semaphore never closed");
        let resp = self.http.get(format!("{}{path}", self.base)).query(query).send().await?;
        if !resp.status().is_success() {
            return Err(AliceError::Status(resp.status()));
        }
        Ok(resp.json().await?)
    }

    /// Every source in Alice's config.
    pub async fn sources(&self) -> Result<Vec<AliceSource>, AliceError> {
        Ok(self.get::<RouteServersResponse>("/api/v1/routeservers", &[]).await?.routeservers)
    }

    /// Community names, reject reasons and RPKI tags.
    pub async fn names(&self) -> Result<AliceConfigNames, AliceError> {
        self.get("/api/v1/config", &[]).await
    }

    /// Routes on `sources` whose network contains `query` (an address or a
    /// prefix), using the covering mode of our Alice fork.
    pub async fn covering(
        &self,
        query: &str,
        sources: &[String],
        names: &AliceConfigNames,
    ) -> Result<RoutesAnswer, AliceError> {
        let q = [("q", query.to_string()), ("match", "covering".to_string()), ("sources", sources.join(","))];
        let resp: LookupResponse = self.get("/api/v1/lookup/prefix", &q).await?;
        Ok(routes_answer(resp, names))
    }

    /// `asn`'s routes on one source: the first page of imported and of
    /// filtered routes, with the totals.
    pub async fn routes_of(
        &self,
        asn: u32,
        source: &str,
        names: &AliceConfigNames,
    ) -> Result<RoutesAnswer, AliceError> {
        // `q` also matches neighbor descriptions; `asns` keeps only the
        // network's own sessions. Alice wants at least 4 characters.
        let q = [("q", format!("AS{asn:02}")), ("asns", asn.to_string()), ("sources", source.to_string())];
        let resp: LookupResponse = self.get("/api/v1/lookup/prefix", &q).await?;
        Ok(routes_answer(resp, names))
    }

    /// `asn`'s sessions on every source.
    pub async fn sessions_of(&self, asn: u32, kinds: &[AliceSource]) -> Result<SessionsAnswer, AliceError> {
        let resp: NeighborsResponse = self.get("/api/v1/lookup/neighbors", &[("asn", asn.to_string())]).await?;
        Ok(SessionsAnswer {
            sessions: resp.neighbors.into_iter().map(|n| session(n, None, kinds)).collect(),
            status: resp.api.store_status.neighbors.unwrap_or_default(),
        })
    }

    /// The neighbors store's status. A lookup without a filter matches no
    /// neighbor, so the answer is the status alone.
    pub async fn neighbors_status(&self) -> Result<StoreStatus, AliceError> {
        let resp: NeighborsResponse = self.get("/api/v1/lookup/neighbors", &[]).await?;
        Ok(resp.api.store_status.neighbors.unwrap_or_default())
    }

    /// Every session of one source. Only call this for a source the store
    /// has loaded (`StoreStatus::is_loaded`); otherwise Alice asks the
    /// route server.
    pub async fn sessions_at(&self, source: &str, kinds: &[AliceSource]) -> Result<Vec<BgpSession>, AliceError> {
        if !is_source_id(source) {
            return Err(AliceError::NotAllowed(source.to_string()));
        }
        let resp: NeighborsResponse = self.get(&format!("/api/v1/routeservers/{source}/neighbors"), &[]).await?;
        Ok(resp.neighbors.into_iter().map(|n| session(n, Some(source), kinds)).collect())
    }
}

fn routes_answer(resp: LookupResponse, names: &AliceConfigNames) -> RoutesAnswer {
    let convert = |routes: Vec<AliceRoute>| routes.into_iter().map(|r| route(r, names)).collect();
    RoutesAnswer {
        imported_total: resp.imported.pagination.total_results,
        imported: convert(resp.imported.routes),
        filtered_total: resp.filtered.pagination.total_results,
        filtered: convert(resp.filtered.routes),
        status: resp.api.store_status.routes.unwrap_or_default(),
    }
}

fn join(parts: &[u32]) -> String {
    parts.iter().map(u32::to_string).collect::<Vec<_>>().join(":")
}

fn route(r: AliceRoute, names: &AliceConfigNames) -> Route {
    let bgp = r.bgp.unwrap_or_default();
    let communities: Vec<String> = bgp.communities.unwrap_or_default().iter().map(|c| join(c)).collect();
    let large_communities: Vec<String> = bgp.large_communities.unwrap_or_default().iter().map(|c| join(c)).collect();
    let ext_communities = bgp
        .ext_communities
        .unwrap_or_default()
        .iter()
        .map(|c| {
            c.iter()
                .map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_string))
                .collect::<Vec<_>>()
                .join(":")
        })
        .collect();
    let state = if r.state == "filtered" { RouteState::Filtered } else { RouteState::Imported };
    let reject_reasons = if state == RouteState::Filtered {
        // The same code often comes as a standard and as a large community.
        let mut reasons: Vec<String> = Vec::new();
        for reason in communities.iter().chain(&large_communities).filter_map(|c| names.reject_reason(c)) {
            if !reasons.contains(&reason) {
                reasons.push(reason);
            }
        }
        reasons
    } else {
        Vec::new()
    };
    Route {
        rpki: names.rpki_state(&large_communities),
        network: r.network,
        source: r.routeserver.id,
        state,
        neighbor_asn: r.neighbor.asn,
        neighbor_address: r.neighbor.address,
        neighbor_description: r.neighbor.description,
        as_path: bgp.as_path.unwrap_or_default(),
        next_hop: bgp.next_hop.or(r.gateway).unwrap_or_default(),
        origin: bgp.origin.unwrap_or_default(),
        local_pref: bgp.local_pref.unwrap_or_default(),
        med: bgp.med.unwrap_or_default(),
        communities,
        large_communities,
        ext_communities,
        reject_reasons,
    }
}

/// Whether a session state counts as up: `up` on BIRD, `established` on
/// OpenBGPD.
pub fn is_up(state: &str) -> bool {
    matches!(state.to_ascii_lowercase().as_str(), "up" | "established")
}

fn session(n: AliceNeighbor, source: Option<&str>, kinds: &[AliceSource]) -> BgpSession {
    let source = source.map_or(n.routeserver_id, str::to_string);
    let openbgpd = kinds.iter().any(|k| k.id == source && k.kind == "openbgpd");
    BgpSession {
        up: is_up(&n.state),
        // OpenBGPD reports no accepted count through Alice.
        accepted: if openbgpd { n.routes_received.saturating_sub(n.routes_filtered) } else { n.routes_accepted },
        source,
        address: n.address,
        asn: n.asn,
        description: n.description,
        state: n.state,
        received: n.routes_received,
        filtered: n.routes_filtered,
        uptime_secs: n.uptime / 1_000_000_000,
        last_error: n.last_error,
    }
}

/// Names of the communities in `routes` that Alice knows.
pub fn community_names<'a>(routes: impl IntoIterator<Item = &'a Route>, names: &AliceConfigNames) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for r in routes {
        for c in r.communities.iter().chain(&r.large_communities) {
            if !out.contains_key(c) {
                if let Some(name) = names.community_name(c) {
                    out.insert(c.clone(), name);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_slow_answer_is_a_timeout() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        // Accept and never answer.
        let _held = tokio::spawn(async move { listener.accept().await });
        let http = reqwest::Client::builder().timeout(Duration::from_millis(100)).build().unwrap();
        let err = http.get(format!("http://{addr}/")).send().await.unwrap_err();
        assert!(matches!(AliceError::from(err), AliceError::Timeout));
    }

    #[test]
    fn only_store_endpoints_are_allowed() {
        for ok in [
            "/api/v1/lookup/prefix",
            "/api/v1/lookup/neighbors",
            "/api/v1/routeservers",
            "/api/v1/config",
            "/api/v1/routeservers/rs-linux/neighbors",
        ] {
            assert!(is_allowed(ok), "{ok}");
        }
        for live in [
            // These make Alice query a route server.
            "/api/v1/routeservers/rs-linux/neighbors/R1/routes/received",
            "/api/v1/routeservers/rs-linux/neighbors/R1/routes/filtered",
            "/api/v1/routeservers/rs-linux/neighbors/R1/routes/not-exported",
            "/api/v1/routeservers/rs-linux/status",
            "/api/v1/routeservers/../neighbors",
            "/api/v1/routeservers//neighbors",
            "/api/v1/status",
        ] {
            assert!(!is_allowed(live), "{live}");
        }
    }

    fn names() -> AliceConfigNames {
        serde_json::from_value(serde_json::json!({
            "bgp_communities": {
                "0": {"*": "Do not announce to AS$1"},
                "64500": {"*": "Announce to AS$1", "1000": {"1": "RPKI valid", "4": "RPKI invalid"}},
            },
            "reject_reasons": {"64500": {"65520": {"14": "RPKI Invalid route", "9": "Origin ASN not in IRRDB AS-SETs"}},
                               "65520": {"14": "RPKI Invalid route"}},
            "rpki": {"enabled": true, "valid": [["64500", "1000", "1"]], "invalid": [["64500", "1000", "4"]],
                     "unknown": [["64500", "1000", "2"]], "not_checked": [["64500", "1000", "3"]]},
        }))
        .unwrap()
    }

    #[test]
    fn community_names_come_from_the_tree() {
        let n = names();
        assert_eq!(n.community_name("0:64497").as_deref(), Some("Do not announce to AS64497"));
        assert_eq!(n.community_name("64500:64497").as_deref(), Some("Announce to AS64497"));
        assert_eq!(n.community_name("64500:1000:4").as_deref(), Some("RPKI invalid"));
        assert_eq!(n.community_name("64511:1"), None);
        assert_eq!(n.reject_reason("64500:65520:14").as_deref(), Some("RPKI Invalid route"));
        assert_eq!(n.reject_reason("64500:65520:99"), None);
        assert_eq!(n.rpki_state(&["64500:1000:4".into()]).as_deref(), Some("invalid"));
        assert_eq!(n.rpki_state(&["64511:1:1".into()]), None);
    }

    fn kinds() -> Vec<AliceSource> {
        serde_json::from_value(serde_json::json!([
            {"id": "rs-a", "name": "BIRD Route Server", "type": "bird"},
            {"id": "rs-b", "name": "OpenBGPD Route Server", "type": "openbgpd"},
        ]))
        .unwrap()
    }

    #[test]
    fn filtered_routes_carry_reject_reasons_and_rpki() {
        let resp: LookupResponse = serde_json::from_value(serde_json::json!({
            "api": {"store_status": {"routes": {"initialized": true, "sources": {
                "rs-a": {"last_refresh": "2027-01-01T00:00:00Z", "state": "READY", "initialized": true}}}}},
            "imported": {"routes": [], "pagination": {"total_results": 0}},
            "filtered": {"routes": [{
                "network": "192.0.2.0/24", "gateway": "203.0.113.10", "state": "filtered",
                "bgp": {"origin": "IGP", "as_path": [64501, 64511], "next_hop": "203.0.113.10",
                        "communities": [[0, 64497], [65520, 14]], "large_communities": [[64500, 1000, 4], [64500, 65520, 14]],
                        "ext_communities": [["rt", 64500, 1]], "local_pref": 100, "med": 0},
                "neighbor": {"address": "203.0.113.10", "asn": 64501, "state": "up", "description": "Example Peer"},
                "routeserver": {"id": "rs-a", "name": "BIRD Route Server"}}],
                "pagination": {"total_results": 1}},
        }))
        .unwrap();
        let a = routes_answer(resp, &names());
        let r = &a.filtered[0];
        assert_eq!(r.state, RouteState::Filtered);
        assert_eq!(r.communities, ["0:64497", "65520:14"]);
        assert_eq!(r.ext_communities, ["rt:64500:1"]);
        assert_eq!(r.rpki.as_deref(), Some("invalid"));
        assert_eq!(r.reject_reasons, ["RPKI Invalid route"]);
        assert!(a.status.is_loaded("rs-a"));
        let st = a.status.statuses(&["rs-a".into(), "rs-b".into()], &kinds());
        assert!(st[0].ok);
        assert_eq!((st[1].ok, st[1].state.as_str(), st[1].name.as_str()), (false, "MISSING", "OpenBGPD Route Server"));
    }

    #[test]
    fn sessions_normalize_state_and_openbgpd_accepted() {
        let n = |state: &str, rs: &str| AliceNeighbor {
            address: "203.0.113.10".into(),
            asn: 64501,
            state: state.into(),
            description: String::new(),
            routes_received: 27,
            routes_filtered: 1,
            routes_accepted: 0,
            uptime: 90 * 1_000_000_000,
            last_error: String::new(),
            routeserver_id: rs.into(),
        };
        let b = session(n("established", "rs-b"), None, &kinds());
        assert!(b.up);
        assert_eq!((b.accepted, b.uptime_secs), (26, 90));
        let a = session(n("up", "rs-a"), None, &kinds());
        assert!(a.up);
        assert_eq!(a.accepted, 0, "BIRD's own count is kept");
        assert!(!session(n("Active", "rs-a"), None, &kinds()).up);
    }
}
