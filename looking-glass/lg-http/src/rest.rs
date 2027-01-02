//! REST API: device commands go through lg-server's execute RPC, everything
//! else is a JSON passthrough of an lg-server RPC endpoint.

use axum::{
    extract::{Path, Query, State},
    http::{header, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post, MethodRouter},
    Extension, Json, Router,
};
use serde::{Deserialize, Serialize};

use lg_client::client::{ExecuteEvent, RpcClient};
use lg_types::routing::{BgpRoutes, BgpSessions, HealthReport, RouteLookup};
use lg_types::structured::OpticsInventoryEntry;
use looking_glass::command::{Command, Resource};
use looking_glass::config::OidcConfig;
use looking_glass::oidc::OidcClient;
use looking_glass::structured::{
    ArpEntry, CommandOutput, InterfaceDetail, InterfaceOptics, InterfaceStatus, LldpNeighbor, MacEntry,
};

use crate::auth::{self, Caller};

/// State shared across REST API handlers.
#[derive(Clone)]
pub struct HttpState {
    pub rpc: RpcClient,
    pub oidc_client: Option<OidcClient>,
    /// The `auth.oidc` config block, for the group prefix and the OAuth
    /// metadata this server advertises to MCP clients.
    pub oidc: Option<OidcConfig>,
}

impl HttpState {
    pub fn group_prefix(&self) -> String {
        self.oidc
            .as_ref()
            .map_or_else(looking_glass::config::default_group_prefix, |o| o.group_prefix.clone())
    }

    /// This server's public base URL (e.g. "https://lg.sfmix.org").
    pub fn resource_url(&self) -> Option<&str> {
        self.oidc.as_ref()?.resource_url.as_deref()
    }
}

/// Resolve the caller from the Bearer token and stash it for the handlers.
async fn auth_middleware(State(state): State<HttpState>, mut request: axum::extract::Request, next: Next) -> Response {
    let caller = auth::resolve_caller(request.headers(), &state.oidc_client, &state.group_prefix(), "REST").await;
    request.extensions_mut().insert(caller);
    next.run(request).await
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
struct ApiError {
    error: String,
}

type ApiErr = (StatusCode, Json<ApiError>);

fn api_err(status: StatusCode, msg: impl Into<String>) -> ApiErr {
    (status, Json(ApiError { error: msg.into() }))
}

// ---------------------------------------------------------------------------
// Device commands
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
struct DeviceResult<T> {
    device: String,
    success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<T>,
}

type Devices<T> = Result<Json<Vec<DeviceResult<T>>>, ApiErr>;

/// Execute a command via RPC and pull each device's payload out of its output.
async fn show<T: Serialize>(
    state: &HttpState,
    caller: Caller,
    command: Command,
    extract: impl Fn(CommandOutput) -> Option<T>,
) -> Devices<T> {
    let mut rx = state
        .rpc
        .execute(command, caller.identity, caller.rate_key)
        .await
        .map_err(|e| api_err(StatusCode::BAD_GATEWAY, e.to_string()))?;

    let mut results = Vec::new();
    while let Some(event) = rx.recv().await {
        match event {
            ExecuteEvent::Result(r) => results.push(DeviceResult {
                device: r.device,
                success: r.success,
                data: extract(r.output),
            }),
            ExecuteEvent::Error(e) => {
                let (status, msg) = match e.code.as_str() {
                    "policy_denied" => (StatusCode::FORBIDDEN, e.message),
                    "rate_limited" => (StatusCode::TOO_MANY_REQUESTS, format!("rate limited: {}", e.message)),
                    "bad_request" => (StatusCode::BAD_REQUEST, e.message),
                    "unavailable" => (StatusCode::SERVICE_UNAVAILABLE, e.message),
                    _ => (StatusCode::INTERNAL_SERVER_ERROR, e.message),
                };
                return Err(api_err(status, msg));
            }
            // None of the REST resources stream.
            ExecuteEvent::StreamLine(_) | ExecuteEvent::StreamEnd(_) => {}
        }
    }
    Ok(Json(results))
}

/// `|o| match o { CommandOutput::$variant(v) => Some(v), _ => None }`
macro_rules! payload {
    ($variant:ident) => {
        |o| match o {
            CommandOutput::$variant(v) => Some(v),
            _ => None,
        }
    };
}

#[derive(Debug, Deserialize)]
struct AsnFilterQuery {
    asn: Option<u32>,
    #[serde(default)]
    unassigned: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct MacTableQuery {
    vlan: Option<String>,
}

type St = State<HttpState>;
type Who = Extension<Caller>;

async fn get_interfaces_status(State(s): St, Extension(c): Who, Query(q): Query<AsnFilterQuery>) -> Devices<Vec<InterfaceStatus>> {
    let cmd = Command { filter_asn: q.asn, ..Command::show(Resource::InterfacesStatus) };
    show(&s, c, cmd, payload!(InterfacesStatus)).await
}

async fn get_interface_detail(State(s): St, Extension(c): Who, Path(name): Path<String>) -> Devices<InterfaceDetail> {
    let cmd = Command { target: Some(name), ..Command::show(Resource::InterfaceDetail) };
    show(&s, c, cmd, payload!(InterfaceDetail)).await
}

async fn get_optics(State(s): St, Extension(c): Who, Query(q): Query<AsnFilterQuery>) -> Devices<Vec<InterfaceOptics>> {
    let cmd = Command { filter_asn: q.asn, ..Command::show(Resource::Optics) };
    show(&s, c, cmd, payload!(Optics)).await
}

async fn get_optics_detail(State(s): St, Extension(c): Who, Path(name): Path<String>) -> Devices<Vec<InterfaceOptics>> {
    let cmd = Command { target: Some(name), ..Command::show(Resource::OpticsDetail) };
    show(&s, c, cmd, payload!(OpticsDetail)).await
}

async fn get_optics_inventory(State(s): St, Extension(c): Who) -> Devices<Vec<OpticsInventoryEntry>> {
    show(&s, c, Command::show(Resource::OpticsInventory), payload!(OpticsInventory)).await
}

async fn get_lldp_neighbors(State(s): St, Extension(c): Who) -> Devices<Vec<LldpNeighbor>> {
    show(&s, c, Command::show(Resource::LldpNeighbors), payload!(LldpNeighbors)).await
}

async fn get_mac_address_table(State(s): St, Extension(c): Who, Query(q): Query<MacTableQuery>) -> Devices<Vec<MacEntry>> {
    let cmd = Command { filter_vlan: q.vlan, ..Command::show(Resource::MacAddressTable) };
    show(&s, c, cmd, payload!(MacAddressTable)).await
}

async fn get_arp(State(s): St, Extension(c): Who) -> Devices<Vec<ArpEntry>> {
    show(&s, c, Command::show(Resource::Arp), payload!(Arp)).await
}

async fn get_ipv6_neighbors(State(s): St, Extension(c): Who) -> Devices<Vec<ArpEntry>> {
    show(&s, c, Command::show(Resource::IPv6Neighbors), payload!(IPv6Neighbors)).await
}

// ---------------------------------------------------------------------------
// Routing (Alice)
// ---------------------------------------------------------------------------

/// Run a routing command for a logged-in caller and return its one answer.
/// Routing needs a login on the API: Alice is closed to crawlers, and an open
/// routing API here would be the way around that (design doc 004).
async fn routing<T: Serialize>(
    state: &HttpState,
    caller: Caller,
    command: Command,
    extract: impl Fn(CommandOutput) -> Option<T>,
) -> Result<Json<T>, ApiErr> {
    if !caller.identity.authenticated {
        return Err(api_err(StatusCode::UNAUTHORIZED, "routing endpoints require a Bearer token"));
    }
    let Json(results) = show(state, caller, command, extract).await?;
    results
        .into_iter()
        .find_map(|r| r.data)
        .map(Json)
        .ok_or_else(|| api_err(StatusCode::BAD_GATEWAY, "no answer from lg-server"))
}

#[derive(Debug, Deserialize)]
struct RouteLookupQuery {
    q: String,
    source: Option<String>,
    #[serde(default)]
    detail: bool,
}

/// `?q=<address or prefix>`, optional `&source=<alice source>` and `&detail=true`.
async fn get_route_lookup(State(s): St, Extension(c): Who, Query(q): Query<RouteLookupQuery>) -> Result<Json<RouteLookup>, ApiErr> {
    let resource = if q.detail { Resource::RouteLookupDetail } else { Resource::RouteLookup };
    let cmd = Command { target: Some(q.q), device: q.source, ..Command::show(resource) };
    routing(&s, c, cmd, payload!(RouteLookup)).await
}

async fn get_bgp_sessions(State(s): St, Extension(c): Who, Path(asn): Path<u32>) -> Result<Json<BgpSessions>, ApiErr> {
    let cmd = Command { filter_asn: Some(asn), ..Command::show(Resource::BgpSessions) };
    routing(&s, c, cmd, payload!(BgpSessions)).await
}

async fn get_bgp_sessions_down(State(s): St, Extension(c): Who) -> Result<Json<BgpSessions>, ApiErr> {
    routing(&s, c, Command::show(Resource::BgpSessionsDown), payload!(BgpSessions)).await
}

async fn get_bgp_sessions_mismatch(State(s): St, Extension(c): Who) -> Result<Json<BgpSessions>, ApiErr> {
    routing(&s, c, Command::show(Resource::BgpSessionsMismatch), payload!(BgpSessions)).await
}

#[derive(Debug, Deserialize)]
struct BgpRoutesQuery {
    #[serde(default)]
    filtered: bool,
}

/// One network's routes per route server; `?filtered=true` for the rejected ones.
async fn get_bgp_routes(
    State(s): St,
    Extension(c): Who,
    Path(asn): Path<u32>,
    Query(q): Query<BgpRoutesQuery>,
) -> Result<Json<BgpRoutes>, ApiErr> {
    let resource = if q.filtered { Resource::BgpRoutesFiltered } else { Resource::BgpRoutes };
    routing(&s, c, Command { filter_asn: Some(asn), ..Command::show(resource) }, payload!(BgpRoutes)).await
}

async fn get_health(State(s): St, Extension(c): Who, Path(asn): Path<u32>) -> Result<Json<HealthReport>, ApiErr> {
    routing(&s, c, Command { filter_asn: Some(asn), ..Command::show(Resource::Health) }, payload!(Health)).await
}

// ---------------------------------------------------------------------------
// lg-server passthroughs
// ---------------------------------------------------------------------------

/// Proxy one lg-server JSON endpoint.
async fn proxy_json(state: &HttpState, rpc_path: &str) -> Response {
    match state.rpc.get_json(rpc_path).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => api_err(StatusCode::BAD_GATEWAY, e.to_string()).into_response(),
    }
}

/// GET route that proxies a fixed lg-server path.
fn proxy(rpc_path: &'static str) -> MethodRouter<HttpState> {
    get(move |State(s): St| async move { proxy_json(&s, rpc_path).await })
}

/// GET route for one of the public NetBox-derived exports. Anonymous and
/// cacheable for lg-server's NetBox refresh interval (300 s): everything in
/// them is already public (PeeringDB, IX-F, sfmix.org).
fn public_export(rpc_path: &'static str) -> MethodRouter<HttpState> {
    get(move |State(s): St| async move {
        let resp = proxy_json(&s, rpc_path).await;
        if resp.status().is_success() {
            ([(header::CACHE_CONTROL, "public, max-age=300")], resp).into_response()
        } else {
            resp
        }
    })
}

/// `path?k=v&...`, or just `path` with no params.
fn with_query(path: &str, params: &[String]) -> String {
    if params.is_empty() {
        path.to_string()
    } else {
        format!("{path}?{}", params.join("&"))
    }
}

async fn get_participant_detail(State(s): St, Path(asn): Path<u32>) -> Response {
    proxy_json(&s, &format!("/rpc/v1/participants/{asn}")).await
}

/// Flat IX IP assignment list. Public; `?asn=` filters.
async fn get_ix_ip_assignments(State(s): St, Query(q): Query<AsnFilterQuery>) -> Response {
    let params: Vec<String> = q.asn.map(|asn| format!("asn={asn}")).into_iter().collect();
    proxy_json(&s, &with_query("/rpc/v1/ix-ip-assignments", &params)).await
}

/// Discovered ARP/NDP neighbors. Public; `?asn=` filters, `?unassigned=true`
/// (which wins over `asn`) lists the ones on no assigned IP.
async fn get_discovered_neighbors(State(s): St, Query(q): Query<AsnFilterQuery>) -> Response {
    let params: Vec<String> = if q.unassigned == Some(true) {
        vec!["unassigned=true".into()]
    } else {
        q.asn.map(|asn| format!("asn={asn}")).into_iter().collect()
    };
    proxy_json(&s, &with_query("/rpc/v1/discovered-neighbors", &params)).await
}

#[derive(Debug, Deserialize)]
struct LanEventQuery {
    asn: Option<u32>,
    ip: Option<String>,
    mac: Option<String>,
    kind: Option<String>,
    protocol: Option<String>,
    active: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
}

/// lg-server query string for a LAN-events listing. The string filters are
/// all closed vocabularies (IP/MAC literals, catalog keys), so only
/// token-safe values are passed through and anything else is dropped.
fn lan_event_params(q: &LanEventQuery) -> Vec<String> {
    let safe = |v: &str| v.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '.' | '_' | '-'));
    let mut params: Vec<String> = q.asn.map(|asn| format!("asn={asn}")).into_iter().collect();
    for (name, value) in [
        ("ip", &q.ip),
        ("mac", &q.mac),
        ("kind", &q.kind),
        ("protocol", &q.protocol),
        ("active", &q.active),
    ] {
        if let Some(v) = value.as_deref().filter(|v| !v.is_empty() && safe(v)) {
            params.push(format!("{name}={v}"));
        }
    }
    params.extend(q.limit.map(|n| format!("limit={n}")));
    params.extend(q.offset.map(|n| format!("offset={n}")));
    params
}

/// LAN events (ND anomalies + LAN-hygiene detections). `?asn=`/`?ip=`/`?mac=`/
/// `?kind=`/`?protocol=` narrow, `?active=1` keeps only live events;
/// `?limit=`/`?offset=` page.
async fn get_lan_events(State(s): St, Query(q): Query<LanEventQuery>) -> Response {
    proxy_json(&s, &with_query("/rpc/v1/lan-events", &lan_event_params(&q))).await
}

async fn get_lan_event_detail(State(s): St, Path(id): Path<String>) -> Response {
    proxy_json(&s, &format!("/rpc/v1/lan-events/{id}")).await
}

/// Stream a LAN event's evidence pcap from lg-server (which serves it inline or
/// streams it from the sensor). Not buffered in memory.
async fn get_lan_event_pcap(State(s): St, Path(id): Path<String>) -> Response {
    match s.rpc.get_raw(&format!("/rpc/v1/lan-events/{id}/pcap")).await {
        Ok(resp) => (
            [
                ("content-type", "application/vnd.tcpdump.pcap".to_string()),
                ("content-disposition", format!("attachment; filename=\"lan-event-{id}.pcap\"")),
            ],
            axum::body::Body::from_stream(resp.bytes_stream()),
        )
            .into_response(),
        Err(e) => api_err(StatusCode::BAD_GATEWAY, e.to_string()).into_response(),
    }
}

// ---------------------------------------------------------------------------
// OAuth metadata for MCP clients
// ---------------------------------------------------------------------------

/// Scopes MCP clients should request. `offline_access` is what makes authentik
/// issue a refresh token, so clients can renew the 1h access token silently.
pub const OAUTH_SCOPES: &[&str] = &["openid", "email", "profile", "offline_access"];

/// Grants clients may use against authentik's token endpoint.
const OAUTH_GRANT_TYPES: &[&str] = &["authorization_code", "refresh_token"];

/// GET /.well-known/oauth-protected-resource (RFC 9728): tells MCP clients
/// where to obtain tokens. We advertise ourselves as the authorization server
/// since we proxy authentik's metadata and handle DCR.
async fn get_oauth_protected_resource(State(state): St, headers: axum::http::HeaderMap) -> Response {
    let Some(resource_url) = state.resource_url() else {
        return (StatusCode::NOT_FOUND, "OAuth not configured").into_response();
    };
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("localhost");
    Json(serde_json::json!({
        "resource": format!("https://{host}"),
        "authorization_servers": [resource_url],
        "scopes_supported": OAUTH_SCOPES,
        "bearer_methods_supported": ["header"],
    }))
    .into_response()
}

/// GET /.well-known/oauth-authorization-server (RFC 8414). lg-http acts as an
/// auth server proxy: authentik's real endpoints, plus a registration_endpoint
/// so MCP clients can do Dynamic Client Registration.
async fn get_oauth_authorization_server_metadata(State(state): St) -> Response {
    let Some(OidcConfig {
        resource_url: Some(resource_url),
        authorization_endpoint: Some(authorization_endpoint),
        token_endpoint: Some(token_endpoint),
        jwks_uri: Some(jwks_uri),
        ..
    }) = &state.oidc
    else {
        return (StatusCode::NOT_FOUND, "OAuth not configured").into_response();
    };
    Json(serde_json::json!({
        "issuer": resource_url,
        "authorization_endpoint": authorization_endpoint,
        "token_endpoint": token_endpoint,
        "jwks_uri": jwks_uri,
        "registration_endpoint": format!("{resource_url}/oauth/register"),
        "scopes_supported": OAUTH_SCOPES,
        "response_types_supported": ["code"],
        "grant_types_supported": OAUTH_GRANT_TYPES,
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
    }))
    .into_response()
}

/// POST /oauth/register — Dynamic Client Registration (RFC 7591).
/// authentik doesn't support DCR, so every client gets our shared public client_id.
async fn post_oauth_register(State(state): St, body: Option<Json<serde_json::Value>>) -> Response {
    let Some(client_id) = state.oidc.as_ref().and_then(|o| o.mcp_client_id.as_ref()) else {
        return (StatusCode::NOT_IMPLEMENTED, "DCR not configured").into_response();
    };
    // Echo back redirect_uris (RFC 7591 requires them in the response).
    let redirect_uris = body
        .as_ref()
        .and_then(|b| b.get("redirect_uris"))
        .cloned()
        .unwrap_or(serde_json::json!([]));
    let response = serde_json::json!({
        "client_id": client_id,
        "client_name": "Looking Glass",
        "token_endpoint_auth_method": "none",
        "grant_types": OAUTH_GRANT_TYPES,
        "response_types": ["code"],
        "redirect_uris": redirect_uris,
    });
    (StatusCode::CREATED, Json(response)).into_response()
}

pub fn router(state: HttpState) -> Router {
    let api_router = Router::new()
        .route("/api/v1/interfaces/status", get(get_interfaces_status))
        .route("/api/v1/interfaces/{name}", get(get_interface_detail))
        .route("/api/v1/optics", get(get_optics))
        .route("/api/v1/optics/inventory", get(get_optics_inventory))
        .route("/api/v1/optics/{name}", get(get_optics_detail))
        .route("/api/v1/lldp/neighbors", get(get_lldp_neighbors))
        .route("/api/v1/mac-address-table", get(get_mac_address_table))
        .route("/api/v1/arp", get(get_arp))
        .route("/api/v1/ipv6/neighbors", get(get_ipv6_neighbors))
        .route("/api/v1/routes/lookup", get(get_route_lookup))
        .route("/api/v1/bgp/sessions/down", get(get_bgp_sessions_down))
        .route("/api/v1/bgp/sessions/mismatch", get(get_bgp_sessions_mismatch))
        .route("/api/v1/bgp/sessions/{asn}", get(get_bgp_sessions))
        .route("/api/v1/bgp/routes/{asn}", get(get_bgp_routes))
        .route("/api/v1/health/{asn}", get(get_health))
        .route("/api/v1/participants", proxy("/rpc/v1/participants"))
        // IX-F Member Export; PeeringDB imports this.
        .route("/api/v1/participants.json", public_export("/rpc/v1/participants.json"))
        // Per-port participant list behind sfmix.org/participants/.
        .route("/api/v1/participants-table", public_export("/rpc/v1/participants-table"))
        // SFMIX sites behind sfmix.org/locations/.
        .route("/api/v1/sites", public_export("/rpc/v1/sites"))
        .route("/api/v1/peering-vlans", proxy("/rpc/v1/peering-vlans"))
        .route("/api/v1/participants/{asn}", get(get_participant_detail))
        .route("/api/v1/participant-ports", proxy("/rpc/v1/participant-ports"))
        .route("/api/v1/ix-ip-assignments", get(get_ix_ip_assignments))
        .route("/api/v1/discovered-neighbors", get(get_discovered_neighbors))
        .route("/api/v1/lan-events", get(get_lan_events))
        .route("/api/v1/lan-events/{id}", get(get_lan_event_detail))
        .route("/api/v1/lan-events/{id}/pcap", get(get_lan_event_pcap))
        .route("/api/v1/netbox/status", proxy("/rpc/v1/netbox/status"))
        .route("/api/v1/device-cache/status", proxy("/rpc/v1/device-cache/status"))
        .route("/api/v1/peeringdb-cache", proxy("/rpc/v1/peeringdb-cache"))
        .layer(middleware::from_fn_with_state(state.clone(), auth_middleware))
        .with_state(state.clone());

    Router::new()
        .route("/.well-known/oauth-protected-resource", get(get_oauth_protected_resource))
        .route("/.well-known/oauth-authorization-server", get(get_oauth_authorization_server_metadata))
        .route("/oauth/register", post(post_oauth_register))
        .with_state(state)
        .merge(api_router)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lan_event_params_drop_unsafe_values_and_keep_order() {
        let q = LanEventQuery {
            asn: Some(64500),
            ip: Some("2001:db8::1".into()),
            mac: Some("aa:bb&evil=1".into()),
            kind: Some(String::new()),
            protocol: Some("nd".into()),
            active: Some("1".into()),
            limit: Some(50),
            offset: None,
        };
        assert_eq!(
            with_query("/rpc/v1/lan-events", &lan_event_params(&q)),
            "/rpc/v1/lan-events?asn=64500&ip=2001:db8::1&protocol=nd&active=1&limit=50"
        );
    }

    #[test]
    fn with_query_omits_empty() {
        assert_eq!(with_query("/p", &[]), "/p");
        assert_eq!(with_query("/p", &["a=1".into(), "b=2".into()]), "/p?a=1&b=2");
    }
}
