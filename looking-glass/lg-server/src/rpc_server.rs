use std::convert::Infallible;
use std::sync::Arc;

use axum::{
    extract::{Path, Query, Request, State},
    http::StatusCode,
    middleware::{self, Next},
    response::{
        sse::{Event, Sse},
        IntoResponse, Json, Response,
    },
    routing::{get, post},
    Router,
};
use futures::stream::{self, Stream, StreamExt};
use tokio_stream::wrappers::ReceiverStream;

use lg_types::rpc::{DeviceResultEvent, ErrorEvent, ExecuteRequest, ServiceInfo, StreamEndEvent, StreamLineEvent};
use looking_glass::participants::PortClass;
use looking_glass::service::{self, LookingGlass};
use looking_glass::structured::DeviceOutput;

/// Shared state for the RPC server.
pub struct RpcState {
    pub lg: Arc<LookingGlass>,
    pub rpc_secret: String,
}

type St = State<Arc<RpcState>>;

/// Build the axum router for the RPC server. Every route requires the
/// `X-RPC-Secret` header.
pub fn router(state: Arc<RpcState>) -> Router {
    // The public NetBox exports must never serve the empty pre-fetch snapshot:
    // a just-restarted lg-server would otherwise hand PeeringDB an IX-F export
    // with no members, or the website an empty participants/locations page.
    let netbox_exports = Router::new()
        .route("/rpc/v1/participants.json", get(ixf_member_export))
        .route("/rpc/v1/participants-table", get(participants_table))
        .route("/rpc/v1/sites", get(sites))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_netbox_loaded));

    Router::new()
        .route("/rpc/v1/execute", post(execute))
        .route("/rpc/v1/metrics", post(metrics))
        .route("/rpc/v1/service-info", get(service_info))
        .route("/rpc/v1/participants", get(participants_list))
        .route("/rpc/v1/peering-vlans", get(peering_vlans))
        .route("/rpc/v1/participants/{asn}", get(participant_detail))
        .route("/rpc/v1/participant-ports", get(participant_ports))
        .route("/rpc/v1/ix-ip-assignments", get(ix_ip_assignments))
        .route("/rpc/v1/discovered-neighbors", get(discovered_neighbors))
        .route("/rpc/v1/lan-events", get(lan_events))
        .route("/rpc/v1/lan-events/{id}", get(lan_event_detail))
        .route("/rpc/v1/lan-events/{id}/pcap", get(lan_event_pcap))
        .route("/rpc/v1/netbox/status", get(netbox_status))
        .route("/rpc/v1/device-cache/status", get(device_cache_status))
        .route("/rpc/v1/peeringdb-cache", get(peeringdb_cache))
        .merge(netbox_exports)
        .route_layer(middleware::from_fn_with_state(state.clone(), require_secret))
        .with_state(state)
}

/// Reject requests without the right `X-RPC-Secret` header.
async fn require_secret(State(state): St, request: Request, next: Next) -> Response {
    match request.headers().get("X-RPC-Secret") {
        Some(val) if val.as_bytes() == state.rpc_secret.as_bytes() => next.run(request).await,
        _ => (StatusCode::UNAUTHORIZED, "invalid or missing X-RPC-Secret").into_response(),
    }
}

async fn require_netbox_loaded(State(state): St, request: Request, next: Next) -> Response {
    if state.lg.netbox_status.load().last_success.is_some() {
        next.run(request).await
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "NetBox data not loaded yet").into_response()
    }
}

/// POST /rpc/v1/metrics — time-series metrics from Prometheus.
///
/// Authorization (port/ASN ownership, admin for infrastructure) is decided
/// in `looking_glass::metrics`; the caller's identity comes from lg-http.
/// Errors are plain text: 403 denied, 400 bad request, 429 rate limited,
/// 502 Prometheus failure, 503 not configured.
async fn metrics(
    State(state): St,
    Json(req): Json<lg_types::metrics::MetricsRequest>,
) -> impl IntoResponse {
    use looking_glass::metrics::MetricsError;
    let Some(svc) = state.lg.metrics.as_ref() else {
        return (StatusCode::SERVICE_UNAVAILABLE, "metrics are not configured").into_response();
    };
    let _guard = match state.lg.rate_limiter.acquire(&req.rate_key).await {
        Ok(g) => g,
        Err(e) => return (StatusCode::TOO_MANY_REQUESTS, e.to_string()).into_response(),
    };
    match svc.run(&state.lg, req).await {
        Ok(report) => Json(report).into_response(),
        Err(e) => {
            let code = match &e {
                MetricsError::Denied(_) => StatusCode::FORBIDDEN,
                MetricsError::BadRequest(_) => StatusCode::BAD_REQUEST,
                MetricsError::Backend(_) => StatusCode::BAD_GATEWAY,
            };
            if code == StatusCode::BAD_GATEWAY {
                tracing::warn!(error = %e, "metrics query failed");
            }
            (code, e.to_string()).into_response()
        }
    }
}

/// One SSE event with a JSON payload.
fn sse(event: &str, data: &impl serde::Serialize) -> Result<Event, Infallible> {
    Ok(Event::default().event(event).json_data(data).expect("RPC events serialize"))
}

fn done() -> Result<Event, Infallible> {
    Ok(Event::default().event("done").data("{}"))
}

/// POST /rpc/v1/execute — execute a command, streaming results as SSE:
/// `result` per device (or `stream_line`s then `stream_end` for a live
/// stream), an `error` if the command was refused, then `done`.
async fn execute(State(state): St, Json(req): Json<ExecuteRequest>) -> Response {
    let svc_req = service::Request { command: req.command, identity: req.identity, rate_key: req.rate_key };
    let results = match state.lg.execute(svc_req).await {
        Ok(r) => r,
        Err(e) => {
            let code = match &e {
                service::Error::PolicyDenied(_) => "policy_denied",
                service::Error::RateLimited(_) => "rate_limited",
                service::Error::DeviceError(_) => "device_error",
                service::Error::BadRequest(_) => "bad_request",
                service::Error::Unavailable(_) => "unavailable",
            };
            let err = ErrorEvent { code: code.to_string(), message: e.to_string() };
            return Sse::new(stream::iter([sse("error", &err), done()])).into_response();
        }
    };

    let (tx, rx) = tokio::sync::mpsc::channel(64);
    tokio::spawn(async move {
        for result in results {
            let device = result.device;
            let mut events: std::pin::Pin<Box<dyn Stream<Item = _> + Send>> = match result.output {
                DeviceOutput::Stream(lines) => {
                    let end = sse("stream_end", &StreamEndEvent { device: device.clone() });
                    Box::pin(
                        ReceiverStream::new(lines)
                            .map(move |line| sse("stream_line", &StreamLineEvent { device: device.clone(), line }))
                            .chain(stream::once(async { end })),
                    )
                }
                DeviceOutput::Data(output) => {
                    let ev = DeviceResultEvent { device, success: result.success, output };
                    Box::pin(stream::once(async move { sse("result", &ev) }))
                }
            };
            while let Some(ev) = events.next().await {
                if tx.send(ev).await.is_err() {
                    return; // client went away
                }
            }
        }
        let _ = tx.send(done()).await;
    });
    Sse::new(ReceiverStream::new(rx)).into_response()
}

/// GET /rpc/v1/service-info
async fn service_info(
    State(state): St,
) -> impl IntoResponse {
    let info = ServiceInfo {
        name: state.lg.service_name.clone(),
        admin_group: state.lg.admin_group().to_string(),
        device_count: state.lg.device_count(),
    };
    Json(info).into_response()
}

/// GET /rpc/v1/participants — flat list of NetBox participants
async fn participants_list(
    State(state): St,
) -> impl IntoResponse {
    let nb_participants = state.lg.netbox_participants.load();
    Json(serde_json::to_value(&**nb_participants).unwrap_or_default()).into_response()
}

/// GET /rpc/v1/participants.json — IX-F Member Export
async fn ixf_member_export(
    State(state): St,
) -> impl IntoResponse {
    let ixp_data = state.lg.ixp_data.load();
    let nb_participants = state.lg.netbox_participants.load();
    Json(looking_glass::ixf::build_ixf_export(&ixp_data, &nb_participants)).into_response()
}

/// GET /rpc/v1/participants-table — per-port participant list (sfmix.org/participants/)
async fn participants_table(
    State(state): St,
) -> impl IntoResponse {
    let ixp_data = state.lg.ixp_data.load();
    let nb_participants = state.lg.netbox_participants.load();
    Json(looking_glass::participants_table::build_participants_table(&ixp_data, &nb_participants)).into_response()
}

/// GET /rpc/v1/sites — SFMIX sites (NetBox Sites with a site_id), by site_id
async fn sites(
    State(state): St,
) -> impl IntoResponse {
    let ixp_data = state.lg.ixp_data.load();
    Json(serde_json::json!({ "sites": ixp_data.sites })).into_response()
}

/// GET /rpc/v1/peering-vlans — IXP peering-LAN VLANs (with dot1q VIDs)
async fn peering_vlans(
    State(state): St,
) -> impl IntoResponse {
    let ixp_data = state.lg.ixp_data.load();
    Json(serde_json::json!({ "vlans": ixp_data.vlans })).into_response()
}

/// GET /rpc/v1/participants/{asn} — participant detail
async fn participant_detail(
    State(state): St,
    Path(asn): Path<u32>,
) -> impl IntoResponse {
    let nb_participants = state.lg.netbox_participants.load();
    match nb_participants.iter().find(|p| p.asn == asn) {
        Some(p) => Json(serde_json::to_value(p).unwrap_or_default()).into_response(),
        None => (StatusCode::NOT_FOUND, "participant not found").into_response(),
    }
}

/// GET /rpc/v1/participant-ports — all participant (device, interface, asn, name) tuples
async fn participant_ports(
    State(state): St,
) -> impl IntoResponse {
    let port_map = state.lg.port_map.load();
    let participants = state.lg.participants();
    let mut entries: Vec<serde_json::Value> = port_map
        .iter()
        .filter_map(|((device, interface), class)| {
            if let PortClass::Participant { asn } = class {
                let name = participants
                    .get(*asn)
                    .map(|p| p.name.clone())
                    .unwrap_or_default();
                Some(serde_json::json!({
                    "device": device,
                    "interface": interface,
                    "asn": asn,
                    "name": name,
                }))
            } else {
                None
            }
        })
        .collect();
    entries.sort_by(|a, b| {
        a["asn"].as_u64().cmp(&b["asn"].as_u64())
            .then(a["device"].as_str().cmp(&b["device"].as_str()))
            .then(a["interface"].as_str().cmp(&b["interface"].as_str()))
    });
    Json(entries).into_response()
}

/// Optional `?asn=` filter for assignment/neighbor listings. `?unassigned=true`
/// (discovered-neighbors only) narrows to IPs not in the NetBox assignment set.
#[derive(serde::Deserialize)]
struct AsnFilter {
    asn: Option<u32>,
    #[serde(default)]
    unassigned: Option<bool>,
}

/// GET /rpc/v1/ix-ip-assignments — flat list of assigned IX IPs with tenant/ASN.
///
/// Sourced from the NetBox participant cache. Consumed internally by
/// lg-neighborhood-watch (to know which IPs to solicit) and proxied publicly by
/// lg-http. `?asn=` narrows to one participant.
async fn ix_ip_assignments(
    State(state): St,
    Query(filter): Query<AsnFilter>,
) -> impl IntoResponse {
    let nb_participants = state.lg.netbox_participants.load();
    let mut entries: Vec<serde_json::Value> = nb_participants
        .iter()
        .filter(|p| filter.asn.is_none_or(|a| p.asn == a))
        .flat_map(|p| {
            p.ip_addresses.iter().map(move |ip| {
                serde_json::json!({
                    "ip": ip.address,
                    "family": ip.family,
                    "asn": p.asn,
                    "tenant_name": p.name,
                    "status": ip.status,
                })
            })
        })
        .collect();
    entries.sort_by(|a, b| {
        a["ip"].as_str().cmp(&b["ip"].as_str())
    });
    Json(entries).into_response()
}

/// GET /rpc/v1/discovered-neighbors — ARP/NDP neighbors heard on the IX fabric.
///
/// Accumulated from the lg-neighborhood-watch sensor. `?asn=` narrows to one
/// participant's IPs.
async fn discovered_neighbors(
    State(state): St,
    Query(filter): Query<AsnFilter>,
) -> impl IntoResponse {
    let cache = state.lg.discovered.load();
    // `unassigned=true` takes precedence: return only IPs not in the assignment
    // set (a participant mis-bound to an invalid/disallowed address). These have
    // no ASN, so the `?asn=` filter alone could never surface them.
    let keep: Box<dyn Fn(&looking_glass::structured::DiscoveredNeighbor) -> bool> = match (filter.unassigned, filter.asn) {
        (Some(true), _) => Box::new(|n| !n.assigned),
        (_, Some(asn)) => Box::new(move |n| n.asn == Some(asn)),
        _ => return Json(serde_json::to_value(&**cache).unwrap_or_default()).into_response(),
    };
    let filtered: Vec<_> = cache.neighbors.iter().filter(|n| keep(n)).cloned().collect();
    Json(serde_json::json!({
        "neighbors": filtered,
        "fetched_at": cache.fetched_at,
        "last_error": cache.last_error,
    }))
    .into_response()
}

/// Run a SQLite query on the anomaly store off the tokio workers. The store
/// sits behind a std::sync::Mutex, and a contended/slow query must never stall
/// a worker (and, in turn, the front-end's ability to accept connections).
/// `what` labels the error responses.
async fn blocking<T: Send + 'static>(
    store: &Arc<looking_glass::anomaly::AnomalyStore>,
    what: &str,
    f: impl FnOnce(&looking_glass::anomaly::AnomalyStore) -> anyhow::Result<T> + Send + 'static,
) -> Result<T, Response> {
    let store = Arc::clone(store);
    match tokio::task::spawn_blocking(move || f(&store)).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err((StatusCode::INTERNAL_SERVER_ERROR, format!("{what} query failed: {e}")).into_response()),
        Err(e) => Err((StatusCode::INTERNAL_SERVER_ERROR, format!("{what} task failed: {e}")).into_response()),
    }
}

/// Query filter for the LAN-event listing.
#[derive(serde::Deserialize)]
struct LanEventFilter {
    asn: Option<u32>,
    ip: Option<String>,
    mac: Option<String>,
    kind: Option<String>,
    protocol: Option<String>,
    /// `1`/`true`: only events whose liveness window has not lapsed.
    active: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
}

/// GET /rpc/v1/lan-events — durable LAN events (ND anomalies + LAN-hygiene
/// detections), newest-first. `?asn=`/`?ip=`/`?mac=`/`?kind=`/`?protocol=`
/// narrow, `?active=1` keeps only live events; `?limit=`/`?offset=` page
/// (default 200/0, limit capped at 1000).
async fn lan_events(
    State(state): St,
    Query(filter): Query<LanEventFilter>,
) -> impl IntoResponse {
    let Some(store) = state.lg.anomaly.as_ref() else {
        // Recording not configured: present an empty, well-formed result.
        return Json(serde_json::json!({ "events": [] })).into_response();
    };
    let limit = filter.limit.unwrap_or(200).clamp(1, 1000);
    let offset = filter.offset.unwrap_or(0).max(0);
    let active_only = matches!(filter.active.as_deref(), Some("1") | Some("true"));
    let events = blocking(store, "event", move |store| {
        store.list_events(
            &looking_glass::anomaly::EventFilter {
                asn: filter.asn,
                ip: filter.ip.as_deref(),
                mac: filter.mac.as_deref(),
                kind: filter.kind.as_deref(),
                protocol: filter.protocol.as_deref(),
                active_only,
                limit,
                offset,
            },
            chrono::Utc::now(),
        )
    })
    .await;
    match events {
        Ok(events) => Json(serde_json::json!({ "events": events })).into_response(),
        Err(resp) => resp,
    }
}

/// GET /rpc/v1/lan-events/{id} — one LAN event by UUID.
async fn lan_event_detail(State(state): St, Path(id): Path<String>) -> Response {
    let Some(store) = state.lg.anomaly.as_ref() else {
        return (StatusCode::NOT_FOUND, "anomaly recording not configured").into_response();
    };
    match blocking(store, "anomaly", move |store| store.get_event(&id, chrono::Utc::now())).await {
        Ok(Some(event)) => Json(event).into_response(),
        Ok(None) => (StatusCode::NOT_FOUND, "event not found").into_response(),
        Err(resp) => resp,
    }
}

/// GET /rpc/v1/lan-events/{id}/pcap — the event's evidence pcap. A hygiene
/// (`bum_protocol`) event carries its small pcap inline and is served from the
/// store; an ND event resolves its `evidence_id` and proxies (streaming) the
/// sensor's `GET /evidence/{evidence_id}`.
async fn lan_event_pcap(State(state): St, Path(id): Path<String>) -> Response {
    let Some(store) = state.lg.anomaly.as_ref() else {
        return (StatusCode::NOT_FOUND, "anomaly recording not configured").into_response();
    };
    let ev = match blocking(store, "anomaly", move |store| store.get_event(&id, chrono::Utc::now())).await {
        Ok(Some(ev)) => ev,
        Ok(None) => return (StatusCode::NOT_FOUND, "event not found").into_response(),
        Err(resp) => return resp,
    };
    if ev.has_evidence {
        let id = ev.id.clone();
        return match blocking(store, "evidence", move |store| store.evidence_pcap(&id)).await {
            Ok(Some(bytes)) => ([("content-type", "application/vnd.tcpdump.pcap")], bytes).into_response(),
            Ok(None) => (StatusCode::NOT_FOUND, "no evidence captured for this event").into_response(),
            Err(resp) => resp,
        };
    }
    let evidence_id = match ev.evidence_id {
        Some(eid) => eid,
        None => return (StatusCode::NOT_FOUND, "no evidence captured for this event").into_response(),
    };
    let Some(sensor_url) = state.lg.anomaly_sensor_url.as_ref() else {
        return (StatusCode::NOT_FOUND, "sensor not configured").into_response();
    };
    let url = format!("{}/evidence/{}", sensor_url.trim_end_matches('/'), evidence_id);
    let client = reqwest::Client::new();
    match client.get(&url).send().await {
        Ok(resp) if resp.status().is_success() => {
            let body = axum::body::Body::from_stream(resp.bytes_stream());
            (
                [("content-type", "application/vnd.tcpdump.pcap")],
                body,
            )
                .into_response()
        }
        Ok(resp) => (
            StatusCode::BAD_GATEWAY,
            format!("sensor returned {} for evidence {evidence_id}", resp.status()),
        )
            .into_response(),
        Err(e) => (StatusCode::BAD_GATEWAY, format!("fetching evidence from sensor: {e}")).into_response(),
    }
}

/// GET /rpc/v1/device-cache/status — per-device background cache freshness
async fn device_cache_status(
    State(state): St,
) -> impl IntoResponse {
    let cache = state.lg.device_state_cache.load();
    let poll_interval_secs = state.lg.device_cache_cfg.poll_interval_secs;
    let mut entries: Vec<serde_json::Value> = cache
        .iter()
        .map(|(device, dc)| {
            serde_json::json!({
                "device": device,
                "poll_interval_secs": poll_interval_secs,
                "interfaces":      { "age_secs": dc.interfaces_at.map(|t| t.elapsed().as_secs()),      "count": dc.interfaces.len() },
                "lldp_neighbors":  { "age_secs": dc.lldp_at.map(|t| t.elapsed().as_secs()),            "count": dc.lldp_neighbors.len() },
                "mac_table":       { "age_secs": dc.mac_at.map(|t| t.elapsed().as_secs()),              "count": dc.mac_table.len() },
                "optics":          { "age_secs": dc.optics_at.map(|t| t.elapsed().as_secs()),           "count": dc.optics.len() },
                "optics_inventory":{ "age_secs": dc.optics_inventory_at.map(|t| t.elapsed().as_secs()), "count": dc.optics_inventory.len() },
                "arp_table":       { "age_secs": dc.arp_at.map(|t| t.elapsed().as_secs()),              "count": dc.arp_table.len() },
                "ipv6_neighbors":  { "age_secs": dc.ipv6_neighbors_at.map(|t| t.elapsed().as_secs()),   "count": dc.ipv6_neighbors.len() },
                "last_error": dc.last_error,
            })
        })
        .collect();
    entries.sort_by(|a, b| {
        a["device"].as_str().unwrap_or("").cmp(b["device"].as_str().unwrap_or(""))
    });
    Json(entries).into_response()
}

/// GET /rpc/v1/peeringdb-cache — PeeringDB network cache
async fn peeringdb_cache(
    State(state): St,
) -> impl IntoResponse {
    let cache = state.lg.peeringdb_cache.load();
    Json(serde_json::to_value(&**cache).unwrap_or_default()).into_response()
}

/// GET /rpc/v1/netbox/status — NetBox cache health
async fn netbox_status(
    State(state): St,
) -> impl IntoResponse {
    let status = state.lg.netbox_status.load();
    Json(serde_json::json!({
        "configured": status.configured,
        "participant_count": status.participant_count,
        "peering_port_count": status.peering_port_count,
        "core_port_count": status.core_port_count,
        "port_map_size": status.port_map_size,
        "age_secs": status.age_secs(),
        "last_error": status.last_error,
        "refresh_interval_secs": status.refresh_interval_secs,
        "url": status.url,
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    const SECRET: &str = "s3cret";

    fn app() -> (Router, Arc<LookingGlass>) {
        let cfg: looking_glass::config::Config =
            serde_yaml::from_str("service: {name: Test LG}\nrpc: {}\n").unwrap();
        let lg = Arc::new(LookingGlass::from_config(&cfg));
        let state = Arc::new(RpcState { lg: lg.clone(), rpc_secret: SECRET.into() });
        (router(state), lg)
    }

    fn get(path: &str, secret: Option<&str>) -> Request {
        let mut req = axum::http::Request::get(path);
        if let Some(s) = secret {
            req = req.header("X-RPC-Secret", s);
        }
        req.body(Body::empty()).unwrap()
    }

    async fn body(resp: Response) -> String {
        String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap()
    }

    #[tokio::test]
    async fn every_route_requires_the_secret() {
        let (app, _) = app();
        for path in ["/rpc/v1/service-info", "/rpc/v1/participants.json", "/rpc/v1/netbox/status"] {
            for secret in [None, Some("wrong")] {
                let resp = app.clone().oneshot(get(path, secret)).await.unwrap();
                assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{path} {secret:?}");
            }
        }
        let resp = app.oneshot(get("/rpc/v1/service-info", Some(SECRET))).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let info: ServiceInfo = serde_json::from_str(&body(resp).await).unwrap();
        assert_eq!((info.name.as_str(), info.device_count), ("Test LG", 0));
    }

    #[tokio::test]
    async fn public_exports_wait_for_netbox() {
        let (app, lg) = app();
        for path in ["/rpc/v1/participants.json", "/rpc/v1/participants-table", "/rpc/v1/sites"] {
            let resp = app.clone().oneshot(get(path, Some(SECRET))).await.unwrap();
            assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE, "{path}");
        }
        // Other NetBox-backed routes answer from the empty snapshot.
        let resp = app.clone().oneshot(get("/rpc/v1/peering-vlans", Some(SECRET))).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let empty = looking_glass::netbox::NetboxFetchResult {
            participants: vec![],
            core_ports: vec![],
            admin_ports: vec![],
            encapsulated_ports: vec![],
            ixp_data: Default::default(),
        };
        lg.apply_netbox(empty, &Default::default());
        let resp = app.oneshot(get("/rpc/v1/sites", Some(SECRET))).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(body(resp).await, r#"{"sites":[]}"#);
    }

    fn execute_req(command: looking_glass::command::Command) -> Request {
        let req = ExecuteRequest {
            command,
            identity: looking_glass::identity::Identity::anonymous(),
            rate_key: "test".into(),
        };
        axum::http::Request::post("/rpc/v1/execute")
            .header("X-RPC-Secret", SECRET)
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&req).unwrap()))
            .unwrap()
    }

    #[tokio::test]
    async fn execute_streams_result_then_done() {
        use looking_glass::command::{Command, Resource};
        let (app, _) = app();
        let resp = app.clone().oneshot(execute_req(Command::show(Resource::PeeringVlans))).await.unwrap();
        let text = body(resp).await;
        let events: Vec<&str> = text.lines().filter_map(|l| l.strip_prefix("event: ")).collect();
        assert_eq!(events, ["result", "done"], "{text}");
        assert!(text.contains(r#""device":"local""#), "{text}");

        // A refused command is an `error` event, still followed by `done`.
        let bad = Command { target: Some("nope".into()), ..Command::show(Resource::ParticipantDetail) };
        let text = body(app.oneshot(execute_req(bad)).await.unwrap()).await;
        let events: Vec<&str> = text.lines().filter_map(|l| l.strip_prefix("event: ")).collect();
        assert_eq!(events, ["error", "done"], "{text}");
        assert!(text.contains(r#""code":"bad_request""#), "{text}");
    }

    /// A stand-in Alice that records every path it is asked for.
    async fn fake_alice() -> (String, Arc<std::sync::Mutex<Vec<String>>>) {
        use axum::extract::RawQuery;
        use serde_json::json;
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let status = json!({"neighbors": {"initialized": true, "sources": {
            "rs-a": {"last_refresh": "2027-01-01T00:00:00Z", "state": "READY", "initialized": true},
            "rs-b": {"last_refresh": "2027-01-01T00:00:00Z", "state": "READY", "initialized": true}}},
            "routes": {"initialized": true, "sources": {
            "rs-a": {"last_refresh": "2027-01-01T00:00:00Z", "state": "READY", "initialized": true},
            "rs-b": {"last_refresh": "2027-01-01T00:00:00Z", "state": "READY", "initialized": true}}}});
        let neighbor = |rs: &str, state: &str| json!({"address": "203.0.113.10", "asn": 64501, "state": state,
            "description": "Example Peer", "routes_received": 10, "routes_filtered": 1, "routes_accepted": 9,
            "uptime": 0, "routeserver_id": rs});
        let neighbors = json!([neighbor("rs-a", "up"), neighbor("rs-b", "Active")]);
        let route = json!({"network": "192.0.2.0/24", "state": "imported", "bgp": {"as_path": [64501]},
            "neighbor": neighbor("rs-a", "up"), "routeserver": {"id": "rs-a"}});
        let (st, nb) = (status.clone(), neighbors.clone());
        let app = Router::new()
            .route("/api/v1/routeservers", axum::routing::get(|| async {
                Json(json!({"routeservers": [{"id": "rs-a", "name": "A", "type": "bird"},
                                             {"id": "rs-b", "name": "B", "type": "openbgpd"}]}))
            }))
            .route("/api/v1/config", axum::routing::get(|| async { Json(json!({"bgp_communities": {}, "reject_reasons": {}})) }))
            .route("/api/v1/lookup/neighbors", axum::routing::get(move |RawQuery(q): RawQuery| {
                let (st, nb) = (st.clone(), nb.clone());
                async move {
                    let neighbors = if q.is_some() { nb } else { json!([]) };
                    Json(json!({"api": {"store_status": st}, "neighbors": neighbors}))
                }
            }))
            .route("/api/v1/routeservers/{id}/neighbors", axum::routing::get(move |Path(id): Path<String>| {
                let nb = neighbors.clone();
                async move {
                    let own: Vec<_> = nb.as_array().unwrap().iter().filter(|n| n["routeserver_id"] == id.as_str()).cloned().collect();
                    Json(json!({"api": {}, "neighbors": own}))
                }
            }))
            .route("/api/v1/lookup/prefix", axum::routing::get(move || {
                let (st, route) = (status.clone(), route.clone());
                async move {
                    Json(json!({"api": {"store_status": st},
                        "imported": {"routes": [route], "pagination": {"total_results": 1}},
                        "filtered": {"routes": [], "pagination": {"total_results": 0}}}))
                }
            }));
        let record = seen.clone();
        let app = app.layer(middleware::from_fn(move |req: Request, next: Next| {
            record.lock().unwrap().push(req.uri().path().to_string());
            next.run(req)
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (url, seen)
    }

    #[tokio::test]
    async fn routing_reads_only_alice_store_endpoints() {
        use looking_glass::command::{Command, Resource};
        let (url, seen) = fake_alice().await;
        let cfg: looking_glass::config::Config = serde_yaml::from_str(&format!(
            "service: {{name: Test LG}}\nrpc: {{}}\nalice: {{url: \"{url}\", route_servers: [rs-a, rs-b]}}\n"
        ))
        .unwrap();
        let lg = Arc::new(LookingGlass::from_config(&cfg));
        let app = router(Arc::new(RpcState { lg, rpc_secret: SECRET.into() }));

        let asn = |r: Resource| Command { filter_asn: Some(64501), ..Command::show(r) };
        let lookup = Command { target: Some("192.0.2.77".into()), ..Command::show(Resource::RouteLookupDetail) };
        let commands = [
            (lookup, "192.0.2.0/24"),
            (asn(Resource::BgpSessions), "redundancy_broken"),
            (Command::show(Resource::BgpSessionsDown), r#""state":"Active""#),
            (Command::show(Resource::BgpSessionsMismatch), r#""view":"mismatch""#),
            (asn(Resource::BgpRoutes), r#""total":1"#),
            (asn(Resource::BgpRoutesFiltered), r#""state":"filtered""#),
        ];
        for (command, expect) in commands {
            let what = format!("{:?}", command.resource);
            let text = body(app.clone().oneshot(execute_req(command)).await.unwrap()).await;
            assert!(text.contains("event: result") && text.contains(expect), "{what}: {text}");
        }
        let seen = seen.lock().unwrap();
        assert!(seen.iter().any(|p| p == "/api/v1/routeservers/rs-a/neighbors"), "{seen:?}");
        for path in seen.iter() {
            assert!(looking_glass::alice::is_allowed(path), "asked Alice for {path}");
        }
    }

    #[tokio::test]
    async fn routing_without_alice_is_unavailable() {
        use looking_glass::command::{Command, Resource};
        let (app, _) = app();
        let cmd = Command { filter_asn: Some(64501), ..Command::show(Resource::BgpSessions) };
        let text = body(app.oneshot(execute_req(cmd)).await.unwrap()).await;
        assert!(text.contains(r#""code":"unavailable""#), "{text}");
    }
}
