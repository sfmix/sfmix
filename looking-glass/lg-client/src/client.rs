use std::time::Duration;

use anyhow::{anyhow, Result};
use lg_types::command::Command;
use lg_types::identity::Identity;
use lg_types::metrics::{MetricsReport, MetricsRequest};
use lg_types::rpc::{DeviceResultEvent, ErrorEvent, ExecuteRequest, ServiceInfo, StreamEndEvent, StreamLineEvent};
use serde::de::DeserializeOwned;
use tokio::sync::mpsc;
use tracing::{info, warn};

use crate::sse::{SseEvent, SseParser};

/// How long a frontend waits for lg-server's RPC listener at startup before
/// giving up and letting systemd restart it. lg-server binds RPC in about ten
/// seconds (the device-cache warm runs in the background), so this is headroom
/// for a slow NetBox fetch on lg-server's startup path.
const READY_TIMEOUT: Duration = Duration::from_secs(120);

/// Event emitted by the RPC client during command execution.
#[derive(Debug)]
// Short-lived channel event; boxing the larger Result variant isn't worth it.
#[allow(clippy::large_enum_variant)]
pub enum ExecuteEvent {
    /// A complete device result (non-streaming command output).
    Result(DeviceResultEvent),
    /// A single streaming line (ping/traceroute).
    StreamLine(StreamLineEvent),
    /// A device finished streaming.
    StreamEnd(StreamEndEvent),
    /// An error from the server.
    Error(ErrorEvent),
}

/// RPC client for communicating with lg-server.
#[derive(Clone)]
pub struct RpcClient {
    base_url: String,
    secret: String,
    http: reqwest::Client,
}

/// Turn a non-2xx response into an error carrying its status and body.
async fn check(resp: reqwest::Response, what: &str) -> Result<reqwest::Response> {
    if resp.status().is_success() {
        return Ok(resp);
    }
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    Err(anyhow!("RPC {what} failed: {status} {body}"))
}

impl RpcClient {
    pub fn new(base_url: &str, secret: &str) -> Self {
        // `connect_timeout` bounds only connection establishment, so it is safe
        // for the long-lived streaming `execute` path (which must not have a
        // whole-request timeout). Per-request read timeouts are applied on the
        // short JSON RPCs in `get_json` — a hung lg-server there must not pin the
        // request open indefinitely, since that ties up the TLS front-end's
        // connection slots and starves new handshakes.
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .build()
            .expect("building reqwest RPC client");
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            secret: secret.to_string(),
            http,
        }
    }

    /// Frontend startup: build a client whose shared secret comes from the
    /// `secret_env` environment variable, then wait for lg-server to answer.
    pub async fn connect(base_url: &str, secret_env: &str) -> Result<(Self, ServiceInfo)> {
        info!("Connecting to RPC backend at {base_url}");
        let secret = std::env::var(secret_env).unwrap_or_else(|_| {
            warn!("RPC secret env var '{secret_env}' not set");
            String::new()
        });
        let client = Self::new(base_url, &secret);
        let info = client.wait_for_ready(READY_TIMEOUT).await?;
        info!("Connected to {} ({} devices)", info.name, info.device_count);
        Ok((client, info))
    }

    fn get(&self, path: &str) -> reqwest::RequestBuilder {
        self.http.get(format!("{}{path}", self.base_url)).header("X-RPC-Secret", &self.secret)
    }

    fn post(&self, path: &str) -> reqwest::RequestBuilder {
        self.http.post(format!("{}{path}", self.base_url)).header("X-RPC-Secret", &self.secret)
    }

    /// Execute a command, returning a channel of SSE events.
    ///
    /// The channel closes when the server sends a `done` event or the
    /// connection drops.
    pub async fn execute(
        &self,
        command: Command,
        identity: Identity,
        rate_key: String,
    ) -> Result<mpsc::Receiver<ExecuteEvent>> {
        let req = ExecuteRequest { command, identity, rate_key };
        let resp = check(self.post("/rpc/v1/execute").json(&req).send().await?, "execute").await?;

        let (tx, rx) = mpsc::channel(64);
        tokio::spawn(async move {
            if let Err(e) = read_sse_stream(resp, tx).await {
                warn!("SSE stream error: {e}");
            }
        });
        Ok(rx)
    }

    /// Wait until lg-server is ready, retrying with backoff for up to `timeout`.
    pub async fn wait_for_ready(&self, timeout: Duration) -> Result<ServiceInfo> {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut delay = Duration::from_millis(200);
        loop {
            match self.service_info().await {
                Ok(info) => return Ok(info),
                Err(e) if tokio::time::Instant::now() >= deadline => {
                    return Err(e.context(format!("lg-server not ready after {}s", timeout.as_secs())));
                }
                Err(e) => {
                    info!("Waiting for lg-server to be ready: {e}");
                    tokio::time::sleep(delay).await;
                    delay = (delay * 2).min(Duration::from_secs(5));
                }
            }
        }
    }

    pub async fn service_info(&self) -> Result<ServiceInfo> {
        let resp = check(self.get("/rpc/v1/service-info").send().await?, "service_info").await?;
        Ok(resp.json().await?)
    }

    /// Generic GET that returns raw JSON (for proxying participants, netbox, etc.).
    pub async fn get_json(&self, path: &str) -> Result<serde_json::Value> {
        let resp = self.get(path).timeout(Duration::from_secs(15)).send().await?;
        Ok(check(resp, &format!("GET {path}")).await?.json().await?)
    }

    /// Generic GET returning the raw `reqwest::Response` for streaming binary
    /// bodies (e.g. evidence pcaps) without buffering them in memory.
    pub async fn get_raw(&self, path: &str) -> Result<reqwest::Response> {
        check(self.get(path).send().await?, &format!("GET {path}")).await
    }

    /// Query time-series metrics. `Ok(Err((status, message)))` carries an
    /// application error from lg-server (403 denied, 400 bad request, …);
    /// `Err` is a transport failure.
    pub async fn metrics(&self, req: &MetricsRequest) -> Result<std::result::Result<MetricsReport, (u16, String)>> {
        let resp = self
            .post("/rpc/v1/metrics")
            // A multi-port range query fans out to many Prometheus calls.
            .timeout(Duration::from_secs(60))
            .json(req)
            .send()
            .await?;
        let status = resp.status();
        if status.is_success() {
            return Ok(Ok(resp.json().await?));
        }
        Ok(Err((status.as_u16(), resp.text().await.unwrap_or_default())))
    }
}

/// Read an SSE response, forwarding each event as soon as it arrives, until
/// `done`, end of stream, or the receiver going away.
async fn read_sse_stream(mut response: reqwest::Response, tx: mpsc::Sender<ExecuteEvent>) -> Result<()> {
    let mut parser = SseParser::default();
    loop {
        let chunk = tokio::select! {
            chunk = response.chunk() => chunk?,
            _ = tx.closed() => return Ok(()), // receiver dropped
        };
        let Some(chunk) = chunk else { break };
        for event in parser.feed(&chunk) {
            if !forward(&tx, event).await {
                return Ok(());
            }
        }
    }
    if let Some(event) = parser.finish() {
        forward(&tx, event).await;
    }
    Ok(())
}

/// Send one event on; `false` means stop reading (`done` or receiver dropped).
async fn forward(tx: &mpsc::Sender<ExecuteEvent>, event: SseEvent) -> bool {
    if event.event == "done" {
        return false;
    }
    match decode_sse_event(&event.event, &event.data) {
        Some(ev) => tx.send(ev).await.is_ok(),
        None => true,
    }
}

fn parse<T: DeserializeOwned>(event_type: &str, data: &str, wrap: fn(T) -> ExecuteEvent) -> Option<ExecuteEvent> {
    serde_json::from_str(data)
        .map(wrap)
        .map_err(|e| warn!("Failed to parse {event_type} event: {e}"))
        .ok()
}

fn decode_sse_event(event_type: &str, data: &str) -> Option<ExecuteEvent> {
    match event_type {
        "result" => parse(event_type, data, ExecuteEvent::Result),
        "stream_line" => parse(event_type, data, ExecuteEvent::StreamLine),
        "stream_end" => parse(event_type, data, ExecuteEvent::StreamEnd),
        "error" => parse(event_type, data, ExecuteEvent::Error),
        "done" => None,
        _ => {
            warn!("Unknown SSE event type: {event_type}");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_each_event_type() {
        assert!(matches!(
            decode_sse_event("stream_line", r#"{"device":"d","line":"64 bytes"}"#),
            Some(ExecuteEvent::StreamLine(StreamLineEvent { ref line, .. })) if line == "64 bytes"
        ));
        assert!(matches!(decode_sse_event("stream_end", r#"{"device":"d"}"#), Some(ExecuteEvent::StreamEnd(_))));
        assert!(matches!(
            decode_sse_event("error", r#"{"code":"rate_limited","message":"slow down"}"#),
            Some(ExecuteEvent::Error(ErrorEvent { ref code, .. })) if code == "rate_limited"
        ));
        assert!(matches!(
            decode_sse_event("result", r#"{"device":"d","success":true,"output":{"Participants":"x"}}"#),
            Some(ExecuteEvent::Result(_))
        ));
        assert!(decode_sse_event("done", "").is_none());
        assert!(decode_sse_event("bogus", "{}").is_none());
        assert!(decode_sse_event("error", "not json").is_none());
    }

    /// An event must reach the receiver while the server is still mid-stream,
    /// not only once the response body completes.
    #[tokio::test]
    async fn forwards_events_before_stream_ends() {
        use axum::response::sse::{Event, Sse};
        use futures::stream::{self, StreamExt};
        use std::convert::Infallible;

        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let release_rx = std::sync::Arc::new(std::sync::Mutex::new(Some(release_rx)));
        let app = axum::Router::new().route(
            "/sse",
            axum::routing::get(move || {
                let release = release_rx.lock().unwrap().take().expect("single request");
                async move {
                    let line = Event::default().event("stream_line").data(r#"{"device":"d","line":"first"}"#);
                    let rest = async move {
                        let _ = release.await;
                        stream::iter([
                            Event::default().event("stream_end").data(r#"{"device":"d"}"#),
                            Event::default().event("done").data("{}"),
                        ])
                    };
                    let events = stream::once(async { line })
                        .chain(stream::once(rest).flatten())
                        .map(Ok::<_, Infallible>);
                    Sse::new(events)
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let resp = reqwest::get(format!("http://{addr}/sse")).await.unwrap();
        let (tx, mut rx) = mpsc::channel(8);
        let reader = tokio::spawn(read_sse_stream(resp, tx));

        let first = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await.expect("first event streamed");
        assert!(matches!(first, Some(ExecuteEvent::StreamLine(StreamLineEvent { ref line, .. })) if line == "first"));
        release_tx.send(()).unwrap();
        assert!(matches!(rx.recv().await, Some(ExecuteEvent::StreamEnd(_))));
        assert!(rx.recv().await.is_none());
        reader.await.unwrap().unwrap();
    }
}
