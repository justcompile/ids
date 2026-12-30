use crate::state::{AlertFilter, ServerState};
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use ids_core::sink::IngestBatch;
use serde::Deserialize;
use std::convert::Infallible;
use std::future::Future;
use std::future::IntoFuture;
use std::sync::Arc;
use std::time::Duration;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::{Stream, StreamExt};

const DASHBOARD: &str = include_str!("../assets/dashboard.html");

pub fn router(state: Arc<ServerState>) -> Router {
    Router::new()
        .route("/", get(dashboard))
        .route("/healthz", get(|| async { "ok" }))
        .route("/api/alerts", get(list_alerts))
        .route("/api/alerts/{id}", get(get_alert))
        .route("/api/stats", get(stats))
        .route("/api/stream", get(stream))
        .route("/api/ingest", post(ingest))
        .route("/api/rules/reload", post(reload_rules))
        .layer(DefaultBodyLimit::max(16 * 1024 * 1024))
        .with_state(state)
}

/// How long in-flight requests get to finish once shutdown starts.
pub const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

/// Binds and serves until `shutdown` resolves. Open event streams are closed
/// immediately; other connections get [`SHUTDOWN_GRACE`] to finish before the
/// server stops regardless.
pub async fn serve(
    state: Arc<ServerState>,
    listen: &str,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind(listen).await.map_err(|e| anyhow::anyhow!("binding {listen}: {e}"))?;
    tracing::info!("dashboard listening on http://{}", listener.local_addr()?);
    let st = state.clone();
    let graceful = async move {
        shutdown.await;
        st.begin_shutdown();
    };
    let stopping = state.shutting_down();
    // Alerts held back for names that may yet come, tried again.
    let held = state.clone();
    let retrying = tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_millis(500));
        loop {
            tick.tick().await;
            held.retry_pending(false);
        }
    });
    let server = axum::serve(listener, router(state.clone())).with_graceful_shutdown(graceful).into_future();
    let res = tokio::select! {
        res = server => res,
        _ = async { stopping.await; tokio::time::sleep(SHUTDOWN_GRACE).await } => {
            tracing::warn!("connections still open after {}s; stopping anyway", SHUTDOWN_GRACE.as_secs());
            Ok(())
        }
    };
    retrying.abort();
    state.retry_pending(true);
    res?;
    Ok(())
}

async fn dashboard() -> impl IntoResponse {
    (
        [
            (header::CACHE_CONTROL, "no-cache"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::X_FRAME_OPTIONS, "DENY"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'",
            ),
        ],
        Html(DASHBOARD),
    )
}

#[derive(Deserialize)]
struct ListQuery {
    limit: Option<usize>,
    #[serde(flatten)]
    filter: AlertFilter,
}

async fn list_alerts(State(st): State<Arc<ServerState>>, Query(q): Query<ListQuery>) -> impl IntoResponse {
    let limit = q.limit.unwrap_or(200).clamp(1, 5000);
    let (alerts, matched) = st.query(&q.filter, limit);
    Json(serde_json::json!({ "matched": matched, "alerts": alerts }))
}

async fn get_alert(State(st): State<Arc<ServerState>>, Path(id): Path<String>) -> Response {
    match st.get(&id) {
        Some(a) => Json(a).into_response(),
        None => (StatusCode::NOT_FOUND, "no such alert").into_response(),
    }
}

async fn stats(State(st): State<Arc<ServerState>>, Query(f): Query<AlertFilter>) -> impl IntoResponse {
    Json(st.stats(&f))
}

async fn stream(State(st): State<Arc<ServerState>>) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let s = BroadcastStream::new(st.subscribe()).filter_map(|r| match r {
        Ok(a) => Event::default().event("alert").json_data(&*a).ok().map(Ok),
        // The client fell behind; tell it to resync from the REST API.
        Err(_) => Some(Ok(Event::default().event("lagged").data("resync"))),
    });
    // End the response when the server shuts down; the browser's EventSource
    // reconnects on its own once the server is back.
    let s = futures_util::StreamExt::take_until(s, st.shutting_down());
    Sse::new(s).keep_alive(KeepAlive::default())
}

/// The most a sensor's stats can take, as it is kept for each sensor.
const MAX_STATS_BYTES: usize = 64 * 1024;

fn authorized(st: &ServerState, headers: &HeaderMap) -> bool {
    let Some(expected) = st.token.as_deref() else { return true };
    let got = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    // Constant-time comparison.
    got.len() == expected.len() && got.bytes().zip(expected.bytes()).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
}

async fn ingest(State(st): State<Arc<ServerState>>, headers: HeaderMap, Json(batch): Json<IngestBatch>) -> Response {
    if !authorized(&st, &headers) {
        return (StatusCode::UNAUTHORIZED, "invalid or missing bearer token").into_response();
    }
    if batch.sensor.trim().is_empty() || batch.sensor.len() > 128 {
        return (StatusCode::BAD_REQUEST, "sensor name required (max 128 chars)").into_response();
    }
    if batch.role.len() > 32 {
        return (StatusCode::BAD_REQUEST, "role too long (max 32 chars)").into_response();
    }
    if batch.stats.as_ref().is_some_and(|s| serde_json::to_vec(s).map_or(true, |v| v.len() > MAX_STATS_BYTES)) {
        return (StatusCode::BAD_REQUEST, "stats too large (max 64 KB)").into_response();
    }
    st.touch_sensor(&batch.sensor, &batch.role, batch.stats, false);
    let n = batch.alerts.len();
    for mut a in batch.alerts {
        if a.sensor.is_empty() {
            a.sensor.clone_from(&batch.sensor);
        }
        st.ingest(a);
    }
    Json(serde_json::json!({ "accepted": n })).into_response()
}

/// Unlike ingest this is never open: without a token, any web page the user
/// visits could post here, so a token must be configured.
async fn reload_rules(State(st): State<Arc<ServerState>>, headers: HeaderMap) -> Response {
    if st.token.is_none() {
        return (StatusCode::FORBIDDEN, "set server.token to enable this endpoint, or send the process SIGHUP")
            .into_response();
    }
    if !authorized(&st, &headers) {
        return (StatusCode::UNAUTHORIZED, "invalid or missing bearer token").into_response();
    }
    match tokio::task::spawn_blocking(move || st.reload()).await {
        Ok(Some(Ok(summary))) => Json(summary).into_response(),
        Ok(Some(Err(e))) => {
            tracing::error!("reload failed, keeping the current rules: {e:#}");
            (StatusCode::UNPROCESSABLE_ENTITY, format!("{e:#}")).into_response()
        }
        Ok(None) => (StatusCode::CONFLICT, "no detection engine in this process; reload the remote sensors instead")
            .into_response(),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "reload crashed").into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ids_core::{Alert, AlertSource, DetectionKind, Severity};

    async fn start(token: Option<&str>) -> (String, Arc<ServerState>, tokio::sync::oneshot::Sender<()>) {
        let st = ServerState::new(1000, token.map(str::to_string));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let app = router(st.clone());
        tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    rx.await.ok();
                })
                .await
                .unwrap();
        });
        (format!("http://{addr}"), st, tx)
    }

    fn batch() -> IngestBatch {
        IngestBatch {
            sensor: "edge-1".into(),
            role: "sensor".into(),
            alerts: vec![Alert::new(AlertSource::Network, DetectionKind::Signature, Severity::High, "NET-1", "x")],
            stats: Some(serde_json::json!({ "packets": 10 })),
        }
    }

    /// The HTTP status of a request that ureq reported as failed, if it got that far.
    fn error_status<T>(r: Result<T, ureq::Error>) -> Option<u16> {
        match r {
            Err(ureq::Error::StatusCode(code)) => Some(code),
            _ => None,
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn ingest_and_query() {
        let (base, st, stop) = start(Some("s3cret")).await;
        let url = format!("{base}/api/ingest");
        let res = tokio::task::spawn_blocking(move || {
            let unauth = ureq::post(&url).send_json(batch());
            let bad = ureq::post(&url).header("Authorization", "Bearer nope").send_json(batch());
            let ok = ureq::post(&url).header("Authorization", "Bearer s3cret").send_json(batch()).unwrap();
            let post =
                |b: IngestBatch| error_status(ureq::post(&url).header("Authorization", "Bearer s3cret").send_json(b));
            let long_role = post(IngestBatch { role: "r".repeat(33), ..batch() });
            let big_stats =
                post(IngestBatch { stats: Some(serde_json::json!({ "x": "y".repeat(70_000) })), ..batch() });
            (error_status(unauth), error_status(bad), ok.status().as_u16(), long_role, big_stats)
        })
        .await
        .unwrap();
        assert_eq!(res, (Some(401), Some(401), 200, Some(400), Some(400)));
        assert_eq!(st.total_received(), 1);

        let b = base.clone();
        let (alerts, one, stats, html, missing) = tokio::task::spawn_blocking(move || {
            let alerts: serde_json::Value =
                ureq::get(&format!("{b}/api/alerts?severity=high")).call().unwrap().into_body().read_json().unwrap();
            let id = alerts["alerts"][0]["id"].as_str().unwrap();
            let one: serde_json::Value =
                ureq::get(&format!("{b}/api/alerts/{id}")).call().unwrap().into_body().read_json().unwrap();
            let stats: serde_json::Value =
                ureq::get(&format!("{b}/api/stats")).call().unwrap().into_body().read_json().unwrap();
            let html = ureq::get(&b).call().unwrap().into_body().read_to_string().unwrap();
            let missing = error_status(ureq::get(&format!("{b}/api/alerts/nope")).call());
            (alerts, one, stats, html, missing)
        })
        .await
        .unwrap();
        assert_eq!(alerts["matched"], 1);
        assert_eq!(alerts["alerts"][0]["sensor"], "edge-1");
        assert_eq!(one, alerts["alerts"][0]);
        assert_eq!(stats["sensors"][0]["name"], "edge-1");
        assert_eq!(stats["totals"]["packets"], 10);
        assert!(html.contains("<title>"));
        assert_eq!(missing, Some(404));
        stop.send(()).ok();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn reload_needs_a_token_and_an_engine() {
        async fn post(base: &str, auth: Option<&str>) -> Result<serde_json::Value, u16> {
            let url = format!("{base}/api/rules/reload");
            let auth = auth.map(|t| format!("Bearer {t}"));
            tokio::task::spawn_blocking(move || {
                let mut req = ureq::post(&url);
                if let Some(a) = auth {
                    req = req.header("Authorization", &a);
                }
                match req.send_empty() {
                    Ok(r) => Ok(r.into_body().read_json().unwrap()),
                    Err(ureq::Error::StatusCode(c)) => Err(c),
                    Err(e) => panic!("{e}"),
                }
            })
            .await
            .unwrap()
        }
        let (open, st, _stop) = start(None).await;
        st.on_reload(|| panic!("must not run without a token"));
        assert_eq!(post(&open, None).await, Err(403));

        let (base, st, _stop) = start(Some("s3cret")).await;
        assert_eq!(post(&base, None).await, Err(401));
        assert_eq!(post(&base, Some("nope")).await, Err(401));
        assert_eq!(post(&base, Some("s3cret")).await, Err(409), "collector only");
        let fail = std::sync::atomic::AtomicBool::new(false);
        st.on_reload(move || {
            anyhow::ensure!(!fail.swap(true, std::sync::atomic::Ordering::SeqCst), "bad rule");
            Ok(serde_json::json!({ "rules_network": 3 }))
        });
        assert_eq!(post(&base, Some("s3cret")).await.unwrap()["rules_network"], 3);
        assert_eq!(post(&base, Some("s3cret")).await, Err(422));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn shutdown_is_not_blocked_by_open_streams() {
        let st = ServerState::new(10, None);
        // Reserve a free port, then let serve() bind it.
        let addr = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let (st2, listen) = (st.clone(), addr.to_string());
        let server = tokio::spawn(async move {
            serve(st2, &listen, async {
                stop_rx.await.ok();
            })
            .await
        });
        // Connect a dashboard-like event stream client and wait until it is subscribed.
        let client = tokio::task::spawn_blocking(move || {
            // The server may not be listening yet.
            let url = format!("http://{addr}/api/stream");
            let resp = (0..100)
                .find_map(|_| {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                    ureq::get(&url).call().ok()
                })
                .expect("server never came up");
            std::io::Read::read_to_end(&mut resp.into_body().into_reader(), &mut Vec::new()).ok();
        });
        for _ in 0..100 {
            if st.tx_receivers() > 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(st.tx_receivers() > 0, "client never subscribed");

        let t = std::time::Instant::now();
        stop_tx.send(()).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(3), server).await.expect("server stuck").unwrap().unwrap();
        assert!(t.elapsed() < SHUTDOWN_GRACE, "shutdown took {:?}", t.elapsed());
        // The client's stream ended rather than hanging.
        tokio::time::timeout(std::time::Duration::from_secs(3), client).await.expect("client stuck").unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn sse_streams_new_alerts() {
        let (base, st, stop) = start(None).await;
        let reader = tokio::task::spawn_blocking(move || {
            use std::io::BufRead;
            let resp = ureq::get(&format!("{base}/api/stream")).call().unwrap();
            let mut lines = std::io::BufReader::new(resp.into_body().into_reader()).lines();
            loop {
                let l = lines.next().unwrap().unwrap();
                if l.starts_with("data:") && l.contains("SSE-1") {
                    return l;
                }
            }
        });
        // Give the client time to subscribe, then publish.
        for _ in 0..50 {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            if st.tx_receivers() > 0 {
                break;
            }
        }
        st.record(Alert::new(AlertSource::Host, DetectionKind::Behavior, Severity::Low, "SSE-1", "live"));
        let line = tokio::time::timeout(std::time::Duration::from_secs(5), reader).await.unwrap().unwrap();
        assert!(line.contains("\"rule_id\":\"SSE-1\""));
        stop.send(()).ok();
    }
}
