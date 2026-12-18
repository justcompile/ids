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
use std::sync::Arc;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::{Stream, StreamExt};

const DASHBOARD: &str = include_str!("../assets/dashboard.html");

pub fn router(state: Arc<ServerState>) -> Router {
    Router::new()
        .route("/", get(dashboard))
        .route("/healthz", get(|| async { "ok" }))
        .route("/api/alerts", get(list_alerts))
        .route("/api/alerts/:id", get(get_alert))
        .route("/api/stats", get(stats))
        .route("/api/stream", get(stream))
        .route("/api/ingest", post(ingest))
        .layer(DefaultBodyLimit::max(16 * 1024 * 1024))
        .with_state(state)
}

/// Binds and serves until `shutdown` resolves.
pub async fn serve(
    state: Arc<ServerState>,
    listen: &str,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind(listen).await.map_err(|e| anyhow::anyhow!("binding {listen}: {e}"))?;
    tracing::info!("dashboard listening on http://{}", listener.local_addr()?);
    axum::serve(listener, router(state)).with_graceful_shutdown(shutdown).await?;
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
    Sse::new(s).keep_alive(KeepAlive::default())
}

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
    st.touch_sensor(&batch.sensor, &batch.role, batch.stats, false);
    let n = batch.alerts.len();
    for mut a in batch.alerts {
        if a.sensor.is_empty() {
            a.sensor.clone_from(&batch.sensor);
        }
        st.record(a);
    }
    Json(serde_json::json!({ "accepted": n })).into_response()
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

    #[tokio::test(flavor = "multi_thread")]
    async fn ingest_and_query() {
        let (base, st, stop) = start(Some("s3cret")).await;
        let url = format!("{base}/api/ingest");
        let res = tokio::task::spawn_blocking(move || {
            let unauth = ureq::post(&url).send_json(batch());
            let bad = ureq::post(&url).set("Authorization", "Bearer nope").send_json(batch());
            let ok = ureq::post(&url).set("Authorization", "Bearer s3cret").send_json(batch()).unwrap();
            (
                unauth.unwrap_err().into_response().map(|r| r.status()),
                bad.unwrap_err().into_response().map(|r| r.status()),
                ok.status(),
            )
        })
        .await
        .unwrap();
        assert_eq!(res, (Some(401), Some(401), 200));
        assert_eq!(st.total_received(), 1);

        let b = base.clone();
        let (alerts, stats, html, missing) = tokio::task::spawn_blocking(move || {
            let alerts: serde_json::Value =
                ureq::get(&format!("{b}/api/alerts?severity=high")).call().unwrap().into_json().unwrap();
            let stats: serde_json::Value = ureq::get(&format!("{b}/api/stats")).call().unwrap().into_json().unwrap();
            let html = ureq::get(&b).call().unwrap().into_string().unwrap();
            let missing =
                ureq::get(&format!("{b}/api/alerts/nope")).call().unwrap_err().into_response().map(|r| r.status());
            (alerts, stats, html, missing)
        })
        .await
        .unwrap();
        assert_eq!(alerts["matched"], 1);
        assert_eq!(alerts["alerts"][0]["sensor"], "edge-1");
        assert_eq!(stats["sensors"][0]["name"], "edge-1");
        assert_eq!(stats["totals"]["packets"], 10);
        assert!(html.contains("<title>"));
        assert_eq!(missing, Some(404));
        stop.send(()).ok();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn sse_streams_new_alerts() {
        let (base, st, stop) = start(None).await;
        let reader = tokio::task::spawn_blocking(move || {
            use std::io::BufRead;
            let resp = ureq::get(&format!("{base}/api/stream")).call().unwrap();
            let mut lines = std::io::BufReader::new(resp.into_reader()).lines();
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
