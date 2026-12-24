//! Alert sinks. A [`Dispatcher`] fans every alert out to its sinks after
//! applying the severity floor and stamping the sensor name.

use crate::alert::{Alert, Severity};
use crossbeam_channel::{bounded, Receiver, RecvTimeoutError, Sender};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, IsTerminal, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub trait AlertSink: Send + Sync {
    fn emit(&self, alert: &Alert) -> anyhow::Result<()>;
    fn flush(&self) -> anyhow::Result<()> {
        Ok(())
    }
}

/// Fans alerts out to a set of sinks.
pub struct Dispatcher {
    sinks: Vec<Arc<dyn AlertSink>>,
    sensor: String,
    min_severity: Severity,
    emitted: AtomicU64,
}

impl Dispatcher {
    pub fn new(sensor: impl Into<String>, min_severity: Severity) -> Self {
        Dispatcher { sinks: Vec::new(), sensor: sensor.into(), min_severity, emitted: AtomicU64::new(0) }
    }

    pub fn add_sink(&mut self, sink: Arc<dyn AlertSink>) {
        self.sinks.push(sink);
    }

    pub fn dispatch(&self, mut alert: Alert) {
        if alert.severity < self.min_severity {
            return;
        }
        if alert.sensor.is_empty() {
            alert.sensor.clone_from(&self.sensor);
        }
        self.emitted.fetch_add(1, Ordering::Relaxed);
        for sink in &self.sinks {
            if let Err(e) = sink.emit(&alert) {
                tracing::warn!("alert sink error: {e:#}");
            }
        }
    }

    pub fn emitted(&self) -> u64 {
        self.emitted.load(Ordering::Relaxed)
    }

    pub fn flush(&self) {
        for sink in &self.sinks {
            if let Err(e) = sink.flush() {
                tracing::warn!("alert sink flush error: {e:#}");
            }
        }
    }
}

/// Human-readable, optionally coloured, one line per alert on stdout.
pub struct ConsoleSink {
    color: bool,
}

impl ConsoleSink {
    pub fn new() -> Self {
        ConsoleSink { color: std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none() }
    }
}

impl Default for ConsoleSink {
    fn default() -> Self {
        Self::new()
    }
}

impl AlertSink for ConsoleSink {
    fn emit(&self, alert: &Alert) -> anyhow::Result<()> {
        let ts = alert.timestamp.strftime("%Y-%m-%d %H:%M:%S%.3f");
        let line = alert.summary();
        let mut out = std::io::stdout().lock();
        if self.color {
            let code = match alert.severity {
                Severity::Critical => "1;31",
                Severity::High => "31",
                Severity::Medium => "33",
                Severity::Low => "36",
                Severity::Info => "2",
            };
            writeln!(out, "\x1b[2m{ts}\x1b[0m \x1b[{code}m{line}\x1b[0m")?;
        } else {
            writeln!(out, "{ts} {line}")?;
        }
        Ok(())
    }
}

/// Appends one JSON object per line (EVE-style), suitable for Filebeat,
/// Vector, Promtail/Loki, Splunk, etc.
pub struct JsonLinesSink {
    writer: Mutex<BufWriter<File>>,
}

impl JsonLinesSink {
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir)?;
        }
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(JsonLinesSink { writer: Mutex::new(BufWriter::new(file)) })
    }
}

impl AlertSink for JsonLinesSink {
    fn emit(&self, alert: &Alert) -> anyhow::Result<()> {
        let mut w = self.writer.lock().unwrap();
        serde_json::to_writer(&mut *w, alert)?;
        w.write_all(b"\n")?;
        // Flush high-severity alerts immediately so tailers see them.
        if alert.severity >= Severity::High {
            w.flush()?;
        }
        Ok(())
    }

    fn flush(&self) -> anyhow::Result<()> {
        self.writer.lock().unwrap().flush()?;
        Ok(())
    }
}

/// Adapts a closure into a sink.
pub struct FnSink<F>(pub F);

impl<F> AlertSink for FnSink<F>
where
    F: Fn(&Alert) + Send + Sync,
{
    fn emit(&self, alert: &Alert) -> anyhow::Result<()> {
        (self.0)(alert);
        Ok(())
    }
}

/// Collects alerts in memory (tests, offline analysis summaries).
#[derive(Default)]
pub struct MemorySink {
    pub alerts: Mutex<Vec<Alert>>,
}

impl AlertSink for MemorySink {
    fn emit(&self, alert: &Alert) -> anyhow::Result<()> {
        self.alerts.lock().unwrap().push(alert.clone());
        Ok(())
    }
}

/// Body of `POST /api/ingest`, sent by remote sensors and agents.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngestBatch {
    pub sensor: String,
    /// "sensor", "agent" or "sensor+agent".
    pub role: String,
    #[serde(default)]
    pub alerts: Vec<Alert>,
    /// Latest engine statistics (doubles as a heartbeat).
    #[serde(default)]
    pub stats: Option<serde_json::Value>,
}

enum ForwardMsg {
    Alert(Box<Alert>),
    Stats(serde_json::Value),
    Flush(Sender<()>),
    Stop,
}

/// Ships alerts to a central `ids serve` instance over HTTP in batches.
/// Delivery happens on a background thread; while the server is unreachable
/// up to `MAX_BUFFER` alerts are buffered (oldest dropped first).
pub struct ForwardSink {
    tx: Sender<ForwardMsg>,
    handle: Mutex<Option<JoinHandle<()>>>,
}

const MAX_BUFFER: usize = 10_000;
const BATCH_SIZE: usize = 200;
const BATCH_INTERVAL: Duration = Duration::from_secs(1);
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(10);

impl ForwardSink {
    pub fn new(base_url: &str, token: Option<String>, sensor: String, role: &str) -> Self {
        let url = format!("{}/api/ingest", base_url.trim_end_matches('/'));
        let (tx, rx) = bounded::<ForwardMsg>(MAX_BUFFER);
        let role = role.to_string();
        let handle = std::thread::Builder::new()
            .name("ids-forward".into())
            .spawn(move || forward_loop(rx, url, token, sensor, role))
            .expect("spawn forwarder");
        ForwardSink { tx, handle: Mutex::new(Some(handle)) }
    }

    /// Updates the statistics attached to the next heartbeat.
    pub fn set_stats(&self, stats: serde_json::Value) {
        let _ = self.tx.try_send(ForwardMsg::Stats(stats));
    }

    /// Delivers what is buffered (best effort) and stops the worker.
    pub fn shutdown(&self) {
        let _ = self.tx.send(ForwardMsg::Stop);
        if let Some(h) = self.handle.lock().unwrap().take() {
            let _ = h.join();
        }
    }
}

impl AlertSink for ForwardSink {
    fn emit(&self, alert: &Alert) -> anyhow::Result<()> {
        self.tx
            .try_send(ForwardMsg::Alert(Box::new(alert.clone())))
            .map_err(|_| anyhow::anyhow!("forward queue full; alert dropped"))
    }

    fn flush(&self) -> anyhow::Result<()> {
        let (ack_tx, ack_rx) = bounded(1);
        if self.tx.send(ForwardMsg::Flush(ack_tx)).is_ok() {
            let _ = ack_rx.recv_timeout(Duration::from_secs(10));
        }
        Ok(())
    }
}

impl Drop for ForwardSink {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn forward_loop(rx: Receiver<ForwardMsg>, url: String, token: Option<String>, sensor: String, role: String) {
    let agent: ureq::Agent = ureq::Agent::config_builder().timeout_global(Some(Duration::from_secs(10))).build().into();
    let mut buffer: VecDeque<Alert> = VecDeque::new();
    let mut stats: Option<serde_json::Value> = None;
    let mut last_send = Instant::now() - HEARTBEAT_INTERVAL;
    let mut backoff_until = Instant::now();
    let mut failures = 0u32;
    let mut warned = false;

    let mut send = |buffer: &mut VecDeque<Alert>, stats: &Option<serde_json::Value>| -> bool {
        let take = buffer.len().min(BATCH_SIZE);
        let batch = IngestBatch {
            sensor: sensor.clone(),
            role: role.clone(),
            alerts: buffer.iter().take(take).cloned().collect(),
            stats: stats.clone(),
        };
        let mut req = agent.post(&url);
        if let Some(t) = token.as_deref().filter(|t| !t.is_empty()) {
            req = req.header("Authorization", &format!("Bearer {t}"));
        }
        match req.send_json(&batch) {
            Ok(_) => {
                buffer.drain(..take);
                if warned {
                    tracing::info!("forwarder reconnected to {url}");
                    warned = false;
                }
                true
            }
            Err(e) => {
                if !warned {
                    tracing::warn!("forwarding to {url} failed: {e}; buffering alerts");
                    warned = true;
                }
                false
            }
        }
    };

    loop {
        let msg = rx.recv_timeout(BATCH_INTERVAL);
        let mut flush_ack = None;
        let mut stop = false;
        match msg {
            Ok(ForwardMsg::Alert(a)) => {
                if buffer.len() >= MAX_BUFFER {
                    buffer.pop_front();
                }
                buffer.push_back(*a);
            }
            Ok(ForwardMsg::Stats(s)) => stats = Some(s),
            Ok(ForwardMsg::Flush(ack)) => flush_ack = Some(ack),
            Ok(ForwardMsg::Stop) | Err(RecvTimeoutError::Disconnected) => stop = true,
            Err(RecvTimeoutError::Timeout) => {}
        }

        let now = Instant::now();
        let due = buffer.len() >= BATCH_SIZE
            || (!buffer.is_empty() && now.duration_since(last_send) >= BATCH_INTERVAL)
            || now.duration_since(last_send) >= HEARTBEAT_INTERVAL
            || flush_ack.is_some()
            || stop;
        if due && (now >= backoff_until || flush_ack.is_some() || stop) {
            // Drain in batches; stop at the first failure.
            loop {
                if send(&mut buffer, &stats) {
                    failures = 0;
                    last_send = Instant::now();
                    if buffer.is_empty() {
                        break;
                    }
                } else {
                    failures += 1;
                    let secs = 2u64.saturating_pow(failures.min(6));
                    backoff_until = Instant::now() + Duration::from_secs(secs);
                    last_send = Instant::now();
                    break;
                }
            }
        }
        if let Some(ack) = flush_ack {
            let _ = ack.send(());
        }
        if stop {
            if !buffer.is_empty() {
                tracing::warn!("forwarder stopping with {} undelivered alerts", buffer.len());
            }
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alert::{AlertSource, DetectionKind};

    fn alert(sev: Severity) -> Alert {
        Alert::new(AlertSource::Host, DetectionKind::Behavior, sev, "T-1", "t")
    }

    #[test]
    fn dispatcher_filters_and_stamps() {
        let mem = Arc::new(MemorySink::default());
        let mut d = Dispatcher::new("sensor-a", Severity::Medium);
        d.add_sink(mem.clone());
        d.dispatch(alert(Severity::Low));
        d.dispatch(alert(Severity::High));
        let got = mem.alerts.lock().unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].sensor, "sensor-a");
        assert_eq!(d.emitted(), 1);
    }

    #[test]
    fn jsonl_sink_writes_lines() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub/alerts.jsonl");
        let sink = JsonLinesSink::open(&path).unwrap();
        sink.emit(&alert(Severity::Low)).unwrap();
        sink.emit(&alert(Severity::Critical)).unwrap();
        sink.flush().unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        let back: Alert = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(back.severity, Severity::Critical);
    }

    #[test]
    fn forward_sink_survives_unreachable_server() {
        // Port 9 (discard) on localhost is almost certainly closed.
        let sink = ForwardSink::new("http://127.0.0.1:9", None, "s".into(), "sensor");
        sink.emit(&alert(Severity::High)).unwrap();
        sink.flush().unwrap();
        sink.shutdown();
    }
}
