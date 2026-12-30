use ids_core::sink::AlertSink;
use ids_core::util::rfc3339;
use ids_core::{Alert, AlertSource, DetectionKind, Severity};
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{BufRead, BufReader};
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Instant;
use tokio::sync::{broadcast, watch};

#[derive(Debug, Clone, Serialize)]
pub struct SensorInfo {
    pub name: String,
    pub role: String,
    #[serde(with = "ids_core::util::rfc3339")]
    pub last_seen: Timestamp,
    pub alerts: u64,
    /// Runs inside this server process.
    pub local: bool,
    pub stats: Option<serde_json::Value>,
}

/// Query filters shared by `/api/alerts` and `/api/stats`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AlertFilter {
    /// Minimum severity.
    pub severity: Option<Severity>,
    pub source: Option<AlertSource>,
    pub kind: Option<DetectionKind>,
    pub sensor: Option<String>,
    /// Case-insensitive substring over rule id, title, description and IPs.
    pub q: Option<String>,
}

impl AlertFilter {
    pub fn matches(&self, a: &Alert) -> bool {
        if self.severity.is_some_and(|s| a.severity < s) {
            return false;
        }
        if self.source.is_some_and(|s| a.source != s) {
            return false;
        }
        if self.kind.is_some_and(|k| a.kind != k) {
            return false;
        }
        if let Some(s) = self.sensor.as_deref().filter(|s| !s.is_empty()) {
            if a.sensor != s {
                return false;
            }
        }
        if let Some(q) = self.q.as_deref().map(str::trim).filter(|q| !q.is_empty()) {
            let q = q.to_lowercase();
            let hit = a.rule_id.to_lowercase().contains(&q)
                || a.title.to_lowercase().contains(&q)
                || a.description.as_deref().is_some_and(|d| d.to_lowercase().contains(&q))
                || a.src_ip.is_some_and(|ip| ip.to_string().contains(&q))
                || a.dst_ip.is_some_and(|ip| ip.to_string().contains(&q))
                || a.tags.iter().any(|t| t.to_lowercase().contains(&q));
            if !hit {
                return false;
            }
        }
        true
    }
}

/// Reloads the in-process engine's rules and describes the result.
type ReloadFn = Box<dyn Fn() -> anyhow::Result<serde_json::Value> + Send + Sync>;

pub struct ServerState {
    alerts: RwLock<VecDeque<Arc<Alert>>>,
    max_alerts: usize,
    tx: broadcast::Sender<Arc<Alert>>,
    /// By name and role: an agent and a sensor on one host share a name.
    sensors: RwLock<HashMap<(String, String), SensorInfo>>,
    received: Mutex<u64>,
    pub token: Option<String>,
    started: Instant,
    pub started_at: Timestamp,
    /// Flips to true when the server begins shutting down; ends live streams.
    shutdown: watch::Sender<bool>,
    /// Unset when this process only collects.
    reload: OnceLock<ReloadFn>,
    /// Adds what the collector knows to alerts sent to it: names in
    /// Kubernetes, for pods on other nodes than the sender's.
    on_ingest: OnceLock<IngestFn>,
    /// Alerts held back for [`on_ingest`](Self::on_ingest) to try again,
    /// until when.
    pending: Mutex<Vec<(Instant, Alert)>>,
    /// Alerts sent to it that its suppressions dropped.
    suppressed: Mutex<u64>,
}

/// What to do with an alert sent to the collector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ingest {
    Keep,
    /// Try again shortly: a name may yet come.
    Hold,
    /// Suppressed.
    Drop,
}

/// Given whether this is the last try, says what to do with the alert.
type IngestFn = Box<dyn Fn(&mut Alert, bool) -> Ingest + Send + Sync>;

/// How long an alert is held back for names that may yet come.
pub const HOLD_FOR_NAMES: std::time::Duration = std::time::Duration::from_secs(5);
/// Alerts held back at most; beyond that, they are kept as they are.
const MAX_PENDING: usize = 10_000;

/// Sensors not heard from for this long are shown as offline.
pub const SENSOR_TIMEOUT_SECS: i64 = 60;
/// Sensors remembered at most. A new one beyond that replaces the one
/// heard from least recently, which comes back with its next heartbeat if
/// it is still running.
pub const MAX_SENSORS: usize = 1024;

impl ServerState {
    pub fn new(max_alerts: usize, token: Option<String>) -> Arc<Self> {
        let (tx, _) = broadcast::channel(4096);
        Arc::new(ServerState {
            alerts: RwLock::new(VecDeque::with_capacity(max_alerts.min(100_000))),
            max_alerts: max_alerts.max(1),
            tx,
            sensors: RwLock::new(HashMap::new()),
            received: Mutex::new(0),
            token: token.filter(|t| !t.is_empty()),
            started: Instant::now(),
            started_at: Timestamp::now(),
            shutdown: watch::Sender::new(false),
            reload: OnceLock::new(),
            on_ingest: OnceLock::new(),
            pending: Mutex::new(Vec::new()),
            suppressed: Mutex::new(0),
        })
    }

    /// Sets what is done to each alert sent to `/api/ingest` before it is
    /// kept: `f` names it, and says whether to keep it, try again shortly
    /// (a name may yet come), or drop it (suppressed). On the last try it
    /// is told so, and holding is keeping. Only the first call counts.
    pub fn on_ingest(&self, f: impl Fn(&mut Alert, bool) -> Ingest + Send + Sync + 'static) {
        let _ = self.on_ingest.set(Box::new(f));
    }

    /// Records an alert sent to `/api/ingest`, holds it back for a while, or
    /// drops it.
    pub fn ingest(&self, alert: Alert) {
        if let Some((until, alert)) = self.settle(Instant::now() + HOLD_FOR_NAMES, alert, false) {
            let mut pending = self.pending.lock().unwrap();
            if pending.len() < MAX_PENDING {
                pending.push((until, alert));
                return;
            }
            drop(pending);
            // Too many held back: decided now.
            if let Some((_, alert)) = self.settle(until, alert, true) {
                self.record(alert);
            }
        }
    }

    /// Records or drops an alert as [`on_ingest`](Self::on_ingest) says, or
    /// gives it back to be held until `until`.
    fn settle(&self, until: Instant, mut alert: Alert, last: bool) -> Option<(Instant, Alert)> {
        let last = last || Instant::now() >= until;
        match self.on_ingest.get().map_or(Ingest::Keep, |f| f(&mut alert, last)) {
            Ingest::Hold if !last => return Some((until, alert)),
            Ingest::Drop => *self.suppressed.lock().unwrap() += 1,
            Ingest::Keep | Ingest::Hold => self.record(alert),
        }
        None
    }

    /// Tries alerts held back again, and settles those done with or held
    /// long enough (all of them, with `all`).
    pub fn retry_pending(&self, all: bool) {
        let held = std::mem::take(&mut *self.pending.lock().unwrap());
        let still: Vec<_> = held.into_iter().filter_map(|(until, alert)| self.settle(until, alert, all)).collect();
        self.pending.lock().unwrap().extend(still);
    }

    /// Alerts sent to it that its suppressions dropped.
    pub fn suppressed(&self) -> u64 {
        *self.suppressed.lock().unwrap()
    }

    /// Sets what `POST /api/rules/reload` does. Only the first call counts.
    pub fn on_reload(&self, f: impl Fn() -> anyhow::Result<serde_json::Value> + Send + Sync + 'static) {
        let _ = self.reload.set(Box::new(f));
    }

    /// Reloads rules (blocking); `None` when no engine runs in this process.
    pub fn reload(&self) -> Option<anyhow::Result<serde_json::Value>> {
        self.reload.get().map(|f| f())
    }

    /// Ends every open `/api/stream` response so graceful shutdown is not
    /// held up by dashboards that keep their event stream open.
    pub fn begin_shutdown(&self) {
        self.shutdown.send_replace(true);
    }

    /// Resolves once [`begin_shutdown`](Self::begin_shutdown) has been called.
    pub fn shutting_down(&self) -> impl std::future::Future<Output = ()> + Send + 'static {
        let mut rx = self.shutdown.subscribe();
        async move {
            let _ = rx.wait_for(|stopping| *stopping).await;
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Arc<Alert>> {
        self.tx.subscribe()
    }

    /// Number of live stream subscribers.
    pub fn tx_receivers(&self) -> usize {
        self.tx.receiver_count()
    }

    pub fn record(&self, alert: Alert) {
        let alert = Arc::new(alert);
        {
            let mut q = self.alerts.write().unwrap();
            if q.len() >= self.max_alerts {
                q.pop_front();
            }
            q.push_back(alert.clone());
        }
        *self.received.lock().unwrap() += 1;
        if !alert.sensor.is_empty() {
            let mut s = self.sensors.write().unwrap();
            // The sender of this kind of alert, or else any of that name
            // (such as a `serve` that is both).
            let role = match alert.source {
                AlertSource::Network => "sensor",
                AlertSource::Host => "agent",
            };
            let info = match s.contains_key(&(alert.sensor.clone(), role.to_string())) {
                true => s.get_mut(&(alert.sensor.clone(), role.to_string())),
                false => s.values_mut().find(|i| i.name == alert.sensor),
            };
            if let Some(info) = info {
                info.alerts += 1;
            }
        }
        let _ = self.tx.send(alert);
    }

    /// Registers or refreshes a sensor (heartbeat).
    pub fn touch_sensor(&self, name: &str, role: &str, stats: Option<serde_json::Value>, local: bool) {
        let mut s = self.sensors.write().unwrap();
        let key = (name.to_string(), role.to_string());
        if !s.contains_key(&key) && s.len() >= MAX_SENSORS {
            let oldest = s.iter().filter(|(_, i)| !i.local).min_by_key(|(_, i)| i.last_seen).map(|(k, _)| k.clone());
            if let Some(oldest) = oldest {
                s.remove(&oldest);
            }
        }
        let info = s.entry(key).or_insert_with(|| SensorInfo {
            name: name.to_string(),
            role: role.to_string(),
            last_seen: Timestamp::now(),
            alerts: 0,
            local,
            stats: None,
        });
        info.last_seen = Timestamp::now();
        info.local = local;
        if stats.is_some() {
            info.stats = stats;
        }
    }

    pub fn sensors(&self) -> Vec<SensorInfo> {
        let mut v: Vec<_> = self.sensors.read().unwrap().values().cloned().collect();
        v.sort_by(|a, b| (&a.name, &a.role).cmp(&(&b.name, &b.role)));
        v
    }

    pub fn uptime_secs(&self) -> u64 {
        self.started.elapsed().as_secs()
    }

    pub fn total_received(&self) -> u64 {
        *self.received.lock().unwrap()
    }

    /// Newest first.
    pub fn query(&self, filter: &AlertFilter, limit: usize) -> (Vec<Arc<Alert>>, usize) {
        let q = self.alerts.read().unwrap();
        let mut matched = 0usize;
        let mut out = Vec::with_capacity(limit.min(1000));
        for a in q.iter().rev() {
            if filter.matches(a) {
                matched += 1;
                if out.len() < limit {
                    out.push(a.clone());
                }
            }
        }
        (out, matched)
    }

    pub fn get(&self, id: &str) -> Option<Arc<Alert>> {
        self.alerts.read().unwrap().iter().rev().find(|a| a.id == id).cloned()
    }

    /// Loads the tail of a JSON-lines alert log so the dashboard has history
    /// after a restart. Does not re-broadcast.
    pub fn load_history(&self, path: &Path) -> anyhow::Result<usize> {
        let file = match std::fs::File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(e.into()),
        };
        let mut buf: VecDeque<Arc<Alert>> = VecDeque::new();
        for line in BufReader::new(file).lines() {
            let line = line?;
            if let Ok(a) = serde_json::from_str::<Alert>(&line) {
                if buf.len() >= self.max_alerts {
                    buf.pop_front();
                }
                buf.push_back(Arc::new(a));
            }
        }
        let n = buf.len();
        let mut q = self.alerts.write().unwrap();
        buf.extend(q.drain(..));
        while buf.len() > self.max_alerts {
            buf.pop_front();
        }
        *q = buf;
        Ok(n)
    }

    pub fn stats(&self, filter: &AlertFilter) -> serde_json::Value {
        let q = self.alerts.read().unwrap();
        let now = Timestamp::now();
        let mut by_severity: BTreeMap<&str, u64> = Severity::ALL.iter().map(|s| (s.as_str(), 0)).collect();
        let mut by_kind: BTreeMap<&str, u64> = BTreeMap::new();
        let mut by_source: BTreeMap<&str, u64> = BTreeMap::new();
        let mut rules: HashMap<&str, (u64, &str, Severity)> = HashMap::new();
        let mut srcs: HashMap<IpAddr, u64> = HashMap::new();
        let mut matched = 0u64;
        let mut latest: Option<Timestamp> = None;
        for a in q.iter().filter(|a| filter.matches(a)) {
            matched += 1;
            *by_severity.entry(a.severity.as_str()).or_default() += 1;
            *by_kind.entry(a.kind.as_str()).or_default() += 1;
            *by_source.entry(a.source.as_str()).or_default() += 1;
            let r = rules.entry(&a.rule_id).or_insert((0, &a.title, a.severity));
            r.0 += 1;
            r.2 = r.2.max(a.severity);
            if let Some(ip) = a.src_ip {
                *srcs.entry(ip).or_default() += 1;
            }
            latest = Some(latest.map_or(a.timestamp, |l| l.max(a.timestamp)));
        }
        let mut top_rules: Vec<_> = rules.into_iter().collect();
        top_rules.sort_by(|a, b| b.1 .0.cmp(&a.1 .0).then(a.0.cmp(b.0)));
        let top_rules: Vec<_> = top_rules
            .into_iter()
            .take(10)
            .map(|(id, (n, title, sev))| serde_json::json!({ "rule_id": id, "title": title, "count": n, "severity": sev }))
            .collect();
        let mut top_sources: Vec<_> = srcs.into_iter().collect();
        top_sources.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        let top_sources: Vec<_> =
            top_sources.into_iter().take(10).map(|(ip, n)| serde_json::json!({ "ip": ip, "count": n })).collect();

        // Timeline: 60 one-minute buckets ending now, or ending at the newest
        // alert when everything is older than an hour (e.g. a replayed capture).
        let end = match latest {
            Some(l) if now.duration_since(l) > SignedDuration::from_hours(1) => l,
            _ => now,
        };
        // In whole seconds; alerts are forwarded with any timestamp, so stay
        // within what a Timestamp can hold.
        let end = (end.as_second().div_euclid(60) + 1) * 60;
        let start = end - 60 * 60;
        let time = |secs: i64| {
            let secs = secs.clamp(Timestamp::MIN.as_second(), Timestamp::MAX.as_second());
            rfc3339::format(Timestamp::from_second(secs).unwrap_or_default())
        };
        let mut buckets = vec![[0u64; 5]; 60];
        for a in q.iter().filter(|a| filter.matches(a)) {
            let t = a.timestamp.as_second();
            if (start..end).contains(&t) {
                let i = ((t - start) / 60) as usize;
                buckets[i.min(59)][a.severity as usize] += 1;
            }
        }
        let timeline: Vec<_> = buckets
            .iter()
            .enumerate()
            .map(|(i, b)| {
                let mut o = serde_json::json!({ "t": time(start + 60 * i as i64) });
                for s in Severity::ALL {
                    o[s.as_str()] = b[s as usize].into();
                }
                o
            })
            .collect();

        let sensors = self.sensors();
        let online =
            sensors.iter().filter(|s| now.duration_since(s.last_seen).as_secs() <= SENSOR_TIMEOUT_SECS).count();
        let sum = |k: &str| -> u64 { sensors.iter().filter_map(|s| s.stats.as_ref()?.get(k)?.as_u64()).sum() };
        serde_json::json!({
            "uptime_secs": self.uptime_secs(),
            "started_at": rfc3339::format(self.started_at),
            "now": rfc3339::format(now),
            "total_received": self.total_received(),
            "suppressed": self.suppressed(),
            "stored": q.len(),
            "matched": matched,
            "by_severity": by_severity,
            "by_kind": by_kind,
            "by_source": by_source,
            "top_rules": top_rules,
            "top_sources": top_sources,
            "timeline": { "start": time(start), "end": time(end), "bucket_secs": 60, "buckets": timeline },
            "sensors": sensors,
            "sensors_online": online,
            "totals": {
                "packets": sum("packets"),
                "bytes": sum("bytes"),
                "host_events": sum("host_events"),
                "flows_total": sum("flows_total"),
            },
        })
    }
}

/// Alert sink that records into the server state (used when sensors and the
/// server run in the same process).
pub struct ServerSink(pub Arc<ServerState>);

impl AlertSink for ServerSink {
    fn emit(&self, alert: &Alert) -> anyhow::Result<()> {
        self.0.record(alert.clone());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alert(sev: Severity, src: &str, rule: &str) -> Alert {
        let mut a = Alert::new(AlertSource::Network, DetectionKind::Behavior, sev, rule, format!("title {rule}"))
            .src(src.parse().unwrap(), None);
        a.sensor = "s1".into();
        a
    }

    #[test]
    fn names_alerts_sent_to_it() {
        let st = ServerState::new(10, None);
        st.ingest(alert(Severity::Low, "10.0.0.1", "R"));
        // Named the second time it is tried; rule S suppressed, once named.
        st.on_ingest(|a, last| {
            a.tags.push(if last { "last" } else { "tried" }.into());
            match (a.tags.len() < 2, a.rule_id.as_str()) {
                (true, _) => Ingest::Hold,
                (false, "S") => Ingest::Drop,
                (false, _) => Ingest::Keep,
            }
        });
        let a = alert(Severity::Low, "10.0.0.2", "R");
        let id = a.id.clone();
        st.ingest(a);
        assert!(st.get(&id).is_none(), "held back");
        st.retry_pending(false);
        assert_eq!(st.get(&id).unwrap().tags, ["tried", "tried"]);
        let s = alert(Severity::Low, "10.0.0.5", "S");
        let sid = s.id.clone();
        st.ingest(s);
        st.retry_pending(false);
        assert!(st.get(&sid).is_none());
        assert_eq!(st.suppressed(), 1);
        // Decided when stopping, as the last try.
        let a = alert(Severity::Low, "10.0.0.4", "R");
        let id4 = a.id.clone();
        st.pending.lock().unwrap().push((Instant::now() + HOLD_FOR_NAMES, a));
        st.retry_pending(true);
        assert!(st.pending.lock().unwrap().is_empty());
        assert_eq!(st.get(&id4).unwrap().tags, ["last"]);
        // Its own alerts were named as they were made.
        let own = alert(Severity::Low, "10.0.0.3", "R");
        let id = own.id.clone();
        st.record(own);
        assert!(st.get(&id).unwrap().tags.is_empty());
    }

    #[test]
    fn ring_buffer_and_query() {
        let st = ServerState::new(3, None);
        for i in 0..5 {
            st.record(alert(Severity::Low, &format!("10.0.0.{i}"), "R"));
        }
        let (all, n) = st.query(&AlertFilter::default(), 10);
        assert_eq!(n, 3);
        assert_eq!(all[0].src_ip.unwrap().to_string(), "10.0.0.4", "newest first");
        assert_eq!(st.total_received(), 5);
    }

    #[test]
    fn filters() {
        let st = ServerState::new(100, None);
        st.record(alert(Severity::Low, "10.0.0.1", "A"));
        st.record(alert(Severity::High, "10.0.0.2", "B"));
        let f = AlertFilter { severity: Some(Severity::Medium), ..Default::default() };
        assert_eq!(st.query(&f, 10).1, 1);
        let f = AlertFilter { q: Some("10.0.0.1".into()), ..Default::default() };
        assert_eq!(st.query(&f, 10).0[0].rule_id, "A");
        let f = AlertFilter { source: Some(AlertSource::Host), ..Default::default() };
        assert_eq!(st.query(&f, 10).1, 0);
    }

    #[test]
    fn stats_shape() {
        let st = ServerState::new(100, None);
        st.touch_sensor("s1", "sensor", Some(serde_json::json!({ "packets": 42 })), true);
        for _ in 0..3 {
            st.record(alert(Severity::High, "1.2.3.4", "R1"));
        }
        st.record(alert(Severity::Low, "5.6.7.8", "R2"));
        let s = st.stats(&AlertFilter::default());
        assert_eq!(s["matched"], 4);
        assert_eq!(s["by_severity"]["high"], 3);
        assert_eq!(s["top_rules"][0]["rule_id"], "R1");
        assert_eq!(s["top_sources"][0]["ip"], "1.2.3.4");
        assert_eq!(s["timeline"]["buckets"].as_array().unwrap().len(), 60);
        let last = &s["timeline"]["buckets"][59];
        assert_eq!(last["high"], 3);
        assert_eq!(s["sensors_online"], 1);
        assert_eq!(s["totals"]["packets"], 42);
        assert_eq!(st.sensors()[0].alerts, 4);
    }

    #[test]
    fn an_agent_and_a_sensor_may_share_a_name() {
        let st = ServerState::new(100, None);
        st.touch_sensor("s1", "agent", None, false);
        st.touch_sensor("s1", "sensor", Some(serde_json::json!({ "packets": 7 })), false);
        st.touch_sensor("s1", "agent", None, false);
        let mut host = alert(Severity::High, "1.2.3.4", "H");
        host.source = AlertSource::Host;
        st.record(host);
        st.record(alert(Severity::High, "1.2.3.4", "N"));
        st.record(alert(Severity::High, "1.2.3.4", "N"));
        let got: Vec<_> = st.sensors().into_iter().map(|s| (s.role, s.alerts, s.stats.is_some())).collect();
        assert_eq!(got, [("agent".to_string(), 1, false), ("sensor".to_string(), 2, true)]);
    }

    #[test]
    fn remembers_a_bounded_number_of_sensors() {
        let st = ServerState::new(10, None);
        st.touch_sensor("local", "sensor", None, true);
        for i in 0..MAX_SENSORS + 10 {
            st.touch_sensor(&format!("s{i}"), "sensor", None, false);
        }
        let names: Vec<String> = st.sensors().into_iter().map(|s| s.name).collect();
        assert_eq!(names.len(), MAX_SENSORS);
        // This process's own sensor stays; the first remote ones went.
        assert!(names.contains(&"local".to_string()));
        assert!(!names.contains(&"s0".to_string()));
        assert!(names.contains(&format!("s{}", MAX_SENSORS + 9)));
    }

    #[test]
    fn timeline_anchors_to_old_alerts() {
        let st = ServerState::new(100, None);
        let old = Timestamp::now() - SignedDuration::from_hours(30 * 24);
        st.record(alert(Severity::Medium, "1.1.1.1", "R").at(old));
        let s = st.stats(&AlertFilter::default());
        let total: u64 =
            s["timeline"]["buckets"].as_array().unwrap().iter().map(|b| b["medium"].as_u64().unwrap()).sum();
        assert_eq!(total, 1);
    }

    #[test]
    fn stats_survive_extreme_timestamps() {
        for ts in [Timestamp::MIN, Timestamp::MAX] {
            let st = ServerState::new(10, None);
            st.record(alert(Severity::Low, "1.1.1.1", "R").at(ts));
            assert_eq!(st.stats(&AlertFilter::default())["matched"], 1);
        }
    }

    #[test]
    fn history_loading() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("alerts.jsonl");
        let mut text = String::new();
        for i in 0..5 {
            text.push_str(&serde_json::to_string(&alert(Severity::Low, &format!("10.0.0.{i}"), "H")).unwrap());
            text.push('\n');
        }
        text.push_str("not json\n");
        std::fs::write(&path, text).unwrap();
        let st = ServerState::new(3, None);
        assert_eq!(st.load_history(&path).unwrap(), 3);
        assert_eq!(st.load_history(&dir.path().join("missing")).unwrap(), 0);
    }
}
