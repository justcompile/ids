//! Statistical anomaly detection.
//!
//! For every monitored host the detector aggregates per-bucket (default one
//! minute) metrics of what the host *sends*:
//!
//! | metric            | meaning                                  |
//! |-------------------|------------------------------------------|
//! | `bytes_out`       | bytes sent                               |
//! | `packets_out`     | packets sent                             |
//! | `flows_out`       | connections initiated                    |
//! | `distinct_dsts`   | distinct peers contacted                 |
//! | `distinct_ports`  | distinct destination ports contacted     |
//!
//! Each metric keeps an exponentially weighted mean and variance. Once a host
//! has `warmup_buckets` of history, a bucket whose value exceeds the mean by
//! more than `z_threshold` standard deviations raises an alert. The standard
//! deviation is floored (relative and absolute) so near-constant baselines do
//! not alert on trivial changes, and anomalous buckets are learned with a
//! damped weight so an attacker cannot quickly "teach" the model.
//!
//! Alerts name the busiest peers and ports of the bucket (`top_peers`,
//! `top_ports`), to show what a spike was.
//!
//! The learned baseline serialises to JSON so it can be trained on a capture
//! (`ids pcap --learn`) and loaded by a live sensor.
//!
//! **In Kubernetes**, pods come and go and their addresses are reused, so a
//! baseline per address fails both ways: a new pod has none, and a reused
//! address inherits another pod's. Given a way to name addresses
//! ([`PodOf`]), a pod's samples go to its **workload's** baseline instead
//! (`shop/Deployment/checkout`), one sample per pod: a new replica is judged
//! against it from its first minute, and scaling up does not itself look
//! anomalous. A CronJob's Jobs share the CronJob's; bare pods and one-off
//! Jobs, their namespace's ([`baseline_key`]).
//!
//! Each workload's **destinations** are learned too, named so that they last
//! as pods come and go: another workload, a Service, or outside the cluster
//! the DNS name (else the address), each with its port. Once a workload has
//! been learned for `new_destinations_learn_secs` (a day), connecting
//! somewhere none of its pods has before raises `ANOM-NEW-DST`, one alert a
//! bucket listing what is new. A workload with more than
//! [`MAX_DESTINATIONS`] is too varied for this and is left out.

use crate::rules::IpList;
use crate::window::{make_room, Cooldown, MAX_KEYS};
use ids_core::config::AnomalyConfig;
use ids_core::{Alert, AlertSource, DetectionKind, K8sEndpoint, Severity};
use ids_net::names::NameCache;
use ids_net::{FlowUpdate, Packet, Transport};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::Hash;
use std::net::IpAddr;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Metric {
    BytesOut,
    PacketsOut,
    FlowsOut,
    DistinctDsts,
    DistinctPorts,
}

impl Metric {
    pub const ALL: [Metric; 5] =
        [Metric::BytesOut, Metric::PacketsOut, Metric::FlowsOut, Metric::DistinctDsts, Metric::DistinctPorts];

    pub fn name(self) -> &'static str {
        match self {
            Metric::BytesOut => "bytes_out",
            Metric::PacketsOut => "packets_out",
            Metric::FlowsOut => "flows_out",
            Metric::DistinctDsts => "distinct_dsts",
            Metric::DistinctPorts => "distinct_ports",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Metric::BytesOut => "outbound volume",
            Metric::PacketsOut => "outbound packet rate",
            Metric::FlowsOut => "connection rate",
            Metric::DistinctDsts => "number of peers contacted",
            Metric::DistinctPorts => "number of destination ports",
        }
    }

    /// Minimum standard deviation, so tiny absolute changes never alert.
    fn abs_floor(self) -> f64 {
        match self {
            Metric::BytesOut => 50_000.0,
            Metric::PacketsOut => 100.0,
            Metric::FlowsOut => 10.0,
            Metric::DistinctDsts => 5.0,
            Metric::DistinctPorts => 5.0,
        }
    }

    fn rule_id(self) -> &'static str {
        match self {
            Metric::BytesOut => "ANOM-BYTES-OUT",
            Metric::PacketsOut => "ANOM-PACKETS-OUT",
            Metric::FlowsOut => "ANOM-FLOWS-OUT",
            Metric::DistinctDsts => "ANOM-FANOUT-HOSTS",
            Metric::DistinctPorts => "ANOM-FANOUT-PORTS",
        }
    }
}

/// Exponentially weighted mean and variance.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq)]
pub struct Ewma {
    pub mean: f64,
    pub var: f64,
    pub n: u64,
}

impl Ewma {
    pub fn update(&mut self, x: f64, alpha: f64) {
        if self.n == 0 {
            self.mean = x;
            self.var = 0.0;
        } else {
            let diff = x - self.mean;
            let incr = alpha * diff;
            self.mean += incr;
            self.var = (1.0 - alpha) * (self.var + diff * incr);
        }
        self.n += 1;
    }

    pub fn std(&self) -> f64 {
        self.var.max(0.0).sqrt()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HostBaseline {
    pub metrics: BTreeMap<Metric, Ewma>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Baseline {
    pub version: u32,
    pub bucket_secs: u64,
    pub hosts: BTreeMap<IpAddr, HostBaseline>,
    /// By workload in Kubernetes ([`baseline_key`]), for pods.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub workloads: BTreeMap<String, HostBaseline>,
    /// Where each workload's pods connect to, by workload.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub destinations: BTreeMap<String, Destinations>,
}

/// The destinations a workload's pods have connected to.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Destinations {
    /// When learning began (Unix seconds).
    pub since: i64,
    pub seen: BTreeSet<String>,
    /// More than [`MAX_DESTINATIONS`]: too varied to tell what is new.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub full: bool,
}

/// Destinations learned per workload; past this, it is left out.
pub const MAX_DESTINATIONS: usize = 512;
/// Connections a host opened in a bucket, kept to name its destinations:
/// more than enough to fill a workload's.
const MAX_OPENED: usize = 2 * MAX_DESTINATIONS;

/// Who an address belonged to at a time, in Kubernetes.
pub type PodOf = Box<dyn FnMut(IpAddr, jiff::Timestamp) -> Option<K8sEndpoint> + Send>;

/// The baseline a pod's samples go to: its workload's
/// (`namespace/Kind/name`); for a Job started by a CronJob, the CronJob's,
/// as the Job's name changes each run; for a bare pod or a one-off Job, its
/// namespace's. `None` for what is not a pod (a Service's address).
pub fn baseline_key(e: &K8sEndpoint) -> Option<String> {
    e.pod.as_ref()?;
    let ns = &e.namespace;
    Some(match e.workload.as_deref() {
        Some(w) => match w.strip_prefix("Job/") {
            Some(job) => match cron_job(job) {
                Some(cron) => format!("{ns}/CronJob/{cron}"),
                None => ns.clone(),
            },
            None => format!("{ns}/{w}"),
        },
        None => ns.clone(),
    })
}

/// The CronJob a Job's name says started it: a CronJob names its Jobs
/// `<cronjob>-<scheduled minute since 1970>`.
fn cron_job(job: &str) -> Option<&str> {
    let (name, minute) = job.rsplit_once('-')?;
    (minute.len() >= 8 && minute.bytes().all(|b| b.is_ascii_digit()) && !name.is_empty()).then_some(name)
}

impl Baseline {
    pub fn load(path: &Path) -> anyhow::Result<Baseline> {
        let text = std::fs::read_to_string(path)?;
        Ok(serde_json::from_str(&text)?)
    }

    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        ids_core::util::write_private(path, &serde_json::to_vec_pretty(self)?)?;
        Ok(())
    }
}

/// What a host sent to one peer, or on one port, within a bucket.
#[derive(Debug, Clone, Copy, Default, Serialize)]
struct Traffic {
    flows: u64,
    packets: u64,
    bytes: u64,
}

impl Traffic {
    /// The share of `m` this traffic makes up. The fan-out metrics are made
    /// of new connections.
    fn part_of(&self, m: Metric) -> u64 {
        match m {
            Metric::BytesOut => self.bytes,
            Metric::PacketsOut => self.packets,
            Metric::FlowsOut | Metric::DistinctDsts | Metric::DistinctPorts => self.flows,
        }
    }
}

/// The service a packet belongs to: the server's port, whichever side sent it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct Service {
    transport: Transport,
    port: u16,
    /// The profiled host is the server.
    local: bool,
}

impl Service {
    fn of(pkt: &Packet, flow: &FlowUpdate) -> Self {
        let port = if flow.to_server { pkt.dst_port } else { pkt.src_port };
        Service { transport: pkt.transport, port, local: !flow.to_server }
    }

    /// `443/tcp`, or just `icmp`.
    fn label(&self) -> String {
        match self.port {
            0 => self.transport.to_string(),
            port => format!("{port}/{}", self.transport),
        }
    }
}

#[derive(Serialize)]
struct TopPeer {
    ip: IpAddr,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(flatten)]
    traffic: Traffic,
}

#[derive(Serialize)]
struct TopPort {
    port: String,
    /// `remote`: the host is the client; `local`: it is the server.
    side: &'static str,
    #[serde(flatten)]
    traffic: Traffic,
}

/// Peers and ports listed in an alert.
const TOP: usize = 5;
/// Peers, and ports, tallied per host. The least busy are dropped first.
const MAX_TALLY: usize = 4096;

fn tally<K: Hash + Eq>(map: &mut HashMap<K, Traffic>, key: K, bytes: u64, new_flow: bool) {
    if map.len() >= MAX_TALLY && !map.contains_key(&key) {
        make_room(map, MAX_TALLY, |t| t.packets as f64);
    }
    let t = map.entry(key).or_default();
    t.flows += u64::from(new_flow);
    t.packets += 1;
    t.bytes += bytes;
}

/// The entries that contribute most to `m`, busiest first.
fn top<K: Copy + Ord>(map: &HashMap<K, Traffic>, m: Metric) -> Vec<(K, Traffic)> {
    let mut all: Vec<_> = map.iter().map(|(k, t)| (*k, *t)).filter(|(_, t)| t.part_of(m) > 0).collect();
    all.sort_unstable_by_key(|(k, t)| (std::cmp::Reverse(t.part_of(m)), *k));
    all.truncate(TOP);
    all
}

/// A connection a host opened, and the name the host looked its address
/// up as, if it did.
type Opened = HashMap<(IpAddr, Transport, u16), Option<String>>;

#[derive(Default)]
struct Bucket {
    /// Where it opened connections to; kept only where pods are named.
    opened: Opened,
    bytes: u64,
    packets: u64,
    flows: u64,
    dsts: HashSet<IpAddr>,
    ports: HashSet<u16>,
    peers: HashMap<IpAddr, Traffic>,
    services: HashMap<Service, Traffic>,
}

impl Bucket {
    fn value(&self, m: Metric) -> f64 {
        match m {
            Metric::BytesOut => self.bytes as f64,
            Metric::PacketsOut => self.packets as f64,
            Metric::FlowsOut => self.flows as f64,
            Metric::DistinctDsts => self.dsts.len() as f64,
            Metric::DistinctPorts => self.ports.len() as f64,
        }
    }

    /// Adds the busiest peers and ports to an alert about `host`.
    fn explain(&self, alert: Alert, host: IpAddr, m: Metric, names: &NameCache, now: f64) -> Alert {
        let total = Traffic { flows: self.flows, packets: self.packets, bytes: self.bytes }.part_of(m);
        let percent = |t: &Traffic| t.part_of(m) as f64 * 100.0 / total.max(1) as f64;
        let peers: Vec<TopPeer> = top(&self.peers, m)
            .into_iter()
            .map(|(ip, traffic)| TopPeer { ip, name: names.lookup(host, ip, now).map(str::to_string), traffic })
            .collect();
        let services = top(&self.services, m);
        let mut text = alert.description.clone().unwrap_or_default();
        if let Some(p) = peers.first() {
            let name = p.name.as_ref().map(|n| format!(" ({n})")).unwrap_or_default();
            text += &format!("; top peer {}{name} {:.0}%", p.ip, percent(&p.traffic));
        }
        if let Some((s, t)) = services.first() {
            let local = if s.local { "local " } else { "" };
            text += &format!("; top port {local}{} {:.0}%", s.label(), percent(t));
        }
        let ports: Vec<TopPort> = services
            .iter()
            .map(|(s, t)| TopPort { port: s.label(), side: if s.local { "local" } else { "remote" }, traffic: *t })
            .collect();
        alert.description(text).detail("top_peers", peers).detail("top_ports", ports)
    }
}

pub struct AnomalyDetector {
    cfg: AnomalyConfig,
    monitored: IpList,
    baseline: Baseline,
    current: Option<i64>,
    buckets: HashMap<IpAddr, Bucket>,
    cooldown: Cooldown<(IpAddr, Metric)>,
    /// Names addresses in Kubernetes, where there is a way to.
    pods: Option<PodOf>,
    /// Pods' addresses: their baseline, and the last bucket they sent in.
    members: HashMap<IpAddr, (String, i64)>,
}

/// Hard cap on profiled hosts, to bound memory.
const MAX_HOSTS: usize = 20_000;
/// A pod that sends nothing is sampled (as idle) for this many buckets,
/// while it lasts.
const MEMBER_IDLE: i64 = 10;
/// Damping applied when learning from an anomalous bucket.
const ANOMALY_DAMPING: f64 = 0.1;

impl AnomalyDetector {
    pub fn new(cfg: AnomalyConfig, vars: &BTreeMap<String, String>) -> anyhow::Result<Self> {
        let monitored = IpList::parse_str(&cfg.monitored, vars)?;
        let mut baseline = Baseline {
            version: 1,
            bucket_secs: cfg.bucket_secs,
            hosts: BTreeMap::new(),
            workloads: BTreeMap::new(),
            destinations: BTreeMap::new(),
        };
        if let Some(path) = cfg.baseline_path.as_deref().filter(|p| p.exists()) {
            let loaded =
                Baseline::load(path).map_err(|e| anyhow::anyhow!("loading baseline {}: {e}", path.display()))?;
            if loaded.bucket_secs != cfg.bucket_secs {
                anyhow::bail!(
                    "baseline {} was learned with {}s buckets but bucket_secs is {}",
                    path.display(),
                    loaded.bucket_secs,
                    cfg.bucket_secs
                );
            }
            tracing::info!(
                "loaded anomaly baseline for {} hosts and {} workloads from {}",
                loaded.hosts.len(),
                loaded.workloads.len(),
                path.display()
            );
            baseline = loaded;
        }
        let cd = cfg.cooldown_secs as f64;
        Ok(AnomalyDetector {
            cfg,
            monitored,
            baseline,
            current: None,
            buckets: HashMap::new(),
            cooldown: Cooldown::new(cd),
            pods: None,
            members: HashMap::new(),
        })
    }

    /// Names addresses with `pod_of`, so that pods share their workload's
    /// baseline.
    pub fn name_pods(&mut self, pod_of: PodOf) {
        self.pods = Some(pod_of);
    }

    pub fn baseline(&self) -> &Baseline {
        &self.baseline
    }

    pub fn save_baseline(&self) -> anyhow::Result<()> {
        if let Some(p) = &self.cfg.baseline_path {
            self.baseline.save(p)?;
        }
        Ok(())
    }

    pub fn on_packet(&mut self, pkt: &Packet, flow: &FlowUpdate, names: &NameCache, out: &mut Vec<Alert>) {
        let bucket_secs = self.cfg.bucket_secs.max(1) as i64;
        let idx = pkt.ts.as_second().div_euclid(bucket_secs);
        match self.current {
            None => self.current = Some(idx),
            Some(cur) if idx > cur => {
                // Close the finished bucket, plus idle buckets in between (bounded).
                self.close_bucket(cur, names, out);
                for empty in (cur + 1..idx).take(60) {
                    self.close_bucket(empty, names, out);
                }
                self.current = Some(idx);
            }
            _ => {}
        }
        if !self.monitored.contains(pkt.src_ip) {
            return;
        }
        if !self.buckets.contains_key(&pkt.src_ip) && self.buckets.len() >= MAX_HOSTS {
            return;
        }
        let b = self.buckets.entry(pkt.src_ip).or_default();
        b.bytes += pkt.wire_len as u64;
        b.packets += 1;
        let opens = flow.is_new && flow.to_server;
        tally(&mut b.peers, pkt.dst_ip, pkt.wire_len as u64, opens);
        tally(&mut b.services, Service::of(pkt, flow), pkt.wire_len as u64, opens);
        if opens && self.pods.is_some() && self.cfg.new_destinations_learn_secs > 0 && b.opened.len() < MAX_OPENED {
            // Named now, while the DNS answer is fresh.
            let name = || names.lookup(pkt.src_ip, pkt.dst_ip, pkt.ts.as_second() as f64).map(str::to_string);
            b.opened.entry((pkt.dst_ip, pkt.transport, pkt.dst_port)).or_insert_with(name);
        }
        if opens {
            b.flows += 1;
            if b.dsts.len() < MAX_KEYS {
                b.dsts.insert(pkt.dst_ip);
            }
            if pkt.dst_port != 0 {
                b.ports.insert(pkt.dst_port);
            }
        }
    }

    /// Hosts and peers held in memory, for monitoring.
    pub fn tracked(&self) -> usize {
        let bucket = |b: &Bucket| b.dsts.len() + b.peers.len() + b.services.len() + b.opened.len();
        self.baseline.hosts.len()
            + self.baseline.workloads.len()
            + self.baseline.destinations.values().map(|d| d.seen.len()).sum::<usize>()
            + self.members.len()
            + self.buckets.values().map(bucket).sum::<usize>()
            + self.cooldown.len()
    }

    /// Closes the in-progress bucket (end of a capture).
    pub fn flush(&mut self, names: &NameCache, out: &mut Vec<Alert>) {
        if let Some(cur) = self.current.take() {
            self.close_bucket(cur, names, out);
        }
    }

    fn close_bucket(&mut self, idx: i64, names: &NameCache, out: &mut Vec<Alert>) {
        let bucket_secs = self.cfg.bucket_secs.max(1) as i64;
        let end_ts = jiff::Timestamp::from_second((idx + 1) * bucket_secs).unwrap_or_else(|_| jiff::Timestamp::now());
        let now = (idx + 1) as f64 * bucket_secs as f64;
        let alpha = self.cfg.alpha.clamp(0.001, 1.0);
        let at = Judge { end_ts, now, bucket_secs };
        // Which pods sent, named once a bucket, out of the packet path: at
        // its end, as a new pod's address reaches the API after it starts
        // sending; else at its start, for a pod that ended within it.
        if let Some(pod_of) = &mut self.pods {
            let start_ts = jiff::Timestamp::from_second(idx * bucket_secs).unwrap_or(end_ts);
            let mut key_of = |ip| pod_of(ip, end_ts).or_else(|| pod_of(ip, start_ts)).as_ref().and_then(baseline_key);
            let buckets = &self.buckets;
            // Idle pods are sampled while they last.
            self.members.retain(|ip, (key, last)| {
                buckets.contains_key(ip) || (idx - *last <= MEMBER_IDLE && key_of(*ip).as_ref() == Some(key))
            });
            for ip in buckets.keys() {
                match key_of(*ip) {
                    Some(key) => {
                        if self.members.len() < MAX_HOSTS || self.members.contains_key(ip) {
                            self.members.insert(*ip, (key, idx));
                        }
                        // Learned for whatever had the address before.
                        self.baseline.hosts.remove(ip);
                    }
                    None => {
                        self.members.remove(ip);
                    }
                }
            }
            // What pods connected to, as their workloads' destinations.
            let mut fresh: BTreeMap<String, BTreeMap<String, NewDestination>> = BTreeMap::new();
            for (ip, b) in buckets {
                let Some((key, _)) = self.members.get(ip) else { continue };
                for ((dst, transport, port), name) in &b.opened {
                    let named = pod_of(*dst, end_ts).or_else(|| pod_of(*dst, start_ts));
                    let (label, inside) = destination(named.as_ref(), name.as_deref(), *dst, *transport, *port);
                    let d = NewDestination { src: *ip, dst: *dst, port: *port, transport: transport.name(), inside };
                    fresh.entry(key.clone()).or_default().entry(label).or_insert(d);
                }
            }
            for (key, found) in fresh {
                self.learn_destinations(key, found, &at, out);
            }
        }
        let empty = Bucket::default();

        // Pods: a sample each for their workload's baseline, all judged
        // against it as it was. Together they move it as far as one sample
        // would, and count as one bucket of history (for warming up), so its
        // memory is in buckets, however many replicas.
        let mut groups: BTreeMap<&str, Vec<IpAddr>> = BTreeMap::new();
        for (ip, (key, _)) in &self.members {
            groups.entry(key.as_str()).or_default().push(*ip);
        }
        for (key, ips) in groups {
            if self.baseline.workloads.len() >= MAX_HOSTS && !self.baseline.workloads.contains_key(key) {
                continue;
            }
            let wb = self.baseline.workloads.entry(key.to_string()).or_default();
            let share = alpha / ips.len() as f64;
            for m in Metric::ALL {
                let e = wb.metrics.entry(m).or_default();
                let before = *e;
                for ip in &ips {
                    let bucket = self.buckets.get(ip).unwrap_or(&empty);
                    let x = bucket.value(m);
                    let anomalous =
                        judge(&self.cfg, &mut self.cooldown, &before, m, x, *ip, bucket, Some(key), &at, names, out);
                    e.update(x, if anomalous { share * ANOMALY_DAMPING } else { share });
                }
                e.n = before.n + 1;
            }
        }

        // Other hosts: a baseline each. Every known host gets a sample (zero
        // if idle), so quiet periods are learned too.
        let known: Vec<IpAddr> = self
            .baseline
            .hosts
            .keys()
            .copied()
            .chain(self.buckets.keys().copied())
            .filter(|ip| !self.members.contains_key(ip))
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        for host in known {
            let bucket = self.buckets.get(&host).unwrap_or(&empty);
            if self.baseline.hosts.len() >= MAX_HOSTS && !self.baseline.hosts.contains_key(&host) {
                continue;
            }
            let hb = self.baseline.hosts.entry(host).or_default();
            for m in Metric::ALL {
                let x = bucket.value(m);
                let e = hb.metrics.entry(m).or_default();
                let anomalous = judge(&self.cfg, &mut self.cooldown, e, m, x, host, bucket, None, &at, names, out);
                e.update(x, if anomalous { alpha * ANOMALY_DAMPING } else { alpha });
            }
        }
        self.buckets.clear();
        self.cooldown.gc(now);
    }
}

impl AnomalyDetector {
    /// Adds what a workload's pods connected to in a bucket to what it is
    /// known to connect to, and raises an alert for what is new to it, once
    /// learned.
    fn learn_destinations(
        &mut self,
        key: String,
        found: BTreeMap<String, NewDestination>,
        at: &Judge,
        out: &mut Vec<Alert>,
    ) {
        let all = &mut self.baseline.destinations;
        if all.len() >= MAX_HOSTS && !all.contains_key(&key) {
            return;
        }
        let since = at.end_ts.as_second();
        let d = all.entry(key.clone()).or_insert_with(|| Destinations { since, ..Default::default() });
        if d.full {
            return;
        }
        let mut new = Vec::new();
        for (label, nd) in found {
            if d.seen.contains(&label) {
                continue;
            }
            if d.seen.len() >= MAX_DESTINATIONS {
                tracing::info!("{key} connects to more than {MAX_DESTINATIONS} destinations: not alerting on new ones");
                d.full = true;
                return;
            }
            d.seen.insert(label.clone());
            new.push((label, nd));
        }
        let learn = self.cfg.new_destinations_learn_secs;
        let learned = since - d.since >= learn as i64;
        let Some((label, first)) = new.first().filter(|_| learned && !self.cfg.learn_only) else { return };
        let outside = new.iter().any(|(_, nd)| !nd.inside);
        let sev = if outside { Severity::Medium } else { Severity::Low };
        let list: Vec<&str> = new.iter().map(|(label, _)| label.as_str()).collect();
        let shown = list.iter().take(TOP).copied().collect::<Vec<_>>().join(", ");
        let more = list.len().saturating_sub(TOP);
        let more = if more > 0 { format!(" and {more} more") } else { String::new() };
        let learning = jiff::Timestamp::from_second(d.since).map(|t| t.to_string()).unwrap_or_default();
        let details: Vec<serde_json::Value> = new
            .iter()
            .map(|(label, nd)| {
                serde_json::json!({
                    "destination": label, "src_ip": nd.src, "dst_ip": nd.dst, "port": nd.port, "transport": nd.transport,
                })
            })
            .collect();
        let alert = Alert::new(
            AlertSource::Network,
            DetectionKind::Anomaly,
            sev,
            "ANOM-NEW-DST",
            "Connection to a destination new to its workload",
        )
        .at(at.end_ts)
        .src(first.src, None)
        .dst(first.dst, (first.port != 0).then_some(first.port))
        .proto(first.transport)
        .tags(["anomaly", "new-destination"])
        .description(format!(
            "{key} connected to {} none of its pods had since {learning}: {shown}{more} (first: {label})",
            if list.len() == 1 { "a destination".to_string() } else { format!("{} destinations", list.len()) },
        ))
        .detail("baseline", &key)
        .detail("new_destinations", details)
        .detail("learning_since", learning);
        out.push(alert);
    }
}

/// A destination a workload's pod connected to.
struct NewDestination {
    src: IpAddr,
    dst: IpAddr,
    port: u16,
    transport: &'static str,
    /// In the cluster: a pod or a Service.
    inside: bool,
}

/// Names a destination so that it lasts as pods come and go, with its port:
/// `workload shop/Deployment/db 5432/tcp`, `service shop/api 8080/tcp`,
/// `api.example.com 443/tcp` (the name the pod looked up), else the
/// address. Also whether it is in the cluster.
fn destination(
    k8s: Option<&K8sEndpoint>,
    name: Option<&str>,
    ip: IpAddr,
    transport: Transport,
    port: u16,
) -> (String, bool) {
    let (what, inside) = match k8s {
        Some(e) => match (&e.service, baseline_key(e)) {
            (Some(s), _) => (format!("service {}/{s}", e.namespace), true),
            (None, Some(key)) if key.contains('/') => (format!("workload {key}"), true),
            (None, Some(key)) => (format!("namespace {key}"), true),
            (None, None) => (ip.to_string(), false),
        },
        None => (name.map_or_else(|| ip.to_string(), str::to_string), false),
    };
    let to = match port {
        0 => transport.name().to_string(),
        port => format!("{port}/{}", transport.name()),
    };
    (format!("{what} {to}"), inside)
}

/// When the bucket being judged ends.
struct Judge {
    end_ts: jiff::Timestamp,
    now: f64,
    bucket_secs: i64,
}

/// Whether `x` is anomalous against `e`, a trusted baseline; raises the
/// alert if so, unless only learning or cooling down. `workload` names the
/// baseline, where it is a workload's.
#[allow(clippy::too_many_arguments)]
fn judge(
    cfg: &AnomalyConfig,
    cooldown: &mut Cooldown<(IpAddr, Metric)>,
    e: &Ewma,
    m: Metric,
    x: f64,
    host: IpAddr,
    bucket: &Bucket,
    workload: Option<&str>,
    at: &Judge,
    names: &NameCache,
    out: &mut Vec<Alert>,
) -> bool {
    if e.n < cfg.warmup_buckets {
        return false;
    }
    let std = e.std().max(0.1 * e.mean).max(m.abs_floor());
    let z = (x - e.mean) / std;
    if z < cfg.z_threshold {
        return false;
    }
    if !cfg.learn_only && cooldown.ready(&(host, m), at.now) {
        let sev = if z >= cfg.z_threshold * 3.0 { Severity::High } else { Severity::Medium };
        let of = workload.map(|w| format!(" of {w}")).unwrap_or_default();
        let mut alert = Alert::new(
            AlertSource::Network,
            DetectionKind::Anomaly,
            sev,
            m.rule_id(),
            format!("Anomalous {}", m.label()),
        )
        .at(at.end_ts)
        .src(host, None)
        .tags(["anomaly", m.name()])
        .description(format!(
            "{host} {} = {} in {}s (baseline{of} {:.0} ± {:.0}, z = {:.1})",
            m.name(),
            x,
            at.bucket_secs,
            e.mean,
            e.std(),
            z
        ))
        .detail("metric", m.name())
        .detail("value", x)
        .detail("baseline_mean", (e.mean * 10.0).round() / 10.0)
        .detail("baseline_std", (e.std() * 10.0).round() / 10.0)
        .detail("z_score", (z * 10.0).round() / 10.0)
        .detail("bucket_secs", at.bucket_secs);
        if let Some(w) = workload {
            alert = alert.detail("baseline", w);
        }
        out.push(bucket.explain(alert, host, m, names, at.now));
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::behavior::testutil::tcp;
    use ids_net::{FlowTable, TcpFlags};

    fn cfg() -> AnomalyConfig {
        AnomalyConfig { warmup_buckets: 10, ..Default::default() }
    }

    fn vars() -> BTreeMap<String, String> {
        ids_core::config::DetectConfig::default().vars
    }

    /// Simulates `minutes` of steady traffic, then one minute with `burst` extra
    /// packets of 1500 bytes.
    fn simulate(det: &mut AnomalyDetector, minutes: u32, burst: u32) -> Vec<Alert> {
        let mut flows = FlowTable::new(60.0, 10_000);
        let mut out = Vec::new();
        let mut feed = |p: Packet, out: &mut Vec<Alert>| {
            let u = flows.update(&p);
            det.on_packet(&p, &u, &NameCache::new(), out);
        };
        for m in 0..minutes {
            for i in 0..5u16 {
                let t = f64::from(m) * 60.0 + f64::from(i) * 10.0;
                feed(tcp("10.0.0.27", 40000 + i, "93.184.216.1", 443, TcpFlags::SYN, t), &mut out);
            }
        }
        let t0 = f64::from(minutes) * 60.0;
        for i in 0..burst {
            let mut p = tcp("10.0.0.27", 50000, "198.51.100.200", 443, TcpFlags::ACK, t0 + f64::from(i) * 0.01);
            p.wire_len = 1500;
            feed(p, &mut out);
        }
        // A packet in the following minute closes the burst bucket.
        feed(tcp("10.0.0.99", 1, "10.0.0.1", 2, TcpFlags::SYN, t0 + 61.0), &mut out);
        out
    }

    #[test]
    fn steady_traffic_is_normal() {
        let mut det = AnomalyDetector::new(cfg(), &vars()).unwrap();
        assert!(simulate(&mut det, 30, 0).is_empty());
    }

    #[test]
    fn burst_is_anomalous() {
        let mut det = AnomalyDetector::new(cfg(), &vars()).unwrap();
        let alerts = simulate(&mut det, 30, 3000);
        let ids: HashSet<_> = alerts.iter().map(|a| a.rule_id.as_str()).collect();
        assert!(ids.contains("ANOM-BYTES-OUT"), "{alerts:#?}");
        assert!(ids.contains("ANOM-PACKETS-OUT"));
        let a = alerts.iter().find(|a| a.rule_id == "ANOM-BYTES-OUT").unwrap();
        assert_eq!(a.src_ip.unwrap().to_string(), "10.0.0.27");
        assert_eq!(a.severity, Severity::High);
    }

    #[test]
    fn no_alerts_during_warmup_or_learn_only() {
        let mut det = AnomalyDetector::new(cfg(), &vars()).unwrap();
        assert!(simulate(&mut det, 5, 3000).is_empty());
        let mut det = AnomalyDetector::new(AnomalyConfig { learn_only: true, ..cfg() }, &vars()).unwrap();
        assert!(simulate(&mut det, 30, 3000).is_empty());
    }

    #[test]
    fn baseline_roundtrip_enables_immediate_detection() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("baseline.json");
        let c = AnomalyConfig { baseline_path: Some(path.clone()), ..cfg() };
        let mut det = AnomalyDetector::new(c.clone(), &vars()).unwrap();
        simulate(&mut det, 30, 0);
        det.save_baseline().unwrap();
        // A fresh detector with the saved baseline needs no warm-up.
        let mut det2 = AnomalyDetector::new(c, &vars()).unwrap();
        assert!(!det2.baseline().hosts.is_empty());
        assert!(!simulate(&mut det2, 1, 3000).is_empty());
        // Mismatched bucket size is rejected.
        let bad = AnomalyConfig { baseline_path: Some(path), bucket_secs: 30, ..cfg() };
        assert!(AnomalyDetector::new(bad, &vars()).is_err());
    }

    /// Closes a bucket of `pkts` for a host known to be quiet.
    fn spike(names: &NameCache, pkts: Vec<Packet>) -> Vec<Alert> {
        let mut det = AnomalyDetector::new(cfg(), &vars()).unwrap();
        simulate(&mut det, 30, 0);
        let (mut flows, mut out) = (FlowTable::new(60.0, 100_000), Vec::new());
        for p in pkts {
            let u = flows.update(&p);
            det.on_packet(&p, &u, names, &mut out);
        }
        det.flush(names, &mut out);
        out
    }

    fn find<'a>(alerts: &'a [Alert], id: &str) -> &'a Alert {
        alerts.iter().find(|a| a.rule_id == id).unwrap_or_else(|| panic!("no {id} in {alerts:#?}"))
    }

    #[test]
    fn alerts_name_the_busiest_peers_and_ports() {
        let t = 40.0 * 60.0;
        let mut names = NameCache::new();
        let query = ids_net::dns::build_query(1, "backup.example", 1);
        let answer = ids_net::dns::build_response(&query, None, &["198.51.100.7".parse().unwrap()], 60);
        let mut dns = tcp("10.0.0.2", 53, "10.0.0.27", 40_000, 0, t);
        dns.app = ids_net::AppLayer::Dns(ids_net::dns::parse(&answer).unwrap());
        names.on_packet(&dns);

        // 300 connections to as many hosts, and one large upload.
        let mut pkts: Vec<_> = (0..300u16)
            .map(|i| {
                let port = if i < 200 { 443 } else { 6881 };
                tcp("10.0.0.27", 1000 + i, &format!("203.0.{}.{}", i / 200, i % 200), port, TcpFlags::SYN, t)
            })
            .collect();
        for _ in 0..3000 {
            let p = tcp("10.0.0.27", 50_000, "198.51.100.7", 22, TcpFlags::ACK, t + 1.0);
            pkts.push(Packet { wire_len: 1500, ..p });
        }
        let alerts = spike(&names, pkts);

        let fanout = find(&alerts, "ANOM-FANOUT-HOSTS");
        let ports = &fanout.details["top_ports"];
        assert_eq!(ports[0]["port"], "443/tcp");
        assert_eq!(ports[0]["flows"], 200);
        assert_eq!(ports[1]["port"], "6881/tcp");
        assert_eq!(fanout.details["top_peers"].as_array().unwrap().len(), TOP);

        let bytes = find(&alerts, "ANOM-BYTES-OUT");
        let peer = &bytes.details["top_peers"][0];
        assert_eq!(peer["ip"], "198.51.100.7");
        assert_eq!(peer["name"], "backup.example");
        assert_eq!(peer["bytes"], 4_500_000);
        let text = bytes.description.as_ref().unwrap();
        assert!(text.contains("top peer 198.51.100.7 (backup.example) 100%; top port 22/tcp 100%"), "{text}");
    }

    #[test]
    fn a_server_is_described_by_its_own_port() {
        let t = 40.0 * 60.0;
        let mut pkts = Vec::new();
        for i in 0..200u16 {
            let client = format!("203.0.113.{i}");
            pkts.push(tcp(&client, 30_000 + i, "10.0.0.27", 443, TcpFlags::SYN, t));
            for _ in 0..20 {
                let p = tcp("10.0.0.27", 443, &client, 30_000 + i, TcpFlags::ACK, t + 1.0);
                pkts.push(Packet { wire_len: 1500, ..p });
            }
        }
        let alerts = spike(&NameCache::new(), pkts);
        let a = find(&alerts, "ANOM-BYTES-OUT");
        assert_eq!(a.details["top_ports"].as_array().unwrap().len(), 1, "one service, not 200 client ports");
        assert_eq!(a.details["top_ports"][0]["port"], "443/tcp");
        assert_eq!(a.details["top_ports"][0]["side"], "local");
        assert!(a.description.as_ref().unwrap().contains("top port local 443/tcp 100%"));
    }

    #[test]
    fn a_full_tally_keeps_the_busiest() {
        let mut map = HashMap::new();
        for _ in 0..50 {
            tally(&mut map, 0u32, 100, false);
        }
        for i in 1..=3 * MAX_TALLY as u32 {
            tally(&mut map, i, 100, true);
            assert!(map.len() <= MAX_TALLY);
        }
        assert_eq!(top(&map, Metric::BytesOut)[0].0, 0);
        // It opened no connections, so it has no part in a connection spike.
        assert!(top(&map, Metric::FlowsOut).iter().all(|(k, _)| *k != 0));
    }

    #[test]
    fn unmonitored_hosts_ignored() {
        let mut det =
            AnomalyDetector::new(AnomalyConfig { monitored: "192.168.0.0/16".into(), ..cfg() }, &vars()).unwrap();
        assert!(simulate(&mut det, 30, 3000).is_empty());
        assert!(det.baseline().hosts.is_empty());
    }

    /// Pods by address: `10.244.0.<n>` is replica n of `shop/checkout`,
    /// from `t0`; `10.244.9.<n>`, of `shop/other`.
    fn pods() -> PodOf {
        Box::new(|ip, _| {
            let s = ip.to_string();
            if s == "10.96.0.10" {
                return Some(K8sEndpoint {
                    namespace: "shop".into(),
                    service: Some("api".into()),
                    ..Default::default()
                });
            }
            let workload = if s.starts_with("10.244.0.") {
                "Deployment/checkout"
            } else if s.starts_with("10.244.9.") {
                "Deployment/other"
            } else if s.starts_with("10.244.5.") {
                "StatefulSet/db"
            } else {
                return None;
            };
            Some(K8sEndpoint {
                namespace: "shop".into(),
                pod: Some(format!("pod-{s}")),
                workload: Some(workload.into()),
                ..Default::default()
            })
        })
    }

    /// `minutes` of steady traffic from each of `replicas` pods, starting at
    /// minute `from`; then, from `burster`, a burst.
    fn replicas(
        det: &mut AnomalyDetector,
        from: u32,
        minutes: u32,
        replicas: &[&str],
        burster: Option<&str>,
    ) -> Vec<Alert> {
        let mut flows = FlowTable::new(60.0, 10_000);
        let mut out = Vec::new();
        let mut feed = |p: Packet, out: &mut Vec<Alert>| {
            let u = flows.update(&p);
            det.on_packet(&p, &u, &NameCache::new(), out);
        };
        for m in from..from + minutes {
            for (r, ip) in replicas.iter().enumerate() {
                for i in 0..5u16 {
                    let t = f64::from(m) * 60.0 + f64::from(i) * 10.0 + r as f64;
                    feed(tcp(ip, 40000 + i, "93.184.216.1", 443, TcpFlags::SYN, t), &mut out);
                }
            }
        }
        let t0 = f64::from(from + minutes) * 60.0;
        if let Some(ip) = burster {
            for i in 0..3000u32 {
                let mut p = tcp(ip, 50000, "198.51.100.200", 443, TcpFlags::ACK, t0 + f64::from(i) * 0.01);
                p.wire_len = 1500;
                feed(p, &mut out);
            }
        }
        feed(tcp("10.0.0.99", 1, "10.0.0.1", 2, TcpFlags::SYN, t0 + 61.0), &mut out);
        out
    }

    /// Connections `(from, to, port)`, each opened once a minute for
    /// `minutes` from minute `from`; then a packet that closes the last
    /// bucket. Returns the new-destination alerts.
    fn connect(det: &mut AnomalyDetector, from: u32, minutes: u32, conns: &[(&str, &str, u16)]) -> Vec<Alert> {
        let mut flows = FlowTable::new(30.0, 10_000);
        let mut out = Vec::new();
        let mut feed = |p: Packet, out: &mut Vec<Alert>| {
            let u = flows.update(&p);
            det.on_packet(&p, &u, &NameCache::new(), out);
        };
        for m in from..from + minutes {
            for (i, (src, dst, port)) in conns.iter().enumerate() {
                let t = f64::from(m) * 60.0 + i as f64 * 0.1;
                feed(tcp(src, 40000 + m as u16, dst, *port, TcpFlags::SYN, t), &mut out);
            }
        }
        feed(tcp("10.0.0.99", 1, "10.0.0.1", 2, TcpFlags::SYN, f64::from(from + minutes) * 60.0 + 61.0), &mut out);
        out.retain(|a| a.rule_id == "ANOM-NEW-DST");
        out
    }

    fn learns_destinations() -> AnomalyDetector {
        let cfg = AnomalyConfig { new_destinations_learn_secs: 600, ..cfg() };
        let mut det = AnomalyDetector::new(cfg, &vars()).unwrap();
        det.name_pods(pods());
        det
    }

    #[test]
    fn a_destination_new_to_a_workload_is_flagged_once_learned() {
        let mut det = learns_destinations();
        let usual = [
            ("10.244.0.1", "93.184.216.1", 443),
            ("10.244.0.2", "10.244.5.1", 5432),
            ("10.244.0.1", "10.96.0.10", 8080),
        ];
        assert!(connect(&mut det, 0, 15, &usual).is_empty(), "learning");
        let seen = &det.baseline.destinations["shop/Deployment/checkout"].seen;
        let want = ["93.184.216.1 443/tcp", "service shop/api 8080/tcp", "workload shop/StatefulSet/db 5432/tcp"];
        assert_eq!(seen.iter().map(String::as_str).collect::<Vec<_>>(), want);

        // A replica never seen before, to another of db's pods: nothing new.
        let alerts =
            connect(&mut det, 16, 1, &[("10.244.0.7", "10.244.5.2", 5432), ("10.244.0.7", "10.96.0.10", 8080)]);
        assert!(alerts.is_empty(), "{alerts:?}");

        // Out of the cluster, somewhere new: medium.
        let alerts = connect(&mut det, 17, 1, &[("10.244.0.1", "198.51.100.9", 22)]);
        assert_eq!(alerts.len(), 1);
        let a = &alerts[0];
        assert_eq!(a.severity, Severity::Medium);
        assert_eq!(a.src_ip, Some("10.244.0.1".parse().unwrap()));
        assert_eq!(a.dst_ip, Some("198.51.100.9".parse().unwrap()));
        assert_eq!(a.dst_port, Some(22));
        assert_eq!(a.details["baseline"], "shop/Deployment/checkout");
        assert_eq!(a.details["new_destinations"][0]["destination"], "198.51.100.9 22/tcp");
        assert!(a.description.as_deref().unwrap().contains("shop/Deployment/checkout connected to a destination"));
        // Once only.
        assert!(connect(&mut det, 18, 1, &[("10.244.0.2", "198.51.100.9", 22)]).is_empty());

        // In the cluster, a new port on a known workload: low, and listed
        // together with others in one alert a bucket.
        let alerts = connect(&mut det, 19, 1, &[("10.244.0.2", "10.244.5.3", 22), ("10.244.0.1", "10.244.5.1", 23)]);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].severity, Severity::Low);
        assert_eq!(alerts[0].details["new_destinations"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn workloads_are_learned_separately() {
        let mut det = learns_destinations();
        connect(&mut det, 0, 15, &[("10.244.0.1", "93.184.216.1", 443), ("10.244.9.1", "10.244.5.1", 5432)]);
        // Where `other` goes is new to checkout.
        let alerts = connect(&mut det, 16, 1, &[("10.244.0.1", "10.244.5.1", 5432)]);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].details["baseline"], "shop/Deployment/checkout");
        // Addresses that are not pods have none.
        assert!(det.baseline.destinations.keys().all(|k| k.starts_with("shop/")));
    }

    #[test]
    fn nothing_is_new_while_learning_or_when_off() {
        let mut det = learns_destinations();
        connect(&mut det, 0, 1, &[("10.244.0.1", "93.184.216.1", 443)]);
        let alerts = connect(&mut det, 5, 1, &[("10.244.0.1", "198.51.100.9", 22)]);
        assert!(alerts.is_empty(), "still learning");
        assert_eq!(det.baseline.destinations["shop/Deployment/checkout"].seen.len(), 2);

        let cfg = AnomalyConfig { new_destinations_learn_secs: 0, ..cfg() };
        let mut det = AnomalyDetector::new(cfg, &vars()).unwrap();
        det.name_pods(pods());
        connect(&mut det, 0, 15, &[("10.244.0.1", "93.184.216.1", 443)]);
        assert!(connect(&mut det, 16, 1, &[("10.244.0.1", "198.51.100.9", 22)]).is_empty());
        assert!(det.baseline.destinations.is_empty());
    }

    #[test]
    fn a_workload_with_too_many_destinations_is_left_out() {
        let mut det = learns_destinations();
        connect(&mut det, 0, 15, &[("10.244.0.1", "93.184.216.1", 443)]);
        let d = det.baseline.destinations.get_mut("shop/Deployment/checkout").unwrap();
        d.seen.extend((0..MAX_DESTINATIONS).map(|n| format!("host-{n}")));
        assert!(connect(&mut det, 16, 1, &[("10.244.0.1", "198.51.100.9", 22)]).is_empty());
        let d = &det.baseline.destinations["shop/Deployment/checkout"];
        assert!(d.full);
        assert!(connect(&mut det, 17, 1, &[("10.244.0.1", "198.51.100.10", 22)]).is_empty());
    }

    #[test]
    fn names_destinations_so_they_last() {
        let ip: IpAddr = "10.244.5.7".parse().unwrap();
        let pod = |workload: Option<&str>| K8sEndpoint {
            namespace: "shop".into(),
            pod: Some("p".into()),
            workload: workload.map(str::to_string),
            ..Default::default()
        };
        let name = |k8s: Option<&K8sEndpoint>, dns: Option<&str>, t, port| destination(k8s, dns, ip, t, port);
        let tcp = Transport::Tcp;
        assert_eq!(
            name(Some(&pod(Some("StatefulSet/db"))), None, tcp, 5432),
            ("workload shop/StatefulSet/db 5432/tcp".into(), true)
        );
        assert_eq!(name(Some(&pod(None)), None, tcp, 80), ("namespace shop 80/tcp".into(), true));
        let svc = K8sEndpoint { namespace: "shop".into(), service: Some("api".into()), ..Default::default() };
        assert_eq!(name(Some(&svc), Some("ignored"), Transport::Udp, 53), ("service shop/api 53/udp".into(), true));
        assert_eq!(name(None, Some("api.example.com"), tcp, 443), ("api.example.com 443/tcp".into(), false));
        assert_eq!(name(None, None, Transport::Icmp, 0), ("10.244.5.7 icmp".into(), false));
    }

    #[test]
    fn a_new_pod_is_judged_by_its_workload_from_its_first_minute() {
        let mut det = AnomalyDetector::new(cfg(), &vars()).unwrap();
        det.name_pods(pods());
        // Three replicas, learned for 30 minutes: normal.
        let three = ["10.244.0.1", "10.244.0.2", "10.244.0.3"];
        assert!(replicas(&mut det, 0, 30, &three, None).is_empty());
        assert!(det.baseline.workloads.contains_key("shop/Deployment/checkout"));
        assert!(det.baseline.hosts.keys().all(|ip| !ip.to_string().starts_with("10.244.")), "no baseline per address");
        // A replica never seen before bursts in its first minute.
        let alerts = replicas(&mut det, 31, 1, &three, Some("10.244.0.50"));
        let a = alerts.iter().find(|a| a.rule_id == "ANOM-BYTES-OUT").expect("judged by its workload");
        assert_eq!(a.src_ip, Some("10.244.0.50".parse().unwrap()));
        assert_eq!(a.details["baseline"], "shop/Deployment/checkout");
        assert!(a.description.as_deref().unwrap().contains("baseline of shop/Deployment/checkout"));
    }

    #[test]
    fn scaling_up_is_not_anomalous() {
        let mut det = AnomalyDetector::new(cfg(), &vars()).unwrap();
        det.name_pods(pods());
        assert!(replicas(&mut det, 0, 30, &["10.244.0.1", "10.244.0.2"], None).is_empty());
        let ten: Vec<String> = (1..=10).map(|n| format!("10.244.0.{n}")).collect();
        let ten: Vec<&str> = ten.iter().map(String::as_str).collect();
        assert!(replicas(&mut det, 31, 5, &ten, None).is_empty());
        // History is counted in buckets, however many replicas: 30 + 5, and
        // the quiet one closed after each.
        let n = det.baseline.workloads["shop/Deployment/checkout"].metrics[&Metric::FlowsOut].n;
        assert_eq!(n, 30 + 1 + 5 + 1);
    }

    #[test]
    fn ended_pods_are_not_sampled() {
        let mut det = AnomalyDetector::new(cfg(), &vars()).unwrap();
        let gone = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let g = gone.clone();
        let mut inner = pods();
        det.name_pods(Box::new(move |ip, at| {
            (ip.to_string() != "10.244.0.2" || !g.load(std::sync::atomic::Ordering::Relaxed)).then(|| inner(ip, at))?
        }));
        replicas(&mut det, 0, 3, &["10.244.0.1", "10.244.0.2"], None);
        assert_eq!(det.members.len(), 2);
        // One goes quiet: still sampled, as idle, while it lasts.
        replicas(&mut det, 4, 1, &["10.244.0.1"], None);
        assert_eq!(det.members.len(), 2);
        gone.store(true, std::sync::atomic::Ordering::Relaxed);
        replicas(&mut det, 6, 1, &["10.244.0.1"], None);
        assert_eq!(det.members.keys().map(|ip| ip.to_string()).collect::<Vec<_>>(), ["10.244.0.1"]);
    }

    #[test]
    fn a_reused_address_does_not_inherit_a_baseline() {
        let mut det = AnomalyDetector::new(cfg(), &vars()).unwrap();
        // Learned per address, before ids could name pods.
        assert!(replicas(&mut det, 0, 30, &["10.244.9.1"], None).is_empty());
        assert!(det.baseline.hosts.contains_key(&"10.244.9.1".parse().unwrap()));
        // Now the address is a pod's, of a workload not seen yet: no
        // baseline at all, rather than the address's.
        det.name_pods(pods());
        assert!(replicas(&mut det, 31, 1, &[], Some("10.244.9.1")).is_empty());
        assert!(!det.baseline.hosts.contains_key(&"10.244.9.1".parse().unwrap()));
        assert!(det.baseline.workloads.contains_key("shop/Deployment/other"));
    }

    #[test]
    fn names_the_baseline_a_pod_goes_to() {
        let pod = |workload: Option<&str>| K8sEndpoint {
            namespace: "shop".into(),
            pod: Some("p".into()),
            workload: workload.map(str::to_string),
            ..Default::default()
        };
        let key = |w| baseline_key(&pod(w));
        assert_eq!(key(Some("Deployment/checkout")).as_deref(), Some("shop/Deployment/checkout"));
        assert_eq!(key(Some("StatefulSet/db")).as_deref(), Some("shop/StatefulSet/db"));
        assert_eq!(key(Some("Job/backup-29384756")).as_deref(), Some("shop/CronJob/backup"));
        assert_eq!(key(Some("Job/migrate-v2")).as_deref(), Some("shop"), "a one-off Job");
        assert_eq!(key(Some("Job/123")).as_deref(), Some("shop"));
        assert_eq!(key(None).as_deref(), Some("shop"), "a bare pod");
        let svc = K8sEndpoint { namespace: "shop".into(), service: Some("api".into()), ..Default::default() };
        assert_eq!(baseline_key(&svc), None);
    }

    #[test]
    fn workload_baselines_are_saved() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("baseline.json");
        let mut det =
            AnomalyDetector::new(AnomalyConfig { baseline_path: Some(path.clone()), ..cfg() }, &vars()).unwrap();
        det.name_pods(pods());
        replicas(&mut det, 0, 3, &["10.244.0.1"], None);
        det.save_baseline().unwrap();
        let loaded = Baseline::load(&path).unwrap();
        assert!(loaded.workloads.contains_key("shop/Deployment/checkout"));
        assert_eq!(
            loaded.destinations["shop/Deployment/checkout"],
            det.baseline.destinations["shop/Deployment/checkout"]
        );
        assert!(loaded.destinations["shop/Deployment/checkout"].seen.contains("93.184.216.1 443/tcp"));
        // A baseline saved before workloads existed still loads.
        std::fs::write(&path, r#"{"version": 1, "bucket_secs": 60, "hosts": {}}"#).unwrap();
        let old = Baseline::load(&path).unwrap();
        assert!(old.workloads.is_empty() && old.destinations.is_empty());
    }

    #[test]
    fn ewma_converges() {
        let mut e = Ewma::default();
        for _ in 0..500 {
            e.update(10.0, 0.05);
        }
        assert!((e.mean - 10.0).abs() < 1e-9);
        assert!(e.std() < 1e-6);
    }
}
