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

use crate::rules::IpList;
use crate::window::{make_room, Cooldown, MAX_KEYS};
use ids_core::config::AnomalyConfig;
use ids_core::{Alert, AlertSource, DetectionKind, Severity};
use ids_net::names::NameCache;
use ids_net::{FlowUpdate, Packet, Transport};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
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
}

impl Baseline {
    pub fn load(path: &Path) -> anyhow::Result<Baseline> {
        let text = std::fs::read_to_string(path)?;
        Ok(serde_json::from_str(&text)?)
    }

    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(self)?)?;
        std::fs::rename(tmp, path)?;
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

#[derive(Default)]
struct Bucket {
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
}

/// Hard cap on profiled hosts, to bound memory.
const MAX_HOSTS: usize = 20_000;
/// Damping applied when learning from an anomalous bucket.
const ANOMALY_DAMPING: f64 = 0.1;

impl AnomalyDetector {
    pub fn new(cfg: AnomalyConfig, vars: &BTreeMap<String, String>) -> anyhow::Result<Self> {
        let monitored = IpList::parse_str(&cfg.monitored, vars)?;
        let mut baseline = Baseline { version: 1, bucket_secs: cfg.bucket_secs, hosts: BTreeMap::new() };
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
            tracing::info!("loaded anomaly baseline for {} hosts from {}", loaded.hosts.len(), path.display());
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
        })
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
        let bucket = |b: &Bucket| b.dsts.len() + b.peers.len() + b.services.len();
        self.baseline.hosts.len() + self.buckets.values().map(bucket).sum::<usize>() + self.cooldown.len()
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
        // Every known host gets a sample (zero if idle), so quiet periods are learned too.
        let known: Vec<IpAddr> = self
            .baseline
            .hosts
            .keys()
            .copied()
            .chain(self.buckets.keys().copied())
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        let empty = Bucket::default();
        for host in known {
            let bucket = self.buckets.get(&host).unwrap_or(&empty);
            if self.baseline.hosts.len() >= MAX_HOSTS && !self.baseline.hosts.contains_key(&host) {
                continue;
            }
            let hb = self.baseline.hosts.entry(host).or_default();
            for m in Metric::ALL {
                let x = bucket.value(m);
                let e = hb.metrics.entry(m).or_default();
                let mut anomalous = false;
                if e.n >= self.cfg.warmup_buckets {
                    let std = e.std().max(0.1 * e.mean).max(m.abs_floor());
                    let z = (x - e.mean) / std;
                    if z >= self.cfg.z_threshold {
                        anomalous = true;
                        if !self.cfg.learn_only && self.cooldown.ready(&(host, m), now) {
                            let sev = if z >= self.cfg.z_threshold * 3.0 { Severity::High } else { Severity::Medium };
                            let alert = Alert::new(
                                AlertSource::Network,
                                DetectionKind::Anomaly,
                                sev,
                                m.rule_id(),
                                format!("Anomalous {}", m.label()),
                            )
                            .at(end_ts)
                            .src(host, None)
                            .tags(["anomaly", m.name()])
                            .description(format!(
                                "{host} {} = {} in {}s (baseline {:.0} ± {:.0}, z = {:.1})",
                                m.name(),
                                x,
                                bucket_secs,
                                e.mean,
                                e.std(),
                                z
                            ))
                            .detail("metric", m.name())
                            .detail("value", x)
                            .detail("baseline_mean", (e.mean * 10.0).round() / 10.0)
                            .detail("baseline_std", (e.std() * 10.0).round() / 10.0)
                            .detail("z_score", (z * 10.0).round() / 10.0)
                            .detail("bucket_secs", bucket_secs);
                            out.push(bucket.explain(alert, host, m, names, now));
                        }
                    }
                }
                e.update(x, if anomalous { alpha * ANOMALY_DAMPING } else { alpha });
            }
        }
        self.buckets.clear();
        self.cooldown.gc(now);
    }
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
