//! The engine: one place where packets and host events go in and alerts come
//! out. It is single-threaded and deterministic; callers feed it from a
//! channel (see the `ids` binary's pipeline).

use crate::anomaly::AnomalyDetector;
use crate::behavior::*;
use crate::intel::{IntelDetector, IntelFeed, IntelSet};
use crate::rules::{PacketCtx, RuleSet, ThresholdTracker};
use ids_core::config::DetectConfig;
use ids_core::{Alert, HostEvent};
use ids_net::names::NameCache;
use ids_net::quic::InitialAssembler;
use ids_net::tls::HelloAssembler;
use ids_net::{AppLayer, FlowTable, Packet, Transport};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::Arc;

/// Statistics exposed to the dashboard and the CLI.
#[derive(Debug, Clone, Default, Serialize)]
pub struct EngineSnapshot {
    pub packets: u64,
    pub bytes: u64,
    pub protocols: BTreeMap<&'static str, u64>,
    pub dns_queries: u64,
    pub http_requests: u64,
    pub tls_hellos: u64,
    /// (client, address) pairs with a name from DNS.
    pub dns_names: usize,
    /// Indicators loaded from threat-intel lists.
    pub intel_indicators: usize,
    pub host_events: u64,
    pub flows_total: u64,
    pub flows_active: usize,
    pub alerts: u64,
    pub alerts_by_detector: BTreeMap<String, u64>,
    pub rules_network: usize,
    pub rules_host: usize,
    pub anomaly_hosts: usize,
    pub top_talkers: Vec<Talker>,
    /// Timestamp of the most recent packet or event (RFC 3339).
    pub last_event: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Talker {
    pub ip: IpAddr,
    pub bytes: u64,
}

const MAX_TALKERS: usize = 50_000;

pub struct Engine {
    rules: RuleSet,
    thresholds: ThresholdTracker,
    flows: FlowTable,
    net: Vec<Box<dyn NetDetector>>,
    host: Vec<Box<dyn HostDetector>>,
    anomaly: Option<AnomalyDetector>,
    intel: Option<IntelDetector>,
    stats: EngineSnapshot,
    talkers: HashMap<IpAddr, u64>,
    tls: HelloAssembler,
    quic: InitialAssembler,
    names: NameCache,
    last_expire: f64,
    last_gc: f64,
    last_ts: f64,
}

impl Engine {
    pub fn new(cfg: &DetectConfig, rules: RuleSet) -> anyhow::Result<Engine> {
        let mut net: Vec<Box<dyn NetDetector>> = Vec::new();
        if cfg.portscan.enabled {
            net.push(Box::new(PortScanDetector::new(cfg.portscan.clone())));
        }
        if cfg.synflood.enabled {
            net.push(Box::new(SynFloodDetector::new(cfg.synflood.clone())));
        }
        if cfg.bruteforce.enabled {
            net.push(Box::new(BruteForceDetector::new(cfg.bruteforce.clone())));
        }
        if cfg.dns_tunnel.enabled {
            net.push(Box::new(DnsTunnelDetector::new(cfg.dns_tunnel.clone())));
        }
        if cfg.beacon.enabled {
            net.push(Box::new(BeaconDetector::new(cfg.beacon.clone(), &cfg.vars)?));
        }
        let mut host: Vec<Box<dyn HostDetector>> = Vec::new();
        if cfg.host_auth.enabled {
            host.push(Box::new(HostAuthDetector::new(cfg.host_auth.clone())));
        }
        if cfg.file_integrity.enabled {
            host.push(Box::new(FileIntegrityDetector));
        }
        let anomaly =
            if cfg.anomaly.enabled { Some(AnomalyDetector::new(cfg.anomaly.clone(), &cfg.vars)?) } else { None };
        let intel = if cfg.intel.lists.is_empty() { None } else { Some(IntelDetector::new(&cfg.intel, &cfg.vars)?) };
        let stats =
            EngineSnapshot { rules_network: rules.net.len(), rules_host: rules.host.len(), ..Default::default() };
        Ok(Engine {
            rules,
            thresholds: ThresholdTracker::default(),
            flows: FlowTable::new(cfg.flow_timeout_secs as f64, cfg.max_flows),
            net,
            host,
            anomaly,
            intel,
            stats,
            talkers: HashMap::new(),
            tls: HelloAssembler::new(),
            quic: InitialAssembler::new(),
            names: NameCache::new(),
            last_expire: 0.0,
            last_gc: 0.0,
            last_ts: 0.0,
        })
    }

    /// Swaps in a new rule set (e.g. after a reload) keeping all other state.
    pub fn replace_rules(&mut self, rules: RuleSet) {
        self.stats.rules_network = rules.net.len();
        self.stats.rules_host = rules.host.len();
        self.rules = rules;
        self.thresholds = ThresholdTracker::default();
    }

    pub fn process_packet(&mut self, pkt: &Packet, out: &mut Vec<Alert>) {
        // A ClientHello split over several TCP segments, or carried in
        // QUIC Initial packets, is analysed with the packet that completes it.
        let hello = match (pkt.transport, &pkt.app) {
            (Transport::Tcp, AppLayer::None) => self.tls.on_packet(pkt),
            (Transport::Udp, AppLayer::None) => self.quic.on_packet(pkt),
            _ => None,
        };
        let completed;
        let pkt = match hello {
            Some(hello) => {
                completed = Packet { app: AppLayer::Tls(hello), ..pkt.clone() };
                &completed
            }
            None => pkt,
        };
        let start = out.len();
        let now = pkt.ts_secs();
        self.names.on_packet(pkt);
        self.last_ts = self.last_ts.max(now);
        self.stats.packets += 1;
        self.stats.bytes += pkt.wire_len as u64;
        *self.stats.protocols.entry(pkt.transport.name()).or_default() += 1;
        if pkt.dns().is_some_and(|d| !d.is_response) {
            self.stats.dns_queries += 1;
        }
        if pkt.http().is_some() {
            self.stats.http_requests += 1;
        }
        if pkt.tls().is_some() {
            self.stats.tls_hellos += 1;
        }
        if self.talkers.len() < MAX_TALKERS || self.talkers.contains_key(&pkt.src_ip) {
            *self.talkers.entry(pkt.src_ip).or_default() += pkt.wire_len as u64;
        }

        let flow = self.flows.update(pkt);

        // Signatures.
        let mut cx = PacketCtx::new(pkt);
        for rule in &self.rules.net {
            if !rule.matches(&mut cx) {
                continue;
            }
            let fire = match &rule.meta.threshold {
                Some(t) => self.thresholds.check(&rule.meta.id, t, Some(pkt.src_ip), Some(pkt.dst_ip), now).map(Some),
                None => Some(None),
            };
            if let Some(count) = fire {
                let mut a = rule.alert(pkt);
                if let Some(c) = count {
                    a = a.detail("match_count", c);
                }
                out.push(a);
                *self.stats.alerts_by_detector.entry("signature".into()).or_default() += 1;
            }
        }

        // Behaviour.
        for det in &mut self.net {
            let before = out.len();
            det.on_packet(pkt, &flow, out);
            if out.len() > before {
                *self.stats.alerts_by_detector.entry(det.name().into()).or_default() += (out.len() - before) as u64;
            }
        }

        // Threat intel.
        if let Some(intel) = &mut self.intel {
            let before = out.len();
            intel.on_packet(pkt, &flow, out);
            if out.len() > before {
                *self.stats.alerts_by_detector.entry("intel".into()).or_default() += (out.len() - before) as u64;
            }
        }

        // Anomaly.
        if let Some(an) = &mut self.anomaly {
            let before = out.len();
            an.on_packet(pkt, &flow, out);
            if out.len() > before {
                *self.stats.alerts_by_detector.entry("anomaly".into()).or_default() += (out.len() - before) as u64;
            }
        }

        if now - self.last_expire >= 1.0 {
            self.last_expire = now;
            self.flows.expire(now);
        }
        self.maybe_gc(now);
        // Name the destination from the source's DNS lookups.
        for a in &mut out[start..] {
            if let (None, Some(src), Some(dst)) = (&a.dst_name, a.src_ip, a.dst_ip) {
                a.dst_name = self.names.lookup(src, dst, now).map(str::to_string);
            }
        }
        self.stats.dns_names = self.names.len();
        self.stats.alerts += (out.len() - start) as u64;
    }

    pub fn process_host_event(&mut self, ev: &HostEvent, out: &mut Vec<Alert>) {
        let start = out.len();
        let now = ids_core::util::ts_secs(ev.ts());
        self.last_ts = self.last_ts.max(now);
        self.stats.host_events += 1;
        for rule in &self.rules.host {
            if !rule.matches(ev) {
                continue;
            }
            let src = match ev {
                HostEvent::Auth { src_ip, .. } => *src_ip,
                _ => None,
            };
            let fire = match &rule.meta.threshold {
                Some(t) => self.thresholds.check(&rule.meta.id, t, src, None, now).map(Some),
                None => Some(None),
            };
            if let Some(count) = fire {
                let mut a = rule.alert(ev);
                if let Some(c) = count {
                    a = a.detail("match_count", c);
                }
                out.push(a);
                *self.stats.alerts_by_detector.entry("signature".into()).or_default() += 1;
            }
        }
        for det in &mut self.host {
            let before = out.len();
            det.on_event(ev, out);
            if out.len() > before {
                *self.stats.alerts_by_detector.entry(det.name().into()).or_default() += (out.len() - before) as u64;
            }
        }
        self.maybe_gc(now);
        self.stats.alerts += (out.len() - start) as u64;
    }

    /// Finishes in-progress aggregation (call at the end of a capture file).
    pub fn flush(&mut self, out: &mut Vec<Alert>) {
        if let Some(an) = &mut self.anomaly {
            let before = out.len();
            an.flush(out);
            let n = (out.len() - before) as u64;
            if n > 0 {
                *self.stats.alerts_by_detector.entry("anomaly".into()).or_default() += n;
                self.stats.alerts += n;
            }
        }
    }

    fn maybe_gc(&mut self, now: f64) {
        if now - self.last_gc < 10.0 {
            return;
        }
        self.last_gc = now;
        for d in &mut self.net {
            d.gc(now);
        }
        for d in &mut self.host {
            d.gc(now);
        }
        if let Some(intel) = &mut self.intel {
            intel.gc(now);
        }
        self.thresholds.gc(now);
    }

    pub fn save_baseline(&self) -> anyhow::Result<()> {
        match &self.anomaly {
            Some(a) => a.save_baseline(),
            None => Ok(()),
        }
    }

    pub fn baseline(&self) -> Option<&crate::anomaly::Baseline> {
        self.anomaly.as_ref().map(|a| a.baseline())
    }

    pub fn snapshot(&self) -> EngineSnapshot {
        let mut s = self.stats.clone();
        s.flows_total = self.flows.total_flows;
        s.flows_active = self.flows.len();
        s.anomaly_hosts = self.anomaly.as_ref().map_or(0, |a| a.baseline().hosts.len());
        s.intel_indicators = self.intel.as_ref().map_or(0, |i| i.set().len());
        let mut talkers: Vec<Talker> = self.talkers.iter().map(|(ip, b)| Talker { ip: *ip, bytes: *b }).collect();
        talkers.sort_by_key(|t| std::cmp::Reverse(t.bytes));
        talkers.truncate(10);
        s.top_talkers = talkers;
        if self.last_ts > 0.0 {
            s.last_event = Some(ids_core::util::secs_to_ts(self.last_ts).to_rfc3339());
        }
        s
    }

    pub fn active_detectors(&self) -> Vec<&'static str> {
        let mut v: Vec<&'static str> =
            self.net.iter().map(|d| d.name()).chain(self.host.iter().map(|d| d.name())).collect();
        if self.anomaly.is_some() {
            v.push("anomaly");
        }
        if self.intel.is_some() {
            v.push("intel");
        }
        v
    }

    /// Where a refresher hands this engine new threat-intel lists (see
    /// [`crate::intel::spawn_refresher`]); `None` when none are configured.
    pub fn intel_feed(&self) -> Option<Arc<IntelFeed>> {
        self.intel.as_ref().map(IntelDetector::feed)
    }

    /// The loaded threat-intel lists, if any are configured.
    pub fn intel(&self) -> Option<&IntelSet> {
        self.intel.as_ref().map(IntelDetector::set)
    }
}
