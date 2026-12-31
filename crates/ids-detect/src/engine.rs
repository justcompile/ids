//! The engine: one place where packets and host events go in and alerts come
//! out. It is single-threaded and deterministic; callers feed it from a
//! channel (see the `ids` binary's pipeline).

use crate::anomaly::AnomalyDetector;
use crate::behavior::*;
use crate::intel::{IntelDetector, IntelFeed, IntelSet};
use crate::rules::{JoinCtx, NetRule, PacketCtx, RuleSet, ThresholdTracker};
use crate::suppress::Suppressions;
use crate::window::make_room;
use ids_core::config::DetectConfig;
use ids_core::{Alert, HostEvent};
use ids_net::http;
use ids_net::names::NameCache;
use ids_net::quic::InitialAssembler;
use ids_net::stream::StreamTable;
use ids_net::{AppLayer, FlowKey, FlowTable, Packet, Transport};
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
    /// Matches silenced by `[[detect.suppress]]`; not counted in `alerts`.
    pub suppressed: u64,
    pub rules_network: usize,
    pub rules_host: usize,
    pub anomaly_hosts: usize,
    /// Workloads in Kubernetes with a baseline.
    pub anomaly_workloads: usize,
    pub top_talkers: Vec<Talker>,
    /// Entries each table holds in memory; all are capped.
    pub tracked: BTreeMap<&'static str, usize>,
    /// Timestamp of the most recent packet or event (RFC 3339).
    pub last_event: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Talker {
    pub ip: IpAddr,
    pub bytes: u64,
}

const MAX_TALKERS: usize = 50_000;

/// Drops the suppressed alerts a detector just added (those from `before`
/// on) and counts the rest.
fn settle(suppress: &Suppressions, stats: &mut EngineSnapshot, detector: &str, before: usize, out: &mut Vec<Alert>) {
    if out.len() == before {
        return;
    }
    if !suppress.is_empty() {
        let raised = out.len();
        let mut i = 0;
        out.retain(|a| {
            i += 1;
            i <= before || !suppress.matches_alert(a)
        });
        stats.suppressed += (raised - out.len()) as u64;
    }
    let n = (out.len() - before) as u64;
    if n > 0 {
        *stats.alerts_by_detector.entry(detector.into()).or_default() += n;
    }
}

/// The indices of the network rules that `f` holds for.
fn select(rules: &RuleSet, f: impl Fn(&NetRule) -> bool) -> Vec<usize> {
    (0..rules.net.len()).filter(|&i| f(&rules.net[i])).collect()
}

/// Raises the alert for a network rule that matched, unless it is suppressed
/// or its threshold says not to.
fn signature(
    rule: &NetRule,
    pkt: &Packet,
    suppress: &Suppressions,
    thresholds: &mut ThresholdTracker,
    stats: &mut EngineSnapshot,
    raise: impl FnOnce() -> Alert,
    out: &mut Vec<Alert>,
) {
    let (id, src, dst) = (&rule.meta.id, Some(pkt.src_ip), Some(pkt.dst_ip));
    // Checked before the threshold: a silenced source must not use up
    // a limit it shares with others (`track: by_dst` or `by_rule`).
    if suppress.matches(id, src, dst) {
        stats.suppressed += 1;
        return;
    }
    let alert = match &rule.meta.threshold {
        None => raise(),
        Some(t) => match thresholds.check(id, t, src, dst, pkt.ts_secs()) {
            Some(count) => raise().detail("match_count", count),
            None => return,
        },
    };
    out.push(alert);
    *stats.alerts_by_detector.entry("signature".into()).or_default() += 1;
}

pub struct Engine {
    rules: RuleSet,
    /// Which network rules are also checked across TCP segments.
    stream_rules: Vec<usize>,
    /// Which network rules apply to HTTP requests.
    request_rules: Vec<usize>,
    suppress: Suppressions,
    thresholds: ThresholdTracker,
    flows: FlowTable,
    streams: StreamTable,
    net: Vec<Box<dyn NetDetector>>,
    host: Vec<Box<dyn HostDetector>>,
    anomaly: Option<AnomalyDetector>,
    intel: Option<IntelDetector>,
    stats: EngineSnapshot,
    talkers: HashMap<IpAddr, u64>,
    overlap: Option<OverlapDetector>,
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
        let suppress = Suppressions::compile(&cfg.suppress, &cfg.vars)?;
        let stats =
            EngineSnapshot { rules_network: rules.net.len(), rules_host: rules.host.len(), ..Default::default() };
        Ok(Engine {
            stream_rules: select(&rules, NetRule::searches_stream),
            request_rules: select(&rules, NetRule::inspects_requests),
            rules,
            suppress,
            thresholds: ThresholdTracker::default(),
            flows: FlowTable::new(cfg.flow_timeout_secs as f64, cfg.max_flows),
            streams: StreamTable::new(),
            net,
            host,
            anomaly,
            intel,
            stats,
            talkers: HashMap::new(),
            overlap: cfg.tcp_overlap.enabled.then(|| OverlapDetector::new(cfg.tcp_overlap.clone())),
            quic: InitialAssembler::new(),
            names: NameCache::new(),
            last_expire: 0.0,
            last_gc: 0.0,
            last_ts: 0.0,
        })
    }

    /// Swaps in a new rule set (e.g. after a reload) keeping all other state,
    /// including the rate limits of rules whose threshold did not change.
    pub fn replace_rules(&mut self, rules: RuleSet) {
        self.stats.rules_network = rules.net.len();
        self.stats.rules_host = rules.host.len();
        self.stream_rules = select(&rules, NetRule::searches_stream);
        self.request_rules = select(&rules, NetRule::inspects_requests);
        let old = std::mem::replace(&mut self.rules, rules);
        let (old, new) = (old.thresholds(), self.rules.thresholds());
        self.thresholds.retain_rules(|id| new.get(id).is_some_and(|t| old.get(id) == Some(t)));
    }

    /// Whether an alert, now named in Kubernetes, is silenced by an entry
    /// with names; counted as suppressed, not as an alert, if so. (Its
    /// detector's count in `alerts_by_detector` keeps it.) The other entries
    /// were checked as it was raised.
    pub fn suppressed_once_named(&mut self, a: &Alert) -> bool {
        let silenced = self.suppress.matches_named(a);
        if silenced {
            self.stats.suppressed += 1;
            self.stats.alerts = self.stats.alerts.saturating_sub(1);
        }
        silenced
    }

    /// Names addresses in Kubernetes for the anomaly detector, so that pods
    /// share their workload's baseline.
    pub fn name_pods(&mut self, pod_of: crate::anomaly::PodOf) {
        if let Some(an) = &mut self.anomaly {
            an.name_pods(pod_of);
        }
    }

    /// Swaps in a new suppression list, keeping all other state.
    pub fn replace_suppressions(&mut self, suppress: Suppressions) {
        self.suppress = suppress;
    }

    pub fn process_packet(&mut self, pkt: &Packet, out: &mut Vec<Alert>) {
        let flow = self.flows.update(pkt);
        if flow.is_new {
            self.streams.remove(&FlowKey::of(pkt)); // the ports were reused
        }
        let found = self.streams.on_packet(pkt, flow.stream_start);
        // A ClientHello split over several TCP segments, or carried in
        // QUIC Initial packets, is analysed with the packet that completes it.
        let hello = match (pkt.transport, &pkt.app) {
            (Transport::Tcp, AppLayer::None) => found.hello.clone(),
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
        if !self.talkers.contains_key(&pkt.src_ip) {
            make_room(&mut self.talkers, MAX_TALKERS, |bytes| *bytes as f64);
        }
        *self.talkers.entry(pkt.src_ip).or_default() += pkt.wire_len as u64;

        // Signatures.
        let mut cx = PacketCtx::new(pkt);
        let mut matched = Vec::new();
        for (i, rule) in self.rules.net.iter().enumerate() {
            if !rule.matches(&mut cx) {
                continue;
            }
            matched.push(i);
            let raise = || rule.alert(pkt);
            signature(rule, pkt, &self.suppress, &mut self.thresholds, &mut self.stats, raise, out);
        }

        // Signatures split over several TCP segments.
        for join in &found.joins {
            let mut cx = JoinCtx::new(join);
            for &i in &self.stream_rules {
                let rule = &self.rules.net[i];
                // A segment that resends old bytes can match alone and here.
                if !rule.matches_join(pkt, &mut cx) || matched.contains(&i) {
                    continue;
                }
                let raise = || rule.join_alert(pkt, join);
                signature(rule, pkt, &self.suppress, &mut self.thresholds, &mut self.stats, raise, out);
            }
        }

        // HTTP requests that no single segment showed whole.
        for request in &found.requests {
            // The request, or its first bytes, as if one packet held it.
            let as_packet = |data: &[u8]| {
                let app = AppLayer::Http(http::parse(data)?);
                Some(Packet { payload: data.to_vec(), payload_missing: 0, app, ..pkt.clone() })
            };
            let Some(whole) = as_packet(&request.data) else { continue };
            let [a, b] = request.seen.map(|n| &request.data[..n]);
            let seen: Vec<Packet> = [a, b, &request.raw].into_iter().filter_map(as_packet).collect();
            if seen.is_empty() {
                self.stats.http_requests += 1;
            }
            let mut cx = PacketCtx::new(&whole);
            for &i in &self.request_rules {
                let rule = &self.rules.net[i];
                // One alert per request. This segment's own match may have been
                // for this request if it searched the payload, or was resent.
                if !rule.matches(&mut cx)
                    || seen.iter().any(|p| rule.matches(&mut PacketCtx::new(p)))
                    || ((request.resent || rule.searches_payload()) && matched.contains(&i))
                {
                    continue;
                }
                let raise = || rule.alert(&whole).detail("reassembled", true);
                signature(rule, pkt, &self.suppress, &mut self.thresholds, &mut self.stats, raise, out);
            }
            if let Some(intel) = &mut self.intel {
                let before = out.len();
                intel.on_packet(&whole, &flow, out);
                settle(&self.suppress, &mut self.stats, "intel", before, out);
            }
        }

        // Behaviour.
        if let (Some(det), Some(conflict)) = (&mut self.overlap, &found.conflict) {
            let before = out.len();
            det.on_conflict(pkt, conflict, out);
            settle(&self.suppress, &mut self.stats, OverlapDetector::NAME, before, out);
        }
        for det in &mut self.net {
            let before = out.len();
            det.on_packet(pkt, &flow, out);
            settle(&self.suppress, &mut self.stats, det.name(), before, out);
        }

        // Threat intel.
        if let Some(intel) = &mut self.intel {
            let before = out.len();
            intel.on_packet(pkt, &flow, out);
            settle(&self.suppress, &mut self.stats, "intel", before, out);
        }

        // Anomaly.
        if let Some(an) = &mut self.anomaly {
            let before = out.len();
            an.on_packet(pkt, &flow, &self.names, out);
            settle(&self.suppress, &mut self.stats, "anomaly", before, out);
        }

        if now - self.last_expire >= 1.0 || self.flows.overfull() {
            self.last_expire = now;
            for flow in self.flows.expire(now) {
                self.streams.remove(&flow.key());
            }
        }
        self.maybe_gc(now);
        self.name_destinations(&mut out[start..], now);
        self.stats.dns_names = self.names.len();
        self.stats.alerts += (out.len() - start) as u64;
    }

    /// Names each alert's destination from the source's DNS lookups.
    fn name_destinations(&self, alerts: &mut [Alert], now: f64) {
        for a in alerts {
            if let (None, Some(src), Some(dst)) = (&a.dst_name, a.src_ip, a.dst_ip) {
                a.dst_name = self.names.lookup(src, dst, now).map(str::to_string);
            }
        }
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
            if self.suppress.matches(&rule.meta.id, src, None) {
                self.stats.suppressed += 1;
                continue;
            }
            let fire = match &rule.meta.threshold {
                Some(t) => self.thresholds.check(&rule.meta.id, t, src, None, now).map(Some),
                None => Some(None),
            };
            if let Some(count) = fire {
                let mut a = rule.alert(ev);
                a.process = ev.alert_process();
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
            settle(&self.suppress, &mut self.stats, det.name(), before, out);
        }
        self.maybe_gc(now);
        self.stats.alerts += (out.len() - start) as u64;
    }

    /// Finishes in-progress aggregation (call at the end of a capture file).
    pub fn flush(&mut self, out: &mut Vec<Alert>) {
        let start = out.len();
        for det in &mut self.net {
            let before = out.len();
            det.flush(out);
            settle(&self.suppress, &mut self.stats, det.name(), before, out);
        }
        if let Some(an) = &mut self.anomaly {
            let before = out.len();
            an.flush(&self.names, out);
            settle(&self.suppress, &mut self.stats, "anomaly", before, out);
        }
        self.name_destinations(&mut out[start..], self.last_ts);
        self.stats.alerts += (out.len() - start) as u64;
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
        if let Some(o) = &mut self.overlap {
            o.gc(now);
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
        s.anomaly_workloads = self.anomaly.as_ref().map_or(0, |a| a.baseline().workloads.len());
        s.intel_indicators = self.intel.as_ref().map_or(0, |i| i.set().len());
        s.tracked = self.tracked();
        let mut talkers: Vec<Talker> = self.talkers.iter().map(|(ip, b)| Talker { ip: *ip, bytes: *b }).collect();
        talkers.sort_by_key(|t| std::cmp::Reverse(t.bytes));
        talkers.truncate(10);
        s.top_talkers = talkers;
        if self.last_ts > 0.0 {
            s.last_event = Some(ids_core::util::rfc3339::format(ids_core::util::secs_to_ts(self.last_ts)));
        }
        s
    }

    fn tracked(&self) -> BTreeMap<&'static str, usize> {
        let mut t = BTreeMap::from([
            ("flows", self.flows.len()),
            ("streams", self.streams.len()),
            ("talkers", self.talkers.len()),
            ("thresholds", self.thresholds.len()),
            ("dns_names", self.names.len()),
            ("quic_pending", self.quic.tracked()),
        ]);
        t.extend(self.overlap.iter().map(|o| (OverlapDetector::NAME, o.tracked())));
        t.extend(self.net.iter().map(|d| (d.name(), d.tracked())));
        t.extend(self.host.iter().map(|d| (d.name(), d.tracked())));
        t.extend(self.anomaly.iter().map(|a| ("anomaly", a.tracked())));
        t.extend(self.intel.iter().map(|i| ("intel", i.tracked())));
        t
    }

    pub fn active_detectors(&self) -> Vec<&'static str> {
        let mut v: Vec<&'static str> =
            self.net.iter().map(|d| d.name()).chain(self.host.iter().map(|d| d.name())).collect();
        if self.overlap.is_some() {
            v.push(OverlapDetector::NAME);
        }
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
