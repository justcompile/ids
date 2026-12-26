//! Port scan / host sweep detection.
//!
//! Every connection attempt (TCP SYN, or the first UDP packet of a flow) from
//! a source is recorded as a probe of `(dst, port)`. A probe counts as
//! "answered" when the target replies with SYN-ACK (or any UDP reply). An
//! alert fires when, within the window, a source probes many distinct ports
//! on one host (vertical scan) or one port on many hosts (horizontal sweep)
//! *and* most of those probes went unanswered — which is what separates a
//! scanner from a busy but legitimate client.
//!
//! Replies take time, so the probes are judged [`REPLY_SECS`] after there
//! were enough of them. Judged at once, any quick burst looks unanswered.

use super::NetDetector;
use crate::window::{make_room, worth, Cooldown, MAX_KEYS};
use ids_core::config::PortScanConfig;
use ids_core::util::ts_secs;
use ids_core::{Alert, AlertSource, DetectionKind, Severity};
use ids_net::{FlowUpdate, Packet, Transport};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;

const MIN_UNANSWERED_RATIO: f64 = 0.6;
/// How long a target has to reply. Long enough for a lost first packet to be
/// sent again, which TCP does after one second.
const REPLY_SECS: f64 = 2.0;

#[derive(Default)]
struct Probe {
    first: f64,
    answered: bool,
}

#[derive(Default)]
struct SrcState {
    probes: HashMap<(IpAddr, u16, bool), Probe>,
    order: VecDeque<(f64, IpAddr, u16, bool)>,
    ports_per_dst: HashMap<IpAddr, usize>,
    hosts_per_port: HashMap<(u16, bool), usize>,
}

/// A source that probed enough to alert, waiting for replies to come in.
/// Holds the probe that reached the threshold.
#[derive(Clone, Copy)]
struct Check {
    ts: jiff::Timestamp,
    src: IpAddr,
    dst: IpAddr,
    port: u16,
    udp: bool,
    /// Many hosts on one port, rather than many ports on one host.
    sweep: bool,
}

/// What one [`Check`] is about; only one waits at a time.
#[derive(PartialEq, Eq, Hash)]
enum Target {
    Host(IpAddr),
    Port(u16, bool),
}

impl Check {
    fn key(&self) -> (IpAddr, Target) {
        (self.src, if self.sweep { Target::Port(self.port, self.udp) } else { Target::Host(self.dst) })
    }

    fn proto(&self) -> &'static str {
        if self.udp {
            "udp"
        } else {
            "tcp"
        }
    }
}

impl SrcState {
    fn prune(&mut self, now: f64, window: f64) {
        while let Some(&(t, dst, port, udp)) = self.order.front() {
            if now - t <= window {
                break;
            }
            self.order.pop_front();
            if self.probes.remove(&(dst, port, udp)).is_some() {
                dec(&mut self.ports_per_dst, &dst);
                dec(&mut self.hosts_per_port, &(port, udp));
            }
        }
    }
}

fn dec<K: std::hash::Hash + Eq>(m: &mut HashMap<K, usize>, k: &K) {
    if let Some(c) = m.get_mut(k) {
        *c -= 1;
        if *c == 0 {
            m.remove(k);
        }
    }
}

/// Probes remembered per source. Alerts need a few dozen; past this a
/// scanner is only repeating itself.
const MAX_PROBES_PER_SOURCE: usize = 10_000;
/// Probes remembered over all sources.
const MAX_PROBES: usize = 500_000;

pub struct PortScanDetector {
    cfg: PortScanConfig,
    sources: HashMap<IpAddr, SrcState>,
    /// Probes over all sources, at the last cleanup plus those added since
    /// (so never too low).
    probes: usize,
    /// Checks in the order they are due, and what they are about.
    checks: VecDeque<Check>,
    waiting: HashSet<(IpAddr, Target)>,
    vertical_cd: Cooldown<(IpAddr, IpAddr)>,
    horizontal_cd: Cooldown<(IpAddr, u16)>,
}

impl PortScanDetector {
    pub fn new(cfg: PortScanConfig) -> Self {
        let cd = cfg.cooldown_secs as f64;
        PortScanDetector {
            cfg,
            sources: HashMap::new(),
            probes: 0,
            checks: VecDeque::new(),
            waiting: HashSet::new(),
            vertical_cd: Cooldown::new(cd),
            horizontal_cd: Cooldown::new(cd),
        }
    }

    fn record_answer(&mut self, pkt: &Packet, udp: bool) {
        // Reply direction: pkt.dst is the prober.
        if let Some(st) = self.sources.get_mut(&pkt.dst_ip) {
            if let Some(p) = st.probes.get_mut(&(pkt.src_ip, pkt.src_port, udp)) {
                p.answered = true;
            }
        }
    }

    fn check_later(&mut self, c: Check) {
        let now = ts_secs(c.ts);
        let ready = if c.sweep {
            self.horizontal_cd.is_ready(&(c.src, c.port), now)
        } else {
            self.vertical_cd.is_ready(&(c.src, c.dst), now)
        };
        if ready && self.checks.len() < MAX_KEYS && self.waiting.insert(c.key()) {
            self.checks.push_back(c);
        }
    }

    /// Judges the sources whose targets have had time to reply.
    fn run_checks(&mut self, now: f64, out: &mut Vec<Alert>) {
        while let Some(c) = self.checks.front().copied() {
            // Also due if the clock was set back, so nothing gets stuck here.
            if (now - ts_secs(c.ts)).abs() < REPLY_SECS {
                break;
            }
            self.checks.pop_front();
            self.waiting.remove(&c.key());
            out.extend(self.judge(c, now - REPLY_SECS));
        }
    }

    /// Alerts if most of the probes up to `until` went unanswered.
    fn judge(&mut self, c: Check, until: f64) -> Option<Alert> {
        let at = ts_secs(c.ts);
        let since = at - self.cfg.window_secs as f64;
        let probes: Vec<_> = self
            .sources
            .get(&c.src)?
            .probes
            .iter()
            .filter(|((dst, port, udp), _)| if c.sweep { *port == c.port && *udp == c.udp } else { *dst == c.dst })
            .filter(|(_, p)| (since..=until).contains(&p.first))
            .collect();
        let count = probes.len();
        let enough = if c.sweep { self.cfg.distinct_hosts } else { self.cfg.distinct_ports };
        let unanswered = probes.iter().filter(|(_, p)| !p.answered).count();
        let ratio = unanswered as f64 / count.max(1) as f64;
        if count < enough || ratio < MIN_UNANSWERED_RATIO {
            return None;
        }
        let proto = c.proto();
        let percent = ratio * 100.0;
        let alert = |sev, id: &str, title: &str| {
            Alert::new(AlertSource::Network, DetectionKind::Behavior, sev, id, title)
                .at(c.ts)
                .src(c.src, None)
                .proto(proto)
                .detail("unanswered_ratio", percent.round() / 100.0)
                .detail("window_secs", self.cfg.window_secs)
        };
        if c.sweep {
            if !self.horizontal_cd.ready(&(c.src, c.port), at) {
                return None;
            }
            return Some(
                alert(Severity::Medium, "BHV-HOSTSWEEP", "Host sweep detected")
                    .dst(c.dst, Some(c.port))
                    .tags(["recon", "sweep", "T1046"])
                    .description(format!(
                        "{} probed {}/{proto} on {count} distinct hosts; {percent:.0}% unanswered",
                        c.src, c.port
                    ))
                    .detail("distinct_hosts", count),
            );
        }
        if !self.vertical_cd.ready(&(c.src, c.dst), at) {
            return None;
        }
        let mut open: Vec<u16> = probes.iter().filter(|(_, p)| p.answered).map(|((_, port, _), _)| *port).collect();
        open.sort_unstable();
        let (first, last) = probes.iter().fold((f64::MAX, f64::MIN), |(a, b), (_, p)| (a.min(p.first), b.max(p.first)));
        let sev = if count >= self.cfg.distinct_ports * 4 { Severity::High } else { Severity::Medium };
        Some(
            alert(sev, "BHV-PORTSCAN", "Port scan detected")
                .dst(c.dst, None)
                .tags(["recon", "portscan", "T1046"])
                .description(format!(
                    "{} probed {count} distinct {proto} ports on {} in {:.1}s; {percent:.0}% unanswered",
                    c.src,
                    c.dst,
                    last - first
                ))
                .detail("distinct_ports", count)
                .detail("responding_ports", open),
        )
    }
}

impl NetDetector for PortScanDetector {
    fn name(&self) -> &'static str {
        "portscan"
    }

    fn on_packet(&mut self, pkt: &Packet, flow: &FlowUpdate, out: &mut Vec<Alert>) {
        let now = pkt.ts_secs();
        self.run_checks(now, out);
        let udp = pkt.transport == Transport::Udp;
        let is_probe = match pkt.transport {
            Transport::Tcp => {
                if pkt.tcp_flags.is_synack() {
                    self.record_answer(pkt, false);
                }
                pkt.tcp_flags.is_syn()
            }
            Transport::Udp => {
                if !flow.to_server {
                    self.record_answer(pkt, true);
                }
                flow.is_new && flow.to_server
            }
            _ => false,
        };
        if !is_probe {
            return;
        }
        let window = self.cfg.window_secs as f64 + REPLY_SECS;
        if self.probes >= MAX_PROBES {
            return; // until the next cleanup
        }
        if !self.sources.contains_key(&pkt.src_ip) {
            // Sources that probed more are more likely to be scanning.
            make_room(&mut self.sources, MAX_KEYS, |s| worth(s.probes.len(), s.order.back().map_or(0.0, |(t, ..)| *t)));
        }
        let st = self.sources.entry(pkt.src_ip).or_default();
        st.prune(now, window);
        let key = (pkt.dst_ip, pkt.dst_port, udp);
        if st.probes.contains_key(&key) || st.probes.len() >= MAX_PROBES_PER_SOURCE {
            return;
        }
        self.probes += 1;
        st.probes.insert(key, Probe { first: now, answered: false });
        st.order.push_back((now, pkt.dst_ip, pkt.dst_port, udp));
        let ports = {
            let c = st.ports_per_dst.entry(pkt.dst_ip).or_default();
            *c += 1;
            *c
        };
        let hosts = {
            let c = st.hosts_per_port.entry((pkt.dst_port, udp)).or_default();
            *c += 1;
            *c
        };
        let probe = Check { ts: pkt.ts, src: pkt.src_ip, dst: pkt.dst_ip, port: pkt.dst_port, udp, sweep: false };
        if ports >= self.cfg.distinct_ports {
            self.check_later(probe);
        }
        if hosts >= self.cfg.distinct_hosts {
            self.check_later(Check { sweep: true, ..probe });
        }
    }

    fn flush(&mut self, out: &mut Vec<Alert>) {
        // No more replies are coming, so judge by those that did.
        self.run_checks(f64::INFINITY, out);
    }

    fn tracked(&self) -> usize {
        self.sources.values().map(|s| s.probes.len()).sum::<usize>()
            + self.checks.len()
            + self.vertical_cd.len()
            + self.horizontal_cd.len()
    }

    fn gc(&mut self, now: f64) {
        let window = self.cfg.window_secs as f64 + REPLY_SECS;
        self.sources.retain(|_, st| {
            st.prune(now, window);
            !st.probes.is_empty()
        });
        self.probes = self.sources.values().map(|s| s.probes.len()).sum();
        self.vertical_cd.gc(now);
        self.horizontal_cd.gc(now);
    }
}

#[cfg(test)]
mod tests {
    use super::super::testutil::{run, tcp};
    use super::*;
    use ids_net::TcpFlags;

    fn det() -> PortScanDetector {
        PortScanDetector::new(PortScanConfig { distinct_ports: 20, distinct_hosts: 20, ..Default::default() })
    }

    #[test]
    fn vertical_scan_detected_once() {
        let mut pkts = Vec::new();
        for port in 1..=100u16 {
            let t = f64::from(port) * 0.01;
            pkts.push(tcp("10.0.0.66", 5555, "10.0.0.10", port, TcpFlags::SYN, t));
            let reply = if port == 5 { TcpFlags::SYN | TcpFlags::ACK } else { TcpFlags::RST | TcpFlags::ACK };
            pkts.push(tcp("10.0.0.10", port, "10.0.0.66", 5555, reply, t + 0.001));
        }
        let alerts = run(&mut det(), &pkts);
        assert_eq!(alerts.len(), 1, "{alerts:#?}");
        assert_eq!(alerts[0].rule_id, "BHV-PORTSCAN");
        assert_eq!(alerts[0].details["responding_ports"], serde_json::json!([5]));
        // The whole scan, not just the probes that reached the threshold.
        assert_eq!(alerts[0].details["distinct_ports"], 100);
        assert_eq!(alerts[0].severity, Severity::High);
    }

    #[test]
    fn horizontal_sweep_detected() {
        let pkts: Vec<_> = (1..=40u8)
            .map(|i| tcp("10.0.0.66", 5555, &format!("10.0.1.{i}"), 445, TcpFlags::SYN, f64::from(i) * 0.1))
            .collect();
        let alerts = run(&mut det(), &pkts);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].rule_id, "BHV-HOSTSWEEP");
        assert_eq!(alerts[0].dst_port, Some(445));
    }

    #[test]
    fn busy_client_with_answered_connections_is_not_a_scan() {
        let mut pkts = Vec::new();
        for i in 1..=60u8 {
            let t = f64::from(i) * 0.5;
            let dst = format!("93.184.216.{i}");
            pkts.push(tcp("10.0.0.20", 40000 + u16::from(i), &dst, 443, TcpFlags::SYN, t));
            pkts.push(tcp(&dst, 443, "10.0.0.20", 40000 + u16::from(i), TcpFlags::SYN | TcpFlags::ACK, t + 0.02));
        }
        assert!(run(&mut det(), &pkts).is_empty());
    }

    /// 30 SYNs to different hosts in 30 ms.
    fn burst(t: f64) -> Vec<Packet> {
        (1..=30u8)
            .map(|i| tcp("10.0.0.20", 40_000, &format!("93.184.216.{i}"), 443, TcpFlags::SYN, t + f64::from(i) * 0.001))
            .collect()
    }

    #[test]
    fn a_quick_burst_is_judged_after_the_replies() {
        // Every SYN leaves before the first reply arrives.
        let mut pkts = burst(0.0);
        for i in 1..=30u8 {
            let t = 1.5 + f64::from(i) * 0.001;
            let reply = TcpFlags::SYN | TcpFlags::ACK;
            pkts.push(tcp(&format!("93.184.216.{i}"), 443, "10.0.0.20", 40_000, reply, t));
        }
        pkts.push(tcp("10.0.0.1", 1, "10.0.0.2", 2, TcpFlags::ACK, 10.0));
        assert!(run(&mut det(), &pkts).is_empty());
    }

    #[test]
    fn probes_still_waiting_for_a_reply_do_not_count() {
        let synack = TcpFlags::SYN | TcpFlags::ACK;
        let reply = |p: &Packet, t| tcp(&p.dst_ip.to_string(), 443, "10.0.0.20", 40_000, synack, t);
        let first = burst(0.0);
        // Many more connections, just before the first ones are judged.
        let second: Vec<_> =
            (1..=100u8).map(|i| tcp("10.0.0.20", 40_000, &format!("8.8.8.{i}"), 443, TcpFlags::SYN, 2.0)).collect();
        let mut pkts = first.clone();
        pkts.extend(first.iter().map(|p| reply(p, 0.5)));
        pkts.extend(second.clone());
        pkts.extend(second.iter().map(|p| reply(p, 2.1)));
        pkts.push(tcp("10.0.0.1", 1, "10.0.0.2", 2, TcpFlags::ACK, 10.0));
        assert!(run(&mut det(), &pkts).is_empty());
    }

    #[test]
    fn a_sweep_is_reported_again_after_the_cooldown() {
        let pkts: Vec<_> = [0.0, 100.0, 400.0].into_iter().flat_map(burst).collect();
        let alerts = run(&mut det(), &pkts);
        let at: Vec<_> = alerts.iter().map(|a| a.timestamp.as_second()).collect();
        assert_eq!(at, [0, 400]);
    }

    #[test]
    fn any_later_packet_triggers_the_check() {
        let (mut det, mut flows, mut out) = (det(), ids_net::FlowTable::new(120.0, 1000), Vec::new());
        let mut feed = |p: Packet, out: &mut Vec<Alert>| det.on_packet(&p, &flows.update(&p), out);
        for p in burst(100.0) {
            feed(p, &mut out);
        }
        feed(tcp("10.0.0.1", 1, "10.0.0.2", 2, TcpFlags::ACK, 101.9), &mut out);
        assert!(out.is_empty(), "too early to tell");
        feed(tcp("10.0.0.1", 1, "10.0.0.2", 2, TcpFlags::ACK, 102.1), &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].rule_id, "BHV-HOSTSWEEP");
        // Dated when it happened, and counting every host.
        assert_eq!(out[0].timestamp, burst(100.0)[19].ts);
        assert_eq!(out[0].details["distinct_hosts"], 30);
    }

    #[test]
    fn a_scan_as_slow_as_the_window_allows_is_found() {
        // 20 ports in `span` seconds, still going after it.
        let scan = |span: f64| {
            let port = |p: u16| tcp("10.0.0.66", 1, "10.0.0.10", p, TcpFlags::SYN, f64::from(p) * span / 19.0);
            run(&mut det(), &(0..20).map(port).collect::<Vec<_>>()).len()
        };
        assert_eq!(scan(59.9), 1);
        assert_eq!(scan(60.1), 0, "waiting for replies must not widen the window");
        // The scan's first probes expire while the check waits.
        let mut pkts: Vec<_> = (0..20u16)
            .map(|p| tcp("10.0.0.66", 1, "10.0.0.10", p, TcpFlags::SYN, f64::from(p) * 59.9 / 19.0))
            .collect();
        pkts.push(tcp("10.0.0.66", 1, "10.0.0.99", 80, TcpFlags::SYN, 61.0));
        assert_eq!(run(&mut det(), &pkts).len(), 1);
    }

    #[test]
    fn a_clock_set_back_does_not_block_later_checks() {
        let mut pkts = burst(10_000.0);
        pkts.extend(burst(100.0));
        let (mut det, mut flows, mut out) = (det(), ids_net::FlowTable::new(120.0, 1000), Vec::new());
        pkts.push(tcp("10.0.0.1", 1, "10.0.0.2", 2, TcpFlags::ACK, 105.0));
        // Other sources scan once the clock is right again.
        for i in 1..=30u8 {
            pkts.push(tcp("10.0.0.67", 1, &format!("10.0.1.{i}"), 445, TcpFlags::SYN, 106.0));
        }
        pkts.push(tcp("10.0.0.1", 1, "10.0.0.2", 2, TcpFlags::ACK, 109.0));
        for p in pkts {
            det.on_packet(&p, &flows.update(&p), &mut out);
        }
        assert!(out.iter().any(|a| a.src_ip == Some("10.0.0.67".parse().unwrap())), "{out:#?}");
    }

    #[test]
    fn slow_scan_outside_window_is_ignored() {
        let pkts: Vec<_> =
            (1..=40u16).map(|p| tcp("10.0.0.66", 1, "10.0.0.10", p, TcpFlags::SYN, f64::from(p) * 10.0)).collect();
        assert!(run(&mut det(), &pkts).is_empty());
    }
}
