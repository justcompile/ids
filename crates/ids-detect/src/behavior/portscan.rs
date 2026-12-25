//! Port scan / host sweep detection.
//!
//! Every connection attempt (TCP SYN, or the first UDP packet of a flow) from
//! a source is recorded as a probe of `(dst, port)`. A probe counts as
//! "answered" when the target replies with SYN-ACK (or any UDP reply). An
//! alert fires when, within the window, a source probes many distinct ports
//! on one host (vertical scan) or one port on many hosts (horizontal sweep)
//! *and* most of those probes went unanswered — which is what separates a
//! scanner from a busy but legitimate client.

use super::NetDetector;
use crate::window::{make_room, worth, Cooldown, MAX_KEYS};
use ids_core::config::PortScanConfig;
use ids_core::{Alert, AlertSource, DetectionKind, Severity};
use ids_net::{FlowUpdate, Packet, Transport};
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;

const MIN_UNANSWERED_RATIO: f64 = 0.6;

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
}

impl NetDetector for PortScanDetector {
    fn name(&self) -> &'static str {
        "portscan"
    }

    fn on_packet(&mut self, pkt: &Packet, flow: &FlowUpdate, out: &mut Vec<Alert>) {
        let now = pkt.ts_secs();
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
        let window = self.cfg.window_secs as f64;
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
        let proto = if udp { "udp" } else { "tcp" };

        if ports >= self.cfg.distinct_ports && self.vertical_cd.is_ready(&(pkt.src_ip, pkt.dst_ip), now) {
            let probes: Vec<_> = st.probes.iter().filter(|((d, _, _), _)| *d == pkt.dst_ip).collect();
            let unanswered = probes.iter().filter(|(_, p)| !p.answered).count();
            let ratio = unanswered as f64 / probes.len() as f64;
            if ratio >= MIN_UNANSWERED_RATIO {
                self.vertical_cd.ready(&(pkt.src_ip, pkt.dst_ip), now);
                let mut open: Vec<u16> =
                    probes.iter().filter(|(_, p)| p.answered).map(|((_, port, _), _)| *port).collect();
                open.sort_unstable();
                let first = probes.iter().map(|(_, p)| p.first).fold(f64::MAX, f64::min);
                let sev = if ports >= self.cfg.distinct_ports * 4 { Severity::High } else { Severity::Medium };
                out.push(
                    Alert::new(
                        AlertSource::Network,
                        DetectionKind::Behavior,
                        sev,
                        "BHV-PORTSCAN",
                        "Port scan detected",
                    )
                    .at(pkt.ts)
                    .src(pkt.src_ip, None)
                    .dst(pkt.dst_ip, None)
                    .proto(proto)
                    .tags(["recon", "portscan", "T1046"])
                    .description(format!(
                        "{} probed {} distinct {} ports on {} in {:.1}s; {:.0}% unanswered",
                        pkt.src_ip,
                        ports,
                        proto,
                        pkt.dst_ip,
                        now - first,
                        ratio * 100.0
                    ))
                    .detail("distinct_ports", ports)
                    .detail("unanswered_ratio", (ratio * 100.0).round() / 100.0)
                    .detail("responding_ports", open)
                    .detail("window_secs", self.cfg.window_secs),
                );
            }
        }

        if hosts >= self.cfg.distinct_hosts && self.horizontal_cd.is_ready(&(pkt.src_ip, pkt.dst_port), now) {
            let probes: Vec<_> = st.probes.iter().filter(|((_, p, u), _)| *p == pkt.dst_port && *u == udp).collect();
            let unanswered = probes.iter().filter(|(_, p)| !p.answered).count();
            let ratio = unanswered as f64 / probes.len() as f64;
            if ratio >= MIN_UNANSWERED_RATIO {
                self.horizontal_cd.ready(&(pkt.src_ip, pkt.dst_port), now);
                out.push(
                    Alert::new(
                        AlertSource::Network,
                        DetectionKind::Behavior,
                        Severity::Medium,
                        "BHV-HOSTSWEEP",
                        "Host sweep detected",
                    )
                    .at(pkt.ts)
                    .src(pkt.src_ip, None)
                    .dst(pkt.dst_ip, Some(pkt.dst_port))
                    .proto(proto)
                    .tags(["recon", "sweep", "T1046"])
                    .description(format!(
                        "{} probed {}/{} on {} distinct hosts; {:.0}% unanswered",
                        pkt.src_ip,
                        pkt.dst_port,
                        proto,
                        hosts,
                        ratio * 100.0
                    ))
                    .detail("distinct_hosts", hosts)
                    .detail("unanswered_ratio", (ratio * 100.0).round() / 100.0)
                    .detail("window_secs", self.cfg.window_secs),
                );
            }
        }
    }

    fn tracked(&self) -> usize {
        self.sources.values().map(|s| s.probes.len()).sum::<usize>() + self.vertical_cd.len() + self.horizontal_cd.len()
    }

    fn gc(&mut self, now: f64) {
        let window = self.cfg.window_secs as f64;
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

    #[test]
    fn slow_scan_outside_window_is_ignored() {
        let pkts: Vec<_> =
            (1..=40u16).map(|p| tcp("10.0.0.66", 1, "10.0.0.10", p, TcpFlags::SYN, f64::from(p) * 10.0)).collect();
        assert!(run(&mut det(), &pkts).is_empty());
    }
}
