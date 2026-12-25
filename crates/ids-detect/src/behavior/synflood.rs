//! SYN flood detection: sustained rate of connection-opening SYNs to one
//! destination service, with a count of distinct (often spoofed) sources.

use super::NetDetector;
use crate::window::{make_room, worth, Cooldown, MAX_KEYS};
use ids_core::config::SynFloodConfig;
use ids_core::{Alert, AlertSource, DetectionKind, Severity};
use ids_net::{FlowUpdate, Packet};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;

#[derive(Default)]
struct Target {
    /// (second, syn count) buckets.
    buckets: VecDeque<(i64, u64)>,
    total: u64,
    synacks: u64,
    sources: HashSet<IpAddr>,
    window_start: i64,
}

pub struct SynFloodDetector {
    cfg: SynFloodConfig,
    targets: HashMap<(IpAddr, u16), Target>,
    cooldown: Cooldown<(IpAddr, u16)>,
}

const MAX_SOURCES: usize = 100_000;

impl SynFloodDetector {
    pub fn new(cfg: SynFloodConfig) -> Self {
        let cd = cfg.cooldown_secs as f64;
        SynFloodDetector { cfg, targets: HashMap::new(), cooldown: Cooldown::new(cd) }
    }
}

impl NetDetector for SynFloodDetector {
    fn name(&self) -> &'static str {
        "synflood"
    }

    fn on_packet(&mut self, pkt: &Packet, _flow: &FlowUpdate, out: &mut Vec<Alert>) {
        if !pkt.is_tcp() {
            return;
        }
        let window = self.cfg.window_secs.max(1) as i64;
        let sec = pkt.ts.as_second();
        if pkt.tcp_flags.is_synack() {
            if let Some(t) = self.targets.get_mut(&(pkt.src_ip, pkt.src_port)) {
                t.synacks += 1;
            }
            return;
        }
        if !pkt.tcp_flags.is_syn() {
            return;
        }
        let key = (pkt.dst_ip, pkt.dst_port);
        if !self.targets.contains_key(&key) {
            make_room(&mut self.targets, MAX_KEYS, |t| {
                worth(t.total as usize, t.buckets.back().map_or(0.0, |(s, _)| *s as f64))
            });
        }
        let t = self.targets.entry(key).or_default();
        match t.buckets.back_mut() {
            Some((s, c)) if *s == sec => *c += 1,
            _ => t.buckets.push_back((sec, 1)),
        }
        t.total += 1;
        while let Some(&(s, c)) = t.buckets.front() {
            if sec - s < window {
                break;
            }
            t.buckets.pop_front();
            t.total -= c;
        }
        if sec - t.window_start >= window {
            t.window_start = sec;
            t.sources.clear();
            t.synacks = 0;
        }
        if t.sources.len() < MAX_SOURCES {
            t.sources.insert(pkt.src_ip);
        }
        let limit = (self.cfg.syn_per_sec * window as f64).ceil() as u64;
        let now = pkt.ts_secs();
        if t.total >= limit && self.cooldown.ready(&key, now) {
            let rate = t.total as f64 / window as f64;
            let distributed = t.sources.len() > 20;
            let sev = if rate > self.cfg.syn_per_sec * 5.0 { Severity::Critical } else { Severity::High };
            out.push(
                Alert::new(AlertSource::Network, DetectionKind::Behavior, sev, "BHV-SYNFLOOD", "SYN flood detected")
                    .at(pkt.ts)
                    .dst(pkt.dst_ip, Some(pkt.dst_port))
                    .proto("tcp")
                    .tags(["dos", "synflood", "T1499.001"])
                    .description(format!(
                        "{:.0} SYN/s to {}:{} from {}{} sources",
                        rate,
                        pkt.dst_ip,
                        pkt.dst_port,
                        if t.sources.len() >= MAX_SOURCES { "≥" } else { "" },
                        t.sources.len()
                    ))
                    .detail("syn_per_sec", rate.round())
                    .detail("distinct_sources", t.sources.len())
                    .detail("synack_replies", t.synacks)
                    .detail("distributed", distributed)
                    .detail("window_secs", window),
            );
        }
    }

    fn tracked(&self) -> usize {
        self.targets.len() + self.cooldown.len()
    }

    fn gc(&mut self, now: f64) {
        let window = self.cfg.window_secs.max(1) as i64;
        let sec = now as i64;
        self.targets.retain(|_, t| t.buckets.back().is_some_and(|(s, _)| sec - s < window * 2));
        self.cooldown.gc(now);
    }
}

#[cfg(test)]
mod tests {
    use super::super::testutil::{run, tcp};
    use super::*;
    use ids_net::TcpFlags;

    #[test]
    fn detects_spoofed_flood() {
        let mut det =
            SynFloodDetector::new(SynFloodConfig { syn_per_sec: 100.0, window_secs: 2, ..Default::default() });
        let pkts: Vec<_> = (0..1000u32)
            .map(|i| {
                tcp(
                    &format!("100.64.{}.{}", i / 250, i % 250 + 1),
                    1000,
                    "10.0.0.10",
                    80,
                    TcpFlags::SYN,
                    f64::from(i) * 0.002,
                )
            })
            .collect();
        let alerts = run(&mut det, &pkts);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].details["distributed"], true);
        assert_eq!(alerts[0].dst_port, Some(80));
    }

    #[test]
    fn normal_rate_is_fine() {
        let mut det = SynFloodDetector::new(SynFloodConfig::default());
        let pkts: Vec<_> =
            (0..500u32).map(|i| tcp("10.0.0.5", 1000, "10.0.0.10", 80, TcpFlags::SYN, f64::from(i) * 0.1)).collect();
        assert!(run(&mut det, &pkts).is_empty());
    }
}
