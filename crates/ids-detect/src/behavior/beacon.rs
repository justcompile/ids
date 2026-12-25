//! C2 beaconing: connections from one host to one service at highly regular
//! intervals (low coefficient of variation of the inter-connection gaps).

use super::NetDetector;
use crate::rules::IpList;
use crate::window::{make_room, worth, Cooldown, MAX_KEYS};
use ids_core::config::BeaconConfig;
use ids_core::{Alert, AlertSource, DetectionKind, Severity};
use ids_net::{FlowUpdate, Packet, Transport};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::IpAddr;

type Key = (IpAddr, IpAddr, u16, Transport);

const HISTORY: usize = 48;

pub struct BeaconDetector {
    cfg: BeaconConfig,
    ignore_ports: HashSet<u16>,
    /// `None` when the list is empty: an empty `IpList` would match everything.
    ignore_dsts: Option<IpList>,
    starts: HashMap<Key, VecDeque<f64>>,
    cooldown: Cooldown<Key>,
}

impl BeaconDetector {
    pub fn new(cfg: BeaconConfig, vars: &BTreeMap<String, String>) -> anyhow::Result<Self> {
        let cd = cfg.cooldown_secs as f64;
        let ignore_dsts = if cfg.ignore_dsts.is_empty() {
            None
        } else {
            Some(IpList::parse(&cfg.ignore_dsts, vars).map_err(|e| anyhow::anyhow!("beacon.ignore_dsts: {e:#}"))?)
        };
        Ok(BeaconDetector {
            ignore_ports: cfg.ignore_ports.iter().copied().collect(),
            ignore_dsts,
            cfg,
            starts: HashMap::new(),
            cooldown: Cooldown::new(cd),
        })
    }
}

fn is_unicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !(v4.is_multicast() || v4.is_broadcast() || v4.is_unspecified() || v4.octets()[3] == 255),
        IpAddr::V6(v6) => !(v6.is_multicast() || v6.is_unspecified()),
    }
}

/// Mean and coefficient of variation of the gaps between timestamps.
pub fn interval_stats(times: &[f64]) -> Option<(f64, f64)> {
    if times.len() < 3 {
        return None;
    }
    let gaps: Vec<f64> = times.windows(2).map(|w| w[1] - w[0]).collect();
    let mean = gaps.iter().sum::<f64>() / gaps.len() as f64;
    if mean <= 0.0 {
        return None;
    }
    let var = gaps.iter().map(|g| (g - mean).powi(2)).sum::<f64>() / gaps.len() as f64;
    Some((mean, var.sqrt() / mean))
}

impl NetDetector for BeaconDetector {
    fn name(&self) -> &'static str {
        "beacon"
    }

    fn on_packet(&mut self, pkt: &Packet, flow: &FlowUpdate, out: &mut Vec<Alert>) {
        if !flow.is_new || !flow.to_server || !matches!(pkt.transport, Transport::Tcp | Transport::Udp) {
            return;
        }
        if pkt.is_tcp() && !pkt.tcp_flags.is_syn() {
            return;
        }
        if self.ignore_ports.contains(&pkt.dst_port)
            || !is_unicast(pkt.dst_ip)
            || self.ignore_dsts.as_ref().is_some_and(|l| l.contains(pkt.dst_ip))
        {
            return;
        }
        let now = pkt.ts_secs();
        let key = (pkt.src_ip, pkt.dst_ip, pkt.dst_port, pkt.transport);
        if !self.starts.contains_key(&key) {
            // Beacons are slow, so a flood of one-off connections must not
            // push out a history that is building up.
            make_room(&mut self.starts, MAX_KEYS, |h| worth(h.len(), h.back().copied().unwrap_or(0.0)));
        }
        let hist = self.starts.entry(key).or_default();
        // Collapse connection bursts (e.g. parallel connections) into one event.
        if hist.back().is_some_and(|&t| now - t < 1.0) {
            return;
        }
        hist.push_back(now);
        if hist.len() > HISTORY {
            hist.pop_front();
        }
        while hist.front().is_some_and(|&t| now - t > self.cfg.max_interval_secs * HISTORY as f64) {
            hist.pop_front();
        }
        if hist.len() < self.cfg.min_connections {
            return;
        }
        let times: Vec<f64> = hist.iter().copied().collect();
        let Some((mean, cv)) = interval_stats(&times) else { return };
        if mean < self.cfg.min_interval_secs || mean > self.cfg.max_interval_secs || cv > self.cfg.max_cv {
            return;
        }
        if !self.cooldown.ready(&key, now) {
            return;
        }
        let sev = if cv < self.cfg.max_cv / 3.0 && times.len() >= self.cfg.min_connections * 2 {
            Severity::High
        } else {
            Severity::Medium
        };
        out.push(
            Alert::new(
                AlertSource::Network,
                DetectionKind::Behavior,
                sev,
                "BHV-BEACON",
                "Periodic beaconing (possible C2)",
            )
            .at(pkt.ts)
            .src(pkt.src_ip, None)
            .dst(pkt.dst_ip, Some(pkt.dst_port))
            .proto(pkt.transport.name())
            .tags(["c2", "beacon", "T1071"])
            .description(format!(
                "{} connected to {}:{} {} times every {:.1}s (jitter {:.1}%)",
                pkt.src_ip,
                pkt.dst_ip,
                pkt.dst_port,
                times.len(),
                mean,
                cv * 100.0
            ))
            .detail("connections", times.len())
            .detail("mean_interval_secs", (mean * 10.0).round() / 10.0)
            .detail("cv", (cv * 1000.0).round() / 1000.0),
        );
    }

    fn tracked(&self) -> usize {
        self.starts.len() + self.cooldown.len()
    }

    fn gc(&mut self, now: f64) {
        let horizon = self.cfg.max_interval_secs * 2.0;
        self.starts.retain(|_, h| h.back().is_some_and(|&t| now - t <= horizon));
        self.cooldown.gc(now);
    }
}

#[cfg(test)]
mod tests {
    use super::super::testutil::{run, tcp};
    use super::*;
    use ids_net::TcpFlags;

    fn sessions(interval: impl Fn(usize) -> f64, n: usize, dport: u16) -> Vec<Packet> {
        let mut t = 0.0;
        let mut pkts = Vec::new();
        for i in 0..n {
            let sp = 40000 + i as u16;
            pkts.push(tcp("10.0.0.25", sp, "185.220.101.45", dport, TcpFlags::SYN, t));
            pkts.push(tcp("10.0.0.25", sp, "185.220.101.45", dport, TcpFlags::FIN | TcpFlags::ACK, t + 0.2));
            t += interval(i);
        }
        pkts
    }

    #[test]
    fn regular_beacon_detected() {
        let mut det = BeaconDetector::new(BeaconConfig::default(), &BTreeMap::new()).unwrap();
        let alerts = run(&mut det, &sessions(|i| 60.0 + if i % 2 == 0 { 0.4 } else { -0.4 }, 12, 443));
        assert_eq!(alerts.len(), 1);
        assert!(alerts[0].details["mean_interval_secs"].as_f64().unwrap() > 59.0);
    }

    #[test]
    fn irregular_traffic_ignored() {
        let mut det = BeaconDetector::new(BeaconConfig::default(), &BTreeMap::new()).unwrap();
        let gaps = [5.0, 120.0, 33.0, 7.0, 300.0, 61.0, 12.0, 90.0, 45.0, 2.0, 150.0];
        assert!(run(&mut det, &sessions(|i| gaps[i % gaps.len()], 12, 443)).is_empty());
    }

    #[test]
    fn ntp_is_ignored() {
        let mut det = BeaconDetector::new(BeaconConfig::default(), &BTreeMap::new()).unwrap();
        assert!(run(&mut det, &sessions(|_| 64.0, 12, 123)).is_empty());
    }

    #[test]
    fn ignored_destinations_skipped() {
        let vars = BTreeMap::from([("APPLE".to_string(), "17.0.0.0/8".to_string())]);
        let beacon = sessions(|_| 60.0, 12, 443); // to 185.220.101.45
        for (list, want) in [(vec!["185.220.0.0/16"], 0), (vec!["$APPLE"], 1), (vec!["!185.220.101.45"], 1)] {
            let cfg = BeaconConfig { ignore_dsts: list.iter().map(|s| s.to_string()).collect(), ..Default::default() };
            let mut det = BeaconDetector::new(cfg, &vars).unwrap();
            assert_eq!(run(&mut det, &beacon).len(), want, "{list:?}");
        }
        let bad = BeaconConfig { ignore_dsts: vec!["not-an-ip".into()], ..Default::default() };
        let err = BeaconDetector::new(bad, &vars).err().unwrap().to_string();
        assert!(err.contains("beacon.ignore_dsts"), "{err}");
    }

    #[test]
    fn stats() {
        let (mean, cv) = interval_stats(&[0.0, 10.0, 20.0, 30.0]).unwrap();
        assert_eq!(mean, 10.0);
        assert_eq!(cv, 0.0);
        assert!(interval_stats(&[0.0, 1.0]).is_none());
    }
}
