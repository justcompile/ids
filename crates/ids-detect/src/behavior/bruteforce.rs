//! Network-level brute force: many new connections from one source to one
//! authenticated service (SSH, RDP, SMB, databases...) in a short window.

use super::NetDetector;
use crate::window::{make_room, worth, Cooldown, EventWindow, MAX_KEYS};
use ids_core::config::BruteForceConfig;
use ids_core::{Alert, AlertSource, DetectionKind, Severity};
use ids_net::{FlowUpdate, Packet};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

type Key = (IpAddr, IpAddr, u16);

pub struct BruteForceDetector {
    cfg: BruteForceConfig,
    ports: HashSet<u16>,
    attempts: HashMap<Key, EventWindow>,
    cooldown: Cooldown<Key>,
}

impl BruteForceDetector {
    pub fn new(cfg: BruteForceConfig) -> Self {
        let cd = cfg.cooldown_secs as f64;
        BruteForceDetector {
            ports: cfg.ports.iter().copied().collect(),
            cfg,
            attempts: HashMap::new(),
            cooldown: Cooldown::new(cd),
        }
    }
}

fn service_name(port: u16) -> &'static str {
    match port {
        21 => "FTP",
        22 => "SSH",
        23 => "Telnet",
        25 => "SMTP",
        110 => "POP3",
        143 => "IMAP",
        389 => "LDAP",
        445 => "SMB",
        1433 => "MSSQL",
        3306 => "MySQL",
        3389 => "RDP",
        5432 => "PostgreSQL",
        5900 => "VNC",
        6379 => "Redis",
        _ => "service",
    }
}

impl NetDetector for BruteForceDetector {
    fn name(&self) -> &'static str {
        "bruteforce"
    }

    fn on_packet(&mut self, pkt: &Packet, _flow: &FlowUpdate, out: &mut Vec<Alert>) {
        if !pkt.is_tcp() || !pkt.tcp_flags.is_syn() || !self.ports.contains(&pkt.dst_port) {
            return;
        }
        let now = pkt.ts_secs();
        let window = self.cfg.window_secs as f64;
        let key = (pkt.src_ip, pkt.dst_ip, pkt.dst_port);
        if !self.attempts.contains_key(&key) {
            make_room(&mut self.attempts, MAX_KEYS, |w| worth(w.count(), w.last().unwrap_or(0.0)));
        }
        let n = self.attempts.entry(key).or_default().push(now, window);
        if n >= self.cfg.attempts && self.cooldown.ready(&key, now) {
            let svc = service_name(pkt.dst_port);
            let sev = if n >= self.cfg.attempts * 3 { Severity::High } else { Severity::Medium };
            out.push(
                Alert::new(
                    AlertSource::Network,
                    DetectionKind::Behavior,
                    sev,
                    "BHV-BRUTEFORCE",
                    format!("Possible {svc} brute force"),
                )
                .at(pkt.ts)
                .src(pkt.src_ip, None)
                .dst(pkt.dst_ip, Some(pkt.dst_port))
                .proto("tcp")
                .tags(["credential-access", "bruteforce", "T1110"])
                .description(format!(
                    "{} opened {n} {svc} connections to {} within {}s",
                    pkt.src_ip, pkt.dst_ip, self.cfg.window_secs
                ))
                .detail("attempts", n)
                .detail("service", svc)
                .detail("window_secs", self.cfg.window_secs),
            );
        }
    }

    fn tracked(&self) -> usize {
        self.attempts.len() + self.cooldown.len()
    }

    fn gc(&mut self, now: f64) {
        let window = self.cfg.window_secs as f64;
        self.attempts.retain(|_, w| {
            w.prune(now, window);
            w.count() > 0
        });
        self.cooldown.gc(now);
    }
}

#[cfg(test)]
mod tests {
    use super::super::testutil::{run, tcp};
    use super::*;
    use ids_net::TcpFlags;

    #[test]
    fn ssh_bruteforce() {
        let mut det = BruteForceDetector::new(BruteForceConfig { attempts: 10, ..Default::default() });
        let pkts: Vec<_> =
            (0..30u16).map(|i| tcp("198.51.100.23", 40000 + i, "10.0.0.11", 22, TcpFlags::SYN, f64::from(i))).collect();
        let alerts = run(&mut det, &pkts);
        assert_eq!(alerts.len(), 1, "cooldown should suppress repeats");
        assert_eq!(alerts[0].title, "Possible SSH brute force");
    }

    #[test]
    fn unwatched_port_ignored() {
        let mut det = BruteForceDetector::new(BruteForceConfig { attempts: 5, ..Default::default() });
        let pkts: Vec<_> =
            (0..30u16).map(|i| tcp("1.2.3.4", 40000 + i, "10.0.0.11", 443, TcpFlags::SYN, f64::from(i))).collect();
        assert!(run(&mut det, &pkts).is_empty());
    }
}
