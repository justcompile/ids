//! DNS tunnelling / exfiltration heuristics.
//!
//! Per query: unusually long labels or names, high-entropy subdomains and
//! TXT/NULL queries carrying such names. Per (client, domain): a large number
//! of distinct subdomains in a short window — each tunnelled chunk needs a
//! fresh name to defeat caching.

use super::NetDetector;
use crate::window::{make_room, worth, Cooldown, MAX_KEYS};
use ids_core::config::DnsTunnelConfig;
use ids_core::util::shannon_entropy;
use ids_core::{Alert, AlertSource, DetectionKind, Severity};
use ids_net::{FlowUpdate, Packet};
use std::collections::HashMap;
use std::net::IpAddr;

/// Splits a name into (subdomain, registered domain) using a small heuristic
/// for two-letter ccTLD second levels (co.uk, com.au, ...).
pub fn split_domain(name: &str) -> (&str, &str) {
    let name = name.trim_end_matches('.');
    let labels: Vec<&str> = name.split('.').collect();
    if labels.len() <= 2 {
        return ("", name);
    }
    let n = labels.len();
    let sld_like =
        matches!(labels[n - 2], "co" | "com" | "net" | "org" | "gov" | "ac" | "edu") && labels[n - 1].len() == 2;
    let keep = if sld_like && n > 3 {
        3
    } else if sld_like {
        n
    } else {
        2
    };
    if keep >= n {
        return ("", name);
    }
    let base_len: usize = labels[n - keep..].iter().map(|l| l.len()).sum::<usize>() + keep - 1;
    let split = name.len() - base_len;
    (&name[..split.saturating_sub(1)], &name[split..])
}

struct SubdomainSet {
    seen: HashMap<String, f64>,
    last: f64,
}

pub struct DnsTunnelDetector {
    cfg: DnsTunnelConfig,
    per_domain: HashMap<(IpAddr, String), SubdomainSet>,
    query_cd: Cooldown<(IpAddr, String)>,
    volume_cd: Cooldown<(IpAddr, String)>,
}

impl DnsTunnelDetector {
    pub fn new(cfg: DnsTunnelConfig) -> Self {
        let cd = cfg.cooldown_secs as f64;
        DnsTunnelDetector { cfg, per_domain: HashMap::new(), query_cd: Cooldown::new(cd), volume_cd: Cooldown::new(cd) }
    }

    fn ignored(&self, name: &str) -> bool {
        self.cfg.ignore_suffixes.iter().any(|s| name == s || name.ends_with(&format!(".{s}")))
    }
}

impl NetDetector for DnsTunnelDetector {
    fn name(&self) -> &'static str {
        "dns_tunnel"
    }

    fn on_packet(&mut self, pkt: &Packet, _flow: &FlowUpdate, out: &mut Vec<Alert>) {
        let Some(msg) = pkt.dns() else { return };
        if msg.is_response {
            return;
        }
        let now = pkt.ts_secs();
        let window = self.cfg.window_secs as f64;
        for q in &msg.questions {
            let name = q.name.trim_end_matches('.');
            if name.is_empty() || self.ignored(name) {
                continue;
            }
            let (sub, base) = split_domain(name);
            let qtype = ids_net::dns::qtype_name(q.qtype);
            let mut reasons = Vec::new();
            let longest = name.split('.').map(str::len).max().unwrap_or(0);
            if longest > self.cfg.max_label_len {
                reasons.push(format!("label of {longest} chars"));
            }
            if name.len() > self.cfg.max_qname_len {
                reasons.push(format!("name of {} chars", name.len()));
            }
            let compact: Vec<u8> = sub.bytes().filter(|&b| b != b'.').collect();
            let entropy = shannon_entropy(&compact);
            if compact.len() >= self.cfg.entropy_min_len && entropy >= self.cfg.entropy_threshold {
                reasons.push(format!("subdomain entropy {entropy:.2} bits/char"));
            }
            if !reasons.is_empty() && matches!(qtype, "TXT" | "NULL") {
                reasons.push(format!("{qtype} query"));
            }

            let key = (pkt.src_ip, base.to_string());
            if !reasons.is_empty() && self.query_cd.ready(&key, now) {
                let sev = if reasons.len() >= 2 { Severity::High } else { Severity::Medium };
                out.push(
                    Alert::new(
                        AlertSource::Network,
                        DetectionKind::Behavior,
                        sev,
                        "BHV-DNS-SUSPICIOUS",
                        "Suspicious DNS query (possible tunnelling)",
                    )
                    .at(pkt.ts)
                    .src(pkt.src_ip, Some(pkt.src_port))
                    .dst(pkt.dst_ip, Some(pkt.dst_port))
                    .proto(pkt.transport.name())
                    .tags(["exfiltration", "dns", "c2", "T1071.004"])
                    .description(format!("{} queried {name}: {}", pkt.src_ip, reasons.join(", ")))
                    .detail("query", name)
                    .detail("qtype", qtype)
                    .detail("domain", base)
                    .detail("entropy", (entropy * 100.0).round() / 100.0)
                    .detail("reasons", &reasons),
                );
            }

            if sub.is_empty() {
                continue;
            }
            if !self.per_domain.contains_key(&key) {
                make_room(&mut self.per_domain, MAX_KEYS, |s| worth(s.seen.len(), s.last));
            }
            let set =
                self.per_domain.entry(key.clone()).or_insert_with(|| SubdomainSet { seen: HashMap::new(), last: now });
            set.last = now;
            set.seen.insert(sub.to_string(), now);
            if set.seen.len() >= self.cfg.unique_subdomains {
                set.seen.retain(|_, t| now - *t <= window);
                let n = set.seen.len();
                if n >= self.cfg.unique_subdomains && self.volume_cd.ready(&key, now) {
                    out.push(
                        Alert::new(
                            AlertSource::Network,
                            DetectionKind::Behavior,
                            Severity::High,
                            "BHV-DNS-TUNNEL",
                            "DNS tunnelling: many unique subdomains",
                        )
                        .at(pkt.ts)
                        .src(pkt.src_ip, None)
                        .dst(pkt.dst_ip, Some(pkt.dst_port))
                        .proto(pkt.transport.name())
                        .tags(["exfiltration", "dns", "c2", "T1071.004", "T1572"])
                        .description(format!(
                            "{} queried {n} distinct subdomains of {base} within {}s",
                            pkt.src_ip, self.cfg.window_secs
                        ))
                        .detail("domain", base)
                        .detail("unique_subdomains", n)
                        .detail("window_secs", self.cfg.window_secs),
                    );
                }
                // Bound memory per key.
                if set.seen.len() > self.cfg.unique_subdomains * 4 {
                    set.seen.clear();
                }
            }
        }
    }

    fn tracked(&self) -> usize {
        self.per_domain.len() + self.query_cd.len() + self.volume_cd.len()
    }

    fn gc(&mut self, now: f64) {
        let window = self.cfg.window_secs as f64;
        self.per_domain.retain(|_, s| {
            s.seen.retain(|_, t| now - *t <= window);
            !s.seen.is_empty()
        });
        self.query_cd.gc(now);
        self.volume_cd.gc(now);
    }
}

#[cfg(test)]
mod tests {
    use super::super::testutil::{at, run};
    use super::*;
    use ids_net::{AppLayer, Packet, TcpFlags, Transport};

    fn query(name: &str, qtype: u16, t: f64) -> Packet {
        let payload = ids_net::dns::build_query(1, name, qtype);
        Packet {
            ts: at(t),
            src_ip: "10.0.0.23".parse().unwrap(),
            dst_ip: "10.0.0.2".parse().unwrap(),
            transport: Transport::Udp,
            src_port: 40000 + (t as u16),
            dst_port: 53,
            tcp_flags: TcpFlags::default(),
            tcp_seq: 0,
            ttl: 64,
            wire_len: 42 + payload.len(),
            app: AppLayer::Dns(ids_net::dns::parse(&payload).unwrap()),
            payload,
            payload_missing: 0,
        }
    }

    #[test]
    fn splits_domains() {
        assert_eq!(split_domain("a.b.example.com"), ("a.b", "example.com"));
        assert_eq!(split_domain("example.com"), ("", "example.com"));
        assert_eq!(split_domain("x.bbc.co.uk"), ("x", "bbc.co.uk"));
        assert_eq!(split_domain("bbc.co.uk"), ("", "bbc.co.uk"));
        assert_eq!(split_domain("com"), ("", "com"));
    }

    #[test]
    fn benign_names_pass() {
        let mut det = DnsTunnelDetector::new(DnsTunnelConfig::default());
        let pkts: Vec<_> = ["www.example.com", "api.github.com", "fonts.gstatic.com", "1.0.0.10.in-addr.arpa"]
            .iter()
            .enumerate()
            .map(|(i, n)| query(n, 1, i as f64))
            .collect();
        assert!(run(&mut det, &pkts).is_empty());
    }

    #[test]
    fn hashed_cdn_names_pass() {
        // The kinds of names browsers look up all day.
        let mut det = DnsTunnelDetector::new(DnsTunnelConfig::default());
        let pkts = [
            query("5b0e7d21c8f4a3961d6be0f7392ca845.safeframe.googlesyndication.com", 65, 0.0),
            query("ohttp-relay-safebrowsing-chrome.google.fastly-edge.com", 65, 1.0),
        ];
        assert!(run(&mut det, &pkts).is_empty());
    }

    #[test]
    fn tunnel_detected() {
        let mut det = DnsTunnelDetector::new(DnsTunnelConfig { unique_subdomains: 30, ..Default::default() });
        let mut rng = 12345u64;
        let pkts: Vec<_> = (0..50)
            .map(|i| {
                let label: String = (0..56)
                    .map(|_| {
                        rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                        b"abcdefghijklmnopqrstuvwxyz234567"[(rng >> 59) as usize] as char
                    })
                    .collect();
                query(&format!("{label}.{i:x}.t.exfil-tunnel.net"), 16, f64::from(i) * 0.5)
            })
            .collect();
        let alerts = run(&mut det, &pkts);
        let ids: Vec<_> = alerts.iter().map(|a| a.rule_id.as_str()).collect();
        assert_eq!(ids, vec!["BHV-DNS-SUSPICIOUS", "BHV-DNS-TUNNEL"]);
        assert_eq!(alerts[0].severity, Severity::High);
        assert_eq!(alerts[0].details["domain"], "exfil-tunnel.net");
    }
}
