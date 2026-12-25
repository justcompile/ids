//! Conflicting retransmissions: bytes of a TCP stream sent twice with
//! different content. The target reads one version and an IDS may read the
//! other, which is a known way to hide an attack.

use crate::window::Cooldown;
use ids_core::config::TcpOverlapConfig;
use ids_core::util::printable_excerpt;
use ids_core::{Alert, AlertSource, DetectionKind, Severity};
use ids_net::stream::Conflict;
use ids_net::Packet;
use std::net::IpAddr;

/// Fed by the engine, which follows the streams.
pub struct OverlapDetector {
    cooldown: Cooldown<(IpAddr, IpAddr)>,
}

impl OverlapDetector {
    pub const NAME: &'static str = "tcp_overlap";

    pub fn new(cfg: TcpOverlapConfig) -> Self {
        OverlapDetector { cooldown: Cooldown::new(cfg.cooldown_secs as f64) }
    }

    pub fn on_conflict(&mut self, pkt: &Packet, conflict: &Conflict, out: &mut Vec<Alert>) {
        if !self.cooldown.ready(&(pkt.src_ip, pkt.dst_ip), pkt.ts_secs()) {
            return;
        }
        let title = "Conflicting TCP retransmission (possible IDS evasion)";
        let excerpt = |b: &[u8]| printable_excerpt(b, 80);
        out.push(
            Alert::new(AlertSource::Network, DetectionKind::Behavior, Severity::Medium, "BHV-TCP-OVERLAP", title)
                .at(pkt.ts)
                .src(pkt.src_ip, Some(pkt.src_port))
                .dst(pkt.dst_ip, Some(pkt.dst_port))
                .proto("tcp")
                .tags(["evasion", "tcp"])
                .description(format!("{} sent the same bytes of a stream twice with different content", pkt.src_ip))
                .detail("first", excerpt(&conflict.first))
                .detail("again", excerpt(&conflict.again)),
        );
    }

    pub fn tracked(&self) -> usize {
        self.cooldown.len()
    }

    pub fn gc(&mut self, now: f64) {
        self.cooldown.gc(now);
    }
}
