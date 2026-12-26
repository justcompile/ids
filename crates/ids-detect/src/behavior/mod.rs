//! Stateful behavioural heuristics.

mod beacon;
mod bruteforce;
mod dns_tunnel;
mod file_integrity;
mod host_auth;
mod portscan;
mod synflood;
mod tcp_overlap;

pub use beacon::BeaconDetector;
pub use bruteforce::BruteForceDetector;
pub use dns_tunnel::DnsTunnelDetector;
pub use file_integrity::FileIntegrityDetector;
pub use host_auth::HostAuthDetector;
pub use portscan::PortScanDetector;
pub use synflood::SynFloodDetector;
pub use tcp_overlap::OverlapDetector;

use ids_core::{Alert, HostEvent};
use ids_net::{FlowUpdate, Packet};

/// A detector fed every decoded packet.
pub trait NetDetector: Send {
    fn name(&self) -> &'static str;
    fn on_packet(&mut self, pkt: &Packet, flow: &FlowUpdate, out: &mut Vec<Alert>);
    /// Raises what is still waiting for more packets (the traffic ended).
    fn flush(&mut self, _out: &mut Vec<Alert>) {}
    /// Periodic cleanup of expired state (called with packet time).
    fn gc(&mut self, _now: f64) {}
    /// Entries held in memory, for monitoring.
    fn tracked(&self) -> usize {
        0
    }
}

/// A detector fed every host event.
pub trait HostDetector: Send {
    fn name(&self) -> &'static str;
    fn on_event(&mut self, ev: &HostEvent, out: &mut Vec<Alert>);
    fn gc(&mut self, _now: f64) {}
    /// Entries held in memory, for monitoring.
    fn tracked(&self) -> usize {
        0
    }
}

#[cfg(test)]
pub(crate) mod testutil {
    use ids_net::{AppLayer, FlowTable, FlowUpdate, Packet, TcpFlags, Transport};

    pub fn at(secs: f64) -> jiff::Timestamp {
        jiff::Timestamp::new(secs.floor() as i64, (secs.fract() * 1e9) as i32).unwrap()
    }

    pub fn tcp(src: &str, sp: u16, dst: &str, dp: u16, flags: u8, t: f64) -> Packet {
        Packet {
            ts: at(t),
            src_ip: src.parse().unwrap(),
            dst_ip: dst.parse().unwrap(),
            transport: Transport::Tcp,
            src_port: sp,
            dst_port: dp,
            tcp_flags: TcpFlags(flags),
            tcp_seq: 0,
            ttl: 64,
            wire_len: 60,
            payload: vec![],
            payload_missing: 0,
            app: AppLayer::None,
        }
    }

    /// Feeds packets through a flow table and a detector, collecting alerts.
    pub fn run(det: &mut dyn super::NetDetector, pkts: &[Packet]) -> Vec<ids_core::Alert> {
        let mut flows = FlowTable::new(120.0, 100_000);
        let mut out = Vec::new();
        for p in pkts {
            let u: FlowUpdate = flows.update(p);
            det.on_packet(p, &u, &mut out);
        }
        det.flush(&mut out);
        out
    }
}
